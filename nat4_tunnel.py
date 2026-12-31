#!/usr/bin/env python3
"""Authenticated TLS TCP forwarding over a punched UDP socket. Python 3.8+.

Run `keygen` once on a PC with OpenSSL, copy the nas keys to the NAS, then run
`serve` on the NAS and `connect` on the PC. The existing coordinator is unchanged.
"""

import argparse
import asyncio
import contextlib
import ipaddress
import json
import os
from pathlib import Path
import secrets
import shutil
import socket
import ssl
import struct
import subprocess
import sys
import threading
import time

import nat4_demo as n
import nat4_rudp as rudp

FRAME = struct.Struct("!BII")
OPEN, OPEN_OK, DATA, FIN, RESET, CREDIT = range(1, 7)
BLOCK = 16384
CREDIT_LIMIT = rudp.CREDIT_LIMIT
MAX_STREAMS = 16
# Interval of the periodic [transport] stats line that reports congestion state.
STATS_INTERVAL = 2.0
SAMPLE_INTERVAL = 0.05
STALL_THRESHOLD = 0.025


def find_openssl(explicit=None):
    choices = [explicit, shutil.which("openssl"),
               str(Path(sys.prefix) / "Library" / "bin" / "openssl.exe"),
               r"C:\Program Files\Git\usr\bin\openssl.exe"]
    for candidate in choices:
        if candidate and Path(candidate).is_file():
            return str(Path(candidate).resolve())
    raise ValueError("OpenSSL is needed only for keygen on the PC; supply --openssl PATH")


def keygen(destination, openssl=None):
    executable = find_openssl(openssl)
    root = Path(destination).resolve()
    root.mkdir(mode=0o700)  # Refuse to overwrite an existing key directory.
    authority = root / "authority"
    authority.mkdir(mode=0o700)
    config = authority / "openssl.cnf"
    config.write_text("""[req]
distinguished_name = dn
prompt = no
[dn]
CN = NAT4 Tunnel Private CA
[ca_ext]
basicConstraints = critical,CA:TRUE
keyUsage = critical,keyCertSign,cRLSign
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always
[nas_ext]
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature,keyEncipherment
extendedKeyUsage = serverAuth
subjectAltName = DNS:nat4-nas
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid,issuer
[client_ext]
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature,keyEncipherment
extendedKeyUsage = clientAuth
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid,issuer
""", encoding="ascii")

    def run(*args):
        result = subprocess.run([executable] + [str(a) for a in args],
                                capture_output=True, text=True, timeout=60)
        if result.returncode:
            raise RuntimeError("OpenSSL failed: " + result.stderr[-1000:])

    run("req", "-new", "-x509", "-newkey", "rsa:2048", "-nodes", "-sha256", "-days", "3650",
        "-config", config, "-extensions", "ca_ext", "-keyout", authority / "ca-key.pem",
        "-out", authority / "ca.pem")
    secret = secrets.token_hex(32) + "\n"
    for role, name in (("nas", "nat4-nas"), ("client", "nat4-client")):
        folder = root / role
        folder.mkdir(mode=0o700)
        run("req", "-new", "-newkey", "rsa:2048", "-nodes", "-sha256", "-config", config,
            "-subj", "/CN=" + name, "-keyout", folder / "key.pem", "-out", authority / (role + ".csr"))
        run("x509", "-req", "-in", authority / (role + ".csr"), "-CA", authority / "ca.pem",
            "-CAkey", authority / "ca-key.pem", "-set_serial", "0x" + secrets.token_hex(16),
            "-days", "365", "-sha256", "-extfile", config, "-extensions", role + "_ext",
            "-out", folder / "cert.pem")
        shutil.copyfile(authority / "ca.pem", folder / "ca.pem")
        (folder / "secret.key").write_text(secret, encoding="ascii")
        for private in (folder / "key.pem", folder / "secret.key"):
            private.chmod(0o600)
    (authority / "ca-key.pem").chmod(0o600)
    n.log("[keygen] created {} (certificates valid for 365 days)".format(root))
    n.log("[keygen] copy only nas/ to NAS; keep client/ on PC; do not publish these private keys")
    return root


def credentials(folder, is_server):
    folder = Path(folder)
    secret = bytes.fromhex((folder / "secret.key").read_text(encoding="ascii").strip())
    if len(secret) != 32:
        raise ValueError("secret.key must contain a 32-byte hex key")
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER if is_server else ssl.PROTOCOL_TLS_CLIENT)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.verify_mode = ssl.CERT_REQUIRED
    context.load_verify_locations(cafile=str(folder / "ca.pem"))
    context.load_cert_chain(str(folder / "cert.pem"), str(folder / "key.pem"))
    return secret, context


async def close_writer(writer):
    if writer:
        writer.close()
        with contextlib.suppress(Exception):
            await asyncio.wait_for(writer.wait_closed(), 1)
        writer.transport.abort()


class TLSBridge:
    """Let asyncio/OpenSSL own TLS buffering and verification.

    One local socketpair adapts the reliable UDP bytes to asyncio's stock TLS
    implementation. Its other end carries only TLS ciphertext, never plain data.
    """

    def __init__(self, channel):
        self.channel = channel
        self.tasks = []
        self.raw_writer = self.writer = None
        self.error = None

    async def start(self, context, is_server, limit=CREDIT_LIMIT):
        app, wire = socket.socketpair()
        app.setblocking(False)
        wire.setblocking(False)
        try:
            owned_wire, wire = wire, None
            raw_reader, self.raw_writer = await asyncio.open_connection(sock=owned_wire)

            async def outbound():
                while True:
                    data = await raw_reader.read(max(32768, self.channel.tx_chunk))
                    if not data:
                        return
                    await self.channel.write(data)

            async def inbound():
                while True:
                    data = await self.channel.read(coalesce=True)
                    self.raw_writer.write(data)
                    await self.raw_writer.drain()

            async def guarded(function):
                try:
                    await function()
                except asyncio.CancelledError:
                    pass
                except Exception as error:
                    self.error = error
                    self.raw_writer.transport.abort()

            self.tasks = [asyncio.create_task(guarded(fn)) for fn in (outbound, inbound)]
            # These APIs take ownership before TLS negotiation completes. Do
            # not close their raw socket again when certificate checks fail.
            owned_app, app = app, None
            if is_server:
                reader = asyncio.StreamReader(limit=limit)
                protocol = asyncio.StreamReaderProtocol(reader)
                transport, _ = await asyncio.get_running_loop().connect_accepted_socket(
                    lambda: protocol, owned_app, ssl=context, ssl_handshake_timeout=15)
                self.reader = reader
                self.writer = asyncio.StreamWriter(transport, protocol, reader, asyncio.get_running_loop())
            else:
                self.reader, self.writer = await asyncio.open_connection(
                    sock=owned_app, ssl=context, server_hostname="nat4-nas", ssl_handshake_timeout=15,
                    limit=limit)
            return self.reader, self.writer
        except BaseException:
            if app is not None:
                app.close()
            if wire is not None:
                wire.close()
            await self.close()
            raise

    async def close(self):
        # Abort is bounded even when the other endpoint disappeared. The TLS
        # byte stream cannot be resumed after path loss; applications reconnect.
        if self.writer:
            self.writer.transport.abort()
        for task in self.tasks:
            task.cancel()
        await asyncio.gather(*self.tasks, return_exceptions=True)
        await close_writer(self.raw_writer)
        await close_writer(self.writer)


class Stream:
    def __init__(self, owner, sid, reader=None, writer=None):
        self.owner, self.sid = owner, sid
        self.reader, self.writer = reader, writer
        self.credit = owner.send_credit
        self.receive_credit = owner.receive_credit
        self.buffer = bytearray()
        self.data_event = asyncio.Event()
        self.opened = asyncio.Event()
        self.remote_fin = self.tx_fin = self.rx_fin = self.closed = False
        self.tasks = []

    def start(self):
        self.opened.set()
        self.tasks.extend([asyncio.create_task(self._read_tcp()), asyncio.create_task(self._write_tcp())])

    @property
    def available_credit(self):
        outstanding = self.owner.send_credit - self.credit
        private = max(0, CREDIT_LIMIT - outstanding)
        return max(0, min(self.owner.active_credit - outstanding, private + self.owner.shared_credit))

    def _change_credit(self, amount):
        """Only outstanding bytes beyond a stream's baseline use the shared pool."""
        excess = self.owner.send_credit - self.credit - CREDIT_LIMIT
        self.owner.shared_credit += max(0, excess) - max(0, excess - amount)
        self.credit += amount
        if amount > 0:
            self.owner.credit_event.set()

    async def _wait_credit(self, minimum):
        while True:
            available = self.available_credit
            if available >= minimum:
                return available
            self.owner.credit_event.clear()
            await self.owner.credit_event.wait()

    async def _read_tcp(self):
        try:
            while not self.closed:
                available = await self._wait_credit(1)
                data = await self.reader.read(min(BLOCK, available))
                if not data:
                    await self.owner.send(FIN, self.sid)
                    self.tx_fin = True
                    await self._finished()
                    return
                await self._wait_credit(len(data))
                self._change_credit(-len(data))
                await self.owner.send(DATA, self.sid, data)
        except asyncio.CancelledError:
            pass
        except Exception:
            await self.reset()

    async def _write_tcp(self):
        try:
            while not self.closed:
                self.data_event.clear()
                if self.buffer:
                    data = bytes(self.buffer)
                    self.buffer.clear()
                    self.writer.write(data)
                    await self.writer.drain()
                    self.receive_credit += len(data)
                    await self.owner.send(CREDIT, self.sid, struct.pack("!I", len(data)))
                elif self.remote_fin:
                    self.writer.write_eof()
                    await self.writer.drain()
                    self.rx_fin = True
                    await self._finished()
                    return
                else:
                    await self.data_event.wait()
        except asyncio.CancelledError:
            pass
        except Exception:
            await self.reset()

    async def _finished(self):
        if self.tx_fin and self.rx_fin:
            await self.close()

    async def reset(self):
        if not self.closed:
            with contextlib.suppress(Exception):
                await self.owner.send(RESET, self.sid)
            await self.close(abort=True)

    async def close(self, abort=False):
        if self.closed:
            return
        self.closed = True
        self.owner.streams.pop(self.sid, None)
        self._change_credit(self.owner.send_credit - self.credit)
        own_task = asyncio.current_task()
        others = [t for t in self.tasks if t is not own_task]
        for task in others:
            task.cancel()
        try:
            await asyncio.gather(*others, return_exceptions=True)
        finally:
            if self.writer:
                if abort:
                    self.writer.transport.abort()
                await close_writer(self.writer)


class Multiplexer:
    def __init__(self, reader, writer, is_server, target=None, listen=("127.0.0.1", 18080),
                 send_credit=None, receive_credit=None):
        self.reader, self.writer = reader, writer
        self.is_server, self.target, self.listen = is_server, target, listen
        # Negotiated with the peer through the transport handshake.
        self.send_credit = CREDIT_LIMIT if send_credit is None else int(send_credit)
        self.receive_credit = CREDIT_LIMIT if receive_credit is None else int(receive_credit)
        self.active_credit = self.send_credit
        self.shared_credit = max(0, self.send_credit - CREDIT_LIMIT)
        self.credit_event = asyncio.Event()
        self.streams = {}
        self.next_sid = 1
        self.last_open = 0
        self.outgoing = asyncio.Queue(128)
        self._send_space = asyncio.Event()
        self.tasks = []
        self.listener = None
        self.closed = False
        self.ready = asyncio.Event()
        self.error = None

    def set_active_credit(self, target):
        limit = min(self.send_credit, max(1, target))
        if limit > self.active_credit:
            self.credit_event.set()
        self.active_credit = limit

    async def send(self, kind, sid, payload=b""):
        while self.outgoing.full():
            if self.closed or self.error:
                raise ConnectionError("multiplexer closed")
            self._send_space.clear()
            await self._send_space.wait()
        if self.closed or self.error:
            raise ConnectionError("multiplexer closed")
        self.outgoing.put_nowait(FRAME.pack(kind, sid, len(payload)) + payload)

    async def _write(self):
        while True:
            data = await self.outgoing.get()
            self._send_space.set()
            self.writer.write(data)
            await self.writer.drain()

    async def _accept(self, reader, writer):
        if self.closed or len(self.streams) >= MAX_STREAMS or self.next_sid > 0xFFFFFFFF:
            await close_writer(writer)
            return
        sid = self.next_sid
        self.next_sid += 1
        stream = Stream(self, sid, reader, writer)
        self.streams[sid] = stream
        # Track the callback too, so tunnel shutdown interrupts a pending OPEN.
        stream.tasks.append(asyncio.current_task())
        try:
            await self.send(OPEN, sid)
            await asyncio.wait_for(stream.opened.wait(), 8)
        except asyncio.CancelledError:
            pass
        except Exception:
            await stream.reset()

    async def _open_target(self, stream):
        try:
            stream.reader, stream.writer = await asyncio.wait_for(
                asyncio.open_connection(*self.target, limit=CREDIT_LIMIT), 5)
            await self.send(OPEN_OK, stream.sid)
            stream.start()
        except asyncio.CancelledError:
            pass
        except Exception as error:
            n.log("[tunnel] TARGET_CONNECT_FAILED {}: {}".format(n.addr_text(self.target), error))
            await stream.reset()

    async def _read(self):
        while True:
            kind, sid, length = FRAME.unpack(await self.reader.readexactly(FRAME.size))
            if (kind not in range(1, 7) or sid == 0 or length > BLOCK
                    or (kind in (OPEN, OPEN_OK, FIN, RESET) and length != 0)
                    or (kind == CREDIT and length != 4) or (kind == DATA and length == 0)):
                raise ValueError("invalid multiplex frame")
            payload = await self.reader.readexactly(length)
            if kind == OPEN:
                if not self.is_server or sid <= self.last_open:
                    raise ValueError("invalid OPEN direction or reused stream id")
                self.last_open = sid
                if len(self.streams) >= MAX_STREAMS:
                    await self.send(RESET, sid)
                    continue
                stream = Stream(self, sid)
                self.streams[sid] = stream
                stream.tasks.append(asyncio.create_task(self._open_target(stream)))
                continue
            stream = self.streams.get(sid)
            if stream is None:
                continue  # In-flight CREDIT/FIN can cross a stream RESET.
            if kind == RESET:
                await stream.close(abort=True)
            elif kind == OPEN_OK:
                if self.is_server or stream.opened.is_set():
                    raise ValueError("unexpected OPEN_OK")
                stream.start()
            elif kind == DATA:
                if not stream.opened.is_set() or stream.remote_fin or length > stream.receive_credit:
                    raise ValueError("peer exceeded stream receive credit")
                stream.receive_credit -= length
                stream.buffer.extend(payload)
                stream.data_event.set()
            elif kind == FIN:
                if not stream.opened.is_set() or stream.remote_fin:
                    raise ValueError("unexpected FIN")
                stream.remote_fin = True
                stream.data_event.set()
            elif kind == CREDIT:
                amount = struct.unpack("!I", payload)[0]
                if amount == 0 or stream.credit + amount > self.send_credit:
                    raise ValueError("invalid stream credit")
                stream._change_credit(amount)

    async def run(self):
        try:
            self.writer.write(b"N4MUX1")
            await self.writer.drain()
            if await asyncio.wait_for(self.reader.readexactly(6), 10) != b"N4MUX1":
                raise ValueError("incompatible tunnel version")
            self.tasks = [asyncio.create_task(self._read()), asyncio.create_task(self._write())]
            if self.is_server:
                n.log("[tunnel] TUNNEL_READY target={} mutual_TLS=true".format(n.addr_text(self.target)))
            else:
                self.listener = await asyncio.start_server(self._accept, *self.listen, limit=CREDIT_LIMIT)
                self.listen = self.listener.sockets[0].getsockname()
                n.log("[tunnel] TUNNEL_READY listen={} mutual_TLS=true".format(n.addr_text(self.listen)))
            self.ready.set()
            finished, _ = await asyncio.wait(self.tasks, return_when=asyncio.FIRST_COMPLETED)
            for task in finished:
                await task
        except asyncio.CancelledError:
            raise
        except Exception as error:
            self.error = error
            raise
        finally:
            await self.close()

    async def close(self):
        if self.closed:
            return
        self.closed = True
        self._send_space.set()
        if self.listener:
            self.listener.close()
        for task in self.tasks:
            task.cancel()
        await asyncio.gather(*self.tasks, return_exceptions=True)
        await asyncio.gather(*(stream.close(abort=True) for stream in list(self.streams.values())))
        if self.listener:
            with contextlib.suppress(asyncio.TimeoutError):
                await asyncio.wait_for(self.listener.wait_closed(), 1)


class TunnelSampler:
    """Measure one worker without adding clocks or logging to the per-packet path."""

    def __init__(self, channel):
        self.channel = channel
        self.started = time.monotonic()
        self.last_sample = self.started
        self.sample_epoch = secrets.randbits(48)
        self.sample_no = 0
        self.cpu = time.process_time()
        self.sent = channel.packet_no
        self.checked = channel.hmac_checks
        self.originals = channel.data_packets - channel.retransmissions
        self.payload = channel.sent_bytes
        self.received = channel.received_bytes
        self.delivered = channel.rx_next
        self.states = dict.fromkeys(("empty", "paused", "window", "bdp", "cwnd", "rate", "ready"), 0)
        self.no_credit = 0
        self.loop_stalls = 0
        self.loop_lag_peak = self.cwnd_sum = 0.0
        self.cwnd_min = float("inf")

    def sample(self, mux):
        now = time.monotonic()
        lag = now - self.last_sample - SAMPLE_INTERVAL
        self.last_sample = now
        if not self.channel.ready.is_set():
            return
        self.loop_lag_peak = max(self.loop_lag_peak, lag)
        if lag >= STALL_THRESHOLD:
            self.loop_stalls += 1
        self.cwnd_sum += self.channel.cwnd
        self.cwnd_min = min(self.cwnd_min, self.channel.cwnd)
        self.states[self.channel.send_state()] += 1
        if mux and any(not stream.tx_fin and not stream.available_credit for stream in mux.streams.values()):
            self.no_credit += 1

    def collect(self):
        now, cpu = time.monotonic(), time.process_time()
        elapsed = now - self.started
        self.sample_no += 1
        values = {
            "sample_epoch": self.sample_epoch,
            "sample_no": self.sample_no,
            "sample_ms": round(elapsed * 1000),
            "loop_stalls": self.loop_stalls,
            "loop_lag_peak_ms": round(self.loop_lag_peak * 1000, 2),
            "ack_wait_peak_ms": round(self.channel.ack_wait_peak * 1000, 2),
            "ack_send_peak_ms": round(self.channel.ack_send_peak * 1000, 2),
        }
        self.loop_lag_peak = self.channel.ack_wait_peak = self.channel.ack_send_peak = 0.0
        originals = self.channel.data_packets - self.channel.retransmissions
        if elapsed > 0:
            values["worker_cpu_percent"] = round(100 * (cpu - self.cpu) / elapsed, 1)
            values["tx_pps"] = round((self.channel.packet_no - self.sent) / elapsed)
            values["rx_pps"] = round((self.channel.hmac_checks - self.checked) / elapsed)
            packets = originals - self.originals
            payload = self.channel.sent_bytes - self.payload
            delivered = self.channel.rx_next - self.delivered
            received = self.channel.received_bytes - self.received
            values["tx_data_pps"] = round(packets / elapsed)
            values["tx_payload_bps"] = round(payload / elapsed)
            values["rx_data_pps"] = round(delivered / elapsed)
            values["rx_payload_bps"] = round(received / elapsed)
            if packets > 0:
                values["tx_data_mean_bytes"] = round(payload / packets, 1)
            if delivered > 0:
                values["rx_data_mean_bytes"] = round(received / delivered, 1)
        samples = sum(self.states.values())
        if samples:
            values["send_samples"] = samples
            values["cwnd_mean"] = round(self.cwnd_sum / samples, 2)
            values["cwnd_min"] = round(self.cwnd_min, 2)
            self.cwnd_sum, self.cwnd_min = 0.0, float("inf")
            for state, count in self.states.items():
                values["send_" + state + "_pct"] = round(100 * count / samples, 1)
                self.states[state] = 0
            values["stream_credit_pct"] = round(100 * self.no_credit / samples, 1)
            self.no_credit = 0
        self.started, self.cpu = now, cpu
        self.sent, self.checked = self.channel.packet_no, self.channel.hmac_checks
        self.originals = originals
        self.payload, self.received = self.channel.sent_bytes, self.channel.received_bytes
        self.delivered = self.channel.rx_next
        return values


async def run_tunnel(endpoint, remote, session, own_id, other_id, is_server, secret, context,
                     target=None, listen=("127.0.0.1", 18080), on_ready=None, **transport_options):
    channel = await rudp.attach(endpoint, remote, session, own_id, other_id, secret, is_server,
                                **transport_options)
    for name, actual in (("window", channel.preferred_window), ("chunk", channel.preferred_chunk),
                         ("credit", channel.preferred_credit), ("queue", channel.buffer)):
        requested = transport_options.get(name)
        if requested is not None and requested != actual:
            n.log("[tunnel] {} {} exceeds framing or buffer capacity; using {}".format(name, requested, actual))
    bridge = TLSBridge(channel)
    sampler = TunnelSampler(channel)
    mux = None
    task = None

    def report_stats():
        values = channel.stats()
        values.update(sampler.collect())
        values.update(credit_limit=CREDIT_LIMIT, block=BLOCK, max_streams=MAX_STREAMS,
                      stats_interval=STATS_INTERVAL, worker_pid=os.getpid())
        n.log("[transport] stats " + " ".join(
            "{}={}".format(name, value) for name, value in values.items()))

    async def report():
        while True:
            await asyncio.sleep(SAMPLE_INTERVAL)
            sampler.sample(mux)
            if time.monotonic() - sampler.started >= STATS_INTERVAL:
                report_stats()

    reporter = asyncio.create_task(report())
    try:
        await channel.wait_ready()
        reader, writer = await bridge.start(context, is_server, max(CREDIT_LIMIT, channel.rx_credit))
        mux = Multiplexer(reader, writer, is_server, target, listen,
                          send_credit=channel.tx_credit, receive_credit=channel.rx_credit)
        mux.set_active_credit(channel.active_credit)
        channel.on_credit_change = mux.set_active_credit
        task = asyncio.create_task(mux.run())
        if on_ready:
            # Test/deployment integration hook; never exposes private key bytes.
            while not mux.ready.is_set() and not task.done():
                await asyncio.sleep(0.01)
            if mux.ready.is_set():
                on_ready(mux)
        await task
    finally:
        channel.on_credit_change = None
        reporter.cancel()
        await asyncio.gather(reporter, return_exceptions=True)
        if task:
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)
        if mux:
            await mux.close()
        await bridge.close()
        await channel.close()
        report_stats()
        n.log("[tunnel] closed sent_bytes={} received_bytes={} retransmissions={}".format(
            channel.sent_bytes, channel.received_bytes, channel.retransmissions))


def main(argv=None):
    arguments = sys.argv[1:] if argv is None else argv
    if arguments and arguments[0] == "daemon":
        from nat4_service import main as service_main
        return service_main(arguments[1:])
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    keys = commands.add_parser("keygen", help="create a private CA and separate NAS/PC credentials")
    keys.add_argument("--out", default="tunnel-keys")
    keys.add_argument("--openssl", help="path to openssl executable (needed only on the key-generation PC)")
    for role in ("serve", "connect"):
        command = commands.add_parser(role)
        command.add_argument("--server", required=True)
        command.add_argument("--room", default="webdav-1")
        command.add_argument("--id", default="alice" if role == "serve" else "bob")
        command.add_argument("--keys", required=True, help="nas/ or client/ credentials from keygen")
        command.add_argument("--events-json", action="store_true", help="emit versioned lifecycle events on stdout")
        command.add_argument("--strategy", choices=("predict", "fanout"), default="predict")
        command.add_argument("--fanout", type=int, default=32)
        command.add_argument("--pps", type=int, default=200)
        command.add_argument("--port-min", type=int, default=1024)
        command.add_argument("--port-max", type=int, default=65535)
        command.add_argument("--probes")
        command.add_argument("--rate-kib", type=int, default=512,
                            help="per-direction payload rate cap, KiB/s; 0 disables the cap")
        command.add_argument("--chunk", type=int, default=None,
                            help="preferred payload bytes per packet (1..%d, default %d); the peer "
                                 "limit exchanged at HELLO can lower it" % (rudp.MAX_CHUNK, rudp.CHUNK))
        command.add_argument("--window", type=int, default=None,
                            help="maximum adaptive window in packets (1..%d, default %d); the peer "
                                 "limit exchanged at HELLO can lower it" % (rudp.MAX_WINDOW, rudp.DEFAULT_WINDOW))
        command.add_argument("--queue", type=int, default=None,
                            help="send and receive buffer size in packets (default %d)" % rudp.QUEUE)
        command.add_argument("--buffer-budget-mib", type=int, default=rudp.DEFAULT_BUFFER_BUDGET_MIB,
                            help="local payload budget in MiB per queue or window (default %(default)s)")
        command.add_argument("--credit", type=int, default=None,
                            help="per-stream credit in bytes (1..%d, default: adapt to the window); "
                                 "the peer limit exchanged at HELLO can lower it" % rudp.MAX_CREDIT)
        if role == "serve":
            command.add_argument("--target", default="127.0.0.1:5005", help="fixed TCP service on NAS")
        else:
            command.add_argument("--listen", default="127.0.0.1:18080", help="local loopback TCP listener")
    args = parser.parse_args(arguments)
    try:
        if args.command == "keygen":
            keygen(args.out, args.openssl)
            return 0
        is_server = args.command == "serve"
        if args.events_json:
            n.log = lambda message: print(message, file=sys.stderr, flush=True)
        secret, context = credentials(args.keys, is_server)
        target = n.address(args.target) if is_server else None
        listen = n.address(args.listen, allow_zero=True) if not is_server else None
        if listen and not ipaddress.IPv4Address(listen[0]).is_loopback:
            raise ValueError("--listen must be a loopback address, e.g. 127.0.0.1:18080")
        if args.rate_kib < 0:
            raise ValueError("--rate-kib must be at least 0 (0 disables the cap)")
        for name, value in (("--chunk", args.chunk), ("--window", args.window), ("--queue", args.queue),
                            ("--credit", args.credit), ("--buffer-budget-mib", args.buffer_budget_mib)):
            if value is not None and value < 1:
                raise ValueError("%s must be at least 1" % name)
        cfg = n.PeerConfig(n.address(args.server), args.room, args.id, args.strategy,
                           args.fanout, args.pps, args.port_min, args.port_max, secrets.randbits(64),
                           [n.address(p) for p in args.probes.split(",")] if args.probes else None)

        def connected(endpoint, remote, session, other):
            n.log("[tunnel] direct path verified; starting peer authentication and TLS")
            def ready(mux):
                if args.events_json:
                    key = "target" if is_server else "listen"
                    value = mux.target if is_server else mux.listen
                    print(json.dumps({"version": 1, "event": "ready", key: n.addr_text(value)}), flush=True)
            asyncio.run(run_tunnel(endpoint, remote, session, args.id, other, is_server,
                                   secret, context, target, listen, on_ready=ready, rate=args.rate_kib * 1024,
                                   chunk=args.chunk, window=args.window, queue=args.queue,
                                   credit=args.credit, buffer_budget_mib=args.buffer_budget_mib))

        def start_nat_report(observer, samples):
            def report():
                try:
                    value = n.nat_behavior_from_samples(observer, samples)
                except (OSError, ValueError):
                    n.log("[{}] NAT mapping=unknown filtering=unknown type=unknown".format(args.id))
                    return
                n.log("[{}] NAT mapping={} filtering={} type={} samples=[{}]".format(
                    args.id, value["mapping"], value["filtering"], value["type"],
                    ",".join(n.addr_text(sample) for sample in value["samples"])))

            threading.Thread(target=report, name="nat-probe", daemon=True).start()

        result = n.run_peer(cfg, on_connected=connected, on_samples=start_nat_report)
        return 0 if result.connected else 2
    except KeyboardInterrupt:
        return 130
    except (OSError, ValueError, RuntimeError, asyncio.IncompleteReadError) as error:
        print("ERROR: {}".format(error), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
