"""Bounded reliable byte transport for the NAT4 experiment (not QUIC).

Selective acknowledgements, pacing, adaptive timeout, bounded slow start,
and authenticated keepalives. TLS in nat4_tunnel supplies confidentiality.
Only the already-punched UDP socket is used. Python 3.8+, standard library.
"""

import asyncio
import contextlib
import hashlib
import hmac
import math
import socket
import struct
import time
from dataclasses import dataclass

import nat4_demo as n

HEADER = struct.Struct("!4sB16sQQQQ")
MAGIC = b"N4R1"
DATA, ACK, HELLO, HELLO_ACK, PING, PONG = range(6)
# Baseline values. A peer that does not advertise its limits is assumed to use them.
CHUNK = 1200
WINDOW = 256
DEFAULT_WINDOW = 1024
QUEUE = 512
IO_BATCH = 8
# The selective-ack mask is one 64-bit header field, so only the first SACK_SPAN
# packets after the cumulative acknowledgement are reported individually.
SACK_SPAN = min(WINDOW, 64)
SACK_MASK = (1 << SACK_SPAN) - 1
REPLAY_SPAN = 1024
REPLAY_MASK = (1 << REPLAY_SPAN) - 1
FAST_RETRY_THRESHOLD = 3
MAX_CHUNK = 65535 - 20 - 8 - HEADER.size - 32
MAX_WINDOW = (1 << 16) - 1
DEFAULT_BUFFER_BUDGET_MIB = 128
INITIAL_CWND = 4
MIN_ADAPTIVE_WINDOW = 16
DELIVERY_INTERVAL = 0.05
BASE_RTT_LIFETIME = 10.0
# Per-stream credit of the multiplex layer above. It is advertised with the
# transport limits so both peers agree before any stream opens.
CREDIT_LIMIT = 1 << 20
MAX_CREDIT = ((1 << 16) - 1) << 10
# HELLO and HELLO_ACK carry the receive limits in the mask field behind this tag.
HELLO_TAG = 0x4E34


def window_credit(window, chunk):
    """Allow two payload windows, rounded up to the KiB units used in HELLO."""
    kib = (2 * window * chunk + 1023) // 1024
    return min(MAX_CREDIT, max(CREDIT_LIMIT, kib * 1024))


@dataclass
class Pending:
    data: bytes
    sent: float
    timeout: float
    retries: int = 0


class ReliableUDP(asyncio.DatagramProtocol):
    def __init__(self, remote, session, own_id, other_id, secret, is_server,
                 gateway=None, rate=512 * 1024, keepalive=5.0, idle_timeout=30.0,
                 send_hook=None, chunk=None, window=None, queue=None, credit=None,
                 buffer_budget_mib=DEFAULT_BUFFER_BUDGET_MIB):
        # rate == 0 disables the per-direction pacing cap; the congestion window still bounds it.
        if len(secret) != 32 or rate < 0 or keepalive <= 0 or idle_timeout <= keepalive:
            raise ValueError("invalid reliable transport options")
        if type(buffer_budget_mib) is not int or buffer_budget_mib < 1:
            raise ValueError("buffer_budget_mib must be a positive integer")
        self.buffer_budget_mib = buffer_budget_mib
        budget_bytes = buffer_budget_mib << 20
        # A configured value is a preference for sending. What this side accepts never
        # drops below the baseline, so a peer that does not negotiate keeps working;
        # a larger value also raises what this side accepts and advertises.
        max_chunk = MAX_CHUNK if not gateway else n.GATEWAY_PAYLOAD - HEADER.size - 32
        max_chunk = min(max_chunk, budget_bytes // WINDOW)
        self.preferred_chunk = CHUNK if chunk is None else max(1, min(max_chunk, int(chunk)))
        self.rx_chunk = max(CHUNK, self.preferred_chunk)
        capacity = budget_bytes // self.rx_chunk
        requested_window = DEFAULT_WINDOW if window is None else max(1, int(window))
        self.preferred_window = min(MAX_WINDOW, capacity, requested_window)
        self.rx_window = max(WINDOW, self.preferred_window)
        # Until the peer advertises its own limits, assume the baseline.
        self.peer_chunk, self.peer_window = CHUNK, WINDOW
        self.tx_chunk = min(self.preferred_chunk, self.peer_chunk)
        self.tx_window = min(self.preferred_window, self.peer_window)
        default_buffer = QUEUE if window is None else max(QUEUE, self.rx_window)
        self.buffer = min(capacity, default_buffer if queue is None else max(1, int(queue)))
        # The multiplex layer above follows the same pattern for its per-stream credit.
        self.auto_credit = credit is None
        self.preferred_credit = (window_credit(self.rx_window, self.rx_chunk) if self.auto_credit
                                 else max(1, min(MAX_CREDIT, int(credit))))
        self.rx_credit = max(CREDIT_LIMIT, self.preferred_credit)
        self.peer_credit = CREDIT_LIMIT
        self.tx_credit = min(self.preferred_credit, self.peer_credit)
        self.on_credit_change = None
        context = ("N4R1|" + session + "|" + "|".join(sorted((own_id, other_id)))).encode("ascii")
        self.tag = hashlib.sha256(context).digest()[:16]
        self.tx_key = hmac.new(secret, context + (b"nas" if is_server else b"client"), "sha256").digest()
        self.rx_key = hmac.new(secret, context + (b"client" if is_server else b"nas"), "sha256").digest()
        self.remote, self.gateway = remote, gateway
        self.rate, self.keepalive, self.idle_timeout = rate, keepalive, idle_timeout
        self.send_hook = send_hook  # Test-only deterministic loss/reorder injection.
        self.transport = None
        self._batch_socket = None
        self.runner = None
        self.ready = asyncio.Event()
        self.wakeup = asyncio.Event()
        self._readable = asyncio.Event()
        self._writable = asyncio.Event()
        self.error = None
        self.tx_queue = asyncio.Queue(self.buffer)
        self.rx_queue = asyncio.Queue(self.buffer)
        self.pending = {}
        self._next_retry = float("inf")
        self._fast_retry_at = float("inf")
        self.reorder = {}
        self._rx_sack = self._peer_sack = 0
        self.tx_next = self.rx_next = self.peer_ack = 0
        self.peer_paused = False
        self.packet_no = 0
        self.rx_packet_high = -1
        self.rx_packet_bits = 0
        self._unseen_packets = 0
        self.rx_reordered = self.duplicate_data = 0
        self.udp_rcvbuf = None
        self.active_window = min(WINDOW, self.tx_window)
        self.cwnd = min(float(INITIAL_CWND), self.active_window)
        self.ssthresh = float(self.tx_window)
        self._limited_until = 0
        self._last_backoff = float("-inf")
        self._base_rtt = None
        self._base_rtt_until = 0.0
        self._reset_delivery()
        self.srtt = None
        self.rttvar = 0.0
        self.rto = 0.3
        self.last_rx = time.monotonic()
        self.last_tx = self.last_rx
        self._last_data = self.last_tx
        self.tokens = float(CHUNK * 4)
        self.token_time = self.last_rx
        self.retransmissions = self.sent_bytes = self.received_bytes = 0
        self.fast_retransmissions = 0
        self.backoffs = self.tail_timeouts = self.sack_timeouts = 0
        self.timeout_bursts = self.burst_packets = 0
        self.slow_acks = 0
        self.ack_wait_peak = self.ack_send_peak = 0.0
        self.data_packets = 0
        self.hmac_checks = self.hmac_failures = 0
        self.rejected = 0

    def connection_made(self, transport):
        self.transport = transport
        with contextlib.suppress(AttributeError, NotImplementedError, OSError):
            size = transport.get_extra_info("socket").getsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF)
            if type(size) is int and size > 0:
                self.udp_rcvbuf = size
        try:
            self._batch_socket = transport.get_extra_info("socket").dup()
            self._batch_socket.setblocking(False)
        except (AttributeError, NotImplementedError, OSError):
            self._close_batch_socket()
        self.runner = asyncio.create_task(self._run())

    def _close_batch_socket(self):
        if self._batch_socket is not None:
            with contextlib.suppress(OSError):
                self._batch_socket.close()
            self._batch_socket = None

    def connection_lost(self, error):
        self.fail(error or ConnectionError("UDP transport closed"))

    def error_received(self, error):
        # A closed candidate port can produce an ICMP error on Windows. Once
        # established, authenticated keepalive timeout detects a broken path.
        if not n.transient(error):
            self.fail(error)

    def fail(self, error):
        if self.error is None:
            self.error = error
            self.wakeup.set()
            self._readable.set()
            self._writable.set()
            self._close_batch_socket()

    def _check(self):
        if self.error is not None:
            raise ConnectionError(str(self.error)) from self.error

    def _advertisement(self):
        """Encode the receive limits this side accepts for a HELLO or HELLO_ACK packet."""
        return ((self.rx_credit >> 10) << 48) | (HELLO_TAG << 32) | (self.rx_chunk << 16) | self.rx_window

    @property
    def active_credit(self):
        if not self.auto_credit:
            return self.tx_credit
        return min(self.tx_credit, window_credit(self.active_window, self.tx_chunk))

    def _set_active_window(self, window):
        self.active_window = window
        if self.on_credit_change is not None:
            self.on_credit_change(self.active_credit)

    def _learn_peer(self, mask):
        """Adopt the peer's receive limits from one HELLO or HELLO_ACK packet."""
        if self.ready.is_set():
            return
        if (mask >> 32) & 0xFFFF != HELLO_TAG:
            return  # An older peer puts a plain selective-ack mask in this field.
        chunk, window, credit_kib = (mask >> 16) & 0xFFFF, mask & 0xFFFF, mask >> 48
        # A peer that negotiates without a credit field keeps the baseline credit.
        credit = credit_kib << 10 if credit_kib else CREDIT_LIMIT
        if not (1 <= chunk <= MAX_CHUNK and 1 <= window <= MAX_WINDOW and 1 <= credit <= MAX_CREDIT):
            return
        if (chunk, window, credit) == (self.peer_chunk, self.peer_window, self.peer_credit):
            return
        self.peer_chunk, self.peer_window, self.peer_credit = chunk, window, credit
        # Only sending follows the peer; the receive limits stay as configured.
        old_window = self.tx_window
        self.tx_chunk = min(self.preferred_chunk, chunk)
        self.tx_window = min(self.preferred_window, window)
        self.tx_credit = min(self.preferred_credit, credit)
        if self.ssthresh == old_window or self.ssthresh > self.tx_window:
            self.ssthresh = float(self.tx_window)
        self._set_active_window(min(self.active_window, self.tx_window))
        self.cwnd = min(self.cwnd, self.active_window)
        self._reset_delivery()

    def _send(self, kind, seq=0, data=b""):
        if self.error is not None or self.transport is None:
            return
        if kind in (HELLO, HELLO_ACK):
            mask = self._advertisement()
        else:
            mask = self._rx_sack & SACK_MASK
        header = HEADER.pack(MAGIC, kind, self.tag, self.packet_no, seq, self.rx_next, mask)
        self.packet_no += 1
        if kind == DATA:
            self.data_packets += 1
        body = header + data
        packet = body + hmac.new(self.tx_key, body, "sha256").digest()
        target = self.remote
        if self.gateway:
            packet = ("TO " + n.addr_text(target) + "\n").encode("ascii") + packet
            target = self.gateway
        self.last_tx = time.monotonic()
        if self.send_hook:
            self.send_hook(self.transport.sendto, packet, target)
        else:
            self.transport.sendto(packet, target)

    def _fresh(self, packet_no):
        # A retransmission gets a new packet number but retains its data seq.
        if packet_no > self.rx_packet_high:
            shift = packet_no - self.rx_packet_high
            if shift > 1:
                self._unseen_packets += shift - 1
            self.rx_packet_bits = ((self.rx_packet_bits << min(shift, REPLAY_SPAN)) | 1) & REPLAY_MASK
            self.rx_packet_high = packet_no
            return True
        distance = self.rx_packet_high - packet_no
        if distance >= REPLAY_SPAN or self.rx_packet_bits & (1 << distance):
            return False
        self.rx_packet_bits |= 1 << distance
        self._unseen_packets -= 1
        self.rx_reordered += 1
        return True

    def datagram_received(self, packet, source):
        if self.error is not None:
            return
        self._receive_packet(packet, source)
        sock = self._batch_socket
        if sock is None:
            return
        for index in range(IO_BATCH - 1):
            if self.error is not None or self.rx_queue.full() or self.transport.is_closing():
                break
            try:
                packet, source = sock.recvfrom(65535)
            except (BlockingIOError, InterruptedError):
                break
            except OSError as error:
                self.error_received(error)
                break
            self._receive_packet(packet, source)

    def _receive_packet(self, packet, source):
        if self.gateway:
            if source != self.gateway:
                return
            wrapped = n.unpack(packet, "FROM")
            if wrapped is None:
                return
            source, packet = wrapped
        if source != self.remote or not HEADER.size + 32 <= len(packet) <= HEADER.size + self.rx_chunk + 32:
            return
        body, signature = packet[:-32], packet[-32:]
        self.hmac_checks += 1
        if not hmac.compare_digest(hmac.new(self.rx_key, body, "sha256").digest(), signature):
            self.hmac_failures += 1
            self.rejected += 1
            return
        magic, kind, tag, number, seq, ack, mask = HEADER.unpack(body[:HEADER.size])
        data = body[HEADER.size:]
        if magic != MAGIC or tag != self.tag or kind not in range(6) or not self._fresh(number):
            self.rejected += 1
            return
        if ack > self.tx_next or (kind == DATA and not data) or (kind != DATA and data):
            self.fail(ValueError("invalid authenticated transport frame"))
            return
        self.last_rx = time.monotonic()
        sack = mask
        if kind in (HELLO, HELLO_ACK):
            sack = 0  # This field carries the peer's receive limits instead.
            self._learn_peer(mask)
        was_paused = self.peer_paused
        if ack > self.peer_ack or sack:
            self._process_ack(ack, sack)
        if kind == HELLO:
            self._send(HELLO_ACK)
        elif kind == HELLO_ACK:
            self.ready.set()
        elif kind == PING:
            self._send(PONG)
        elif kind == DATA:
            if seq == self.rx_next and not self.reorder and not self.rx_queue.full():
                self._deliver(data)
            elif self.rx_next <= seq < self.rx_next + self.rx_window and seq not in self.reorder:
                self.reorder[seq] = data
                self._rx_sack |= 1 << (seq - self.rx_next)
                if seq == self.rx_next:
                    self._flush_received()
            elif seq < self.rx_next or seq in self.reorder:
                self.duplicate_data += 1
            self._send(ACK)
            turnaround = self.last_tx - self.last_rx
            if turnaround > self.ack_send_peak:
                self.ack_send_peak = turnaround
        if (kind in (HELLO, HELLO_ACK) or was_paused != self.peer_paused
                or (not self.peer_paused and (not self.tx_queue.empty() or self.last_rx >= self._next_retry
                                              or self.last_rx >= self._fast_retry_at))):
            self.wakeup.set()

    def _process_ack(self, ack, sack):
        """Align both masks to the newest cumulative ACK and consume only new evidence."""
        advance = ack - self.peer_ack
        if advance == 1 and not (sack or self._peer_sack or self.peer_paused):
            self._acknowledge(self.peer_ack, False)
            self.peer_ack = ack
            return
        if sack and self.tx_next - ack < SACK_SPAN:
            sack &= (1 << (self.tx_next - ack)) - 1
        paused = advance >= 0 and bool(sack & 1)
        blocked = self.peer_paused or paused
        if blocked:
            self._reset_delivery()
        if advance > 0:
            self._fast_retry_at = float("inf")
            self.peer_paused = False
            for confirmed in range(self.peer_ack, ack):
                if not self._peer_sack & 1:
                    self._acknowledge(confirmed, blocked)
                self._peer_sack >>= 1
            self.peer_ack = ack
        elif advance < 0:
            sack = sack >> -advance if -advance < SACK_SPAN else 0
        if paused:
            self.peer_paused = True
            self._fast_retry_at = float("inf")
        new = sack & ~self._peer_sack
        if not new and advance <= 0:
            return
        self._peer_sack |= new
        while new:
            bit = new & -new
            self._acknowledge(self.peer_ack + bit.bit_length() - 1, blocked)
            new ^= bit
        if self._peer_sack & 1:
            self._fast_retry_at = float("inf")
        elif self._peer_sack and not self.peer_paused:
            self._schedule_fast_retry()

    def _schedule_fast_retry(self):
        """Give reordered packets a short grace period before retrying the first hole."""
        if math.isfinite(self._fast_retry_at):
            return
        pending = self.pending.get(self.peer_ack)
        if pending is None or pending.retries or bin(self._peer_sack).count("1") < FAST_RETRY_THRESHOLD:
            return
        grace = min(0.025, max(0.01, (self.srtt or 0.04) / 4))
        if self.last_rx + grace < pending.sent + pending.timeout:
            self._fast_retry_at = self.last_rx + grace

    def _acknowledge(self, seq, blocked):
        pending = self.pending.pop(seq, None)
        if pending is None or pending.retries or blocked:
            return
        sample = self.last_rx - pending.sent
        if sample > self.ack_wait_peak:
            self.ack_wait_peak = sample
        if sample >= 0.75 * pending.timeout:
            self.slow_acks += 1
        if pending.sent < self._last_backoff:
            return
        sample = max(0.001, sample)
        if self.srtt is None:
            self.srtt, self.rttvar = sample, sample / 2
        else:
            self.rttvar = 0.75 * self.rttvar + 0.25 * abs(self.srtt - sample)
            self.srtt = 0.875 * self.srtt + 0.125 * sample
        self.rto = min(2.0, max(0.1, self.srtt + 4 * self.rttvar))
        if self._base_rtt is None or sample < self._base_rtt or self.last_rx >= self._base_rtt_until:
            self._base_rtt = sample
            self._base_rtt_until = self.last_rx + BASE_RTT_LIFETIME
        if seq >= self._limited_until and self.tx_queue.empty():
            self._sample_start = None
            return
        self._record_delivery(len(pending.data))
        if self.cwnd < self.ssthresh:
            self.cwnd = min(self.active_window, self.ssthresh, self.cwnd + 1.0)
        else:
            self.cwnd = min(self.active_window, self.cwnd + 1.0 / self.cwnd)

    def _reset_delivery(self):
        self._sample_start = None
        self._delivered = 0
        self.delivery_bps = 0.0

    def _record_delivery(self, size):
        """Estimate a window from clean ACKed payload, not individual ACK spacing."""
        if self._sample_start is None:
            self._sample_start = self.last_rx
            self._delivered = 0
            return
        self._delivered += size
        elapsed = self.last_rx - self._sample_start
        if elapsed < DELIVERY_INTERVAL or elapsed < self.srtt:
            return
        measured = self._delivered / elapsed
        if self.rate > 0:
            measured = min(measured, self.rate)
        self.delivery_bps = max(measured, 0.75 * self.delivery_bps + 0.25 * measured)
        target = math.ceil(2 * self.delivery_bps * self._base_rtt / self.tx_chunk)
        lower = max(MIN_ADAPTIVE_WINDOW, self.active_window - self.active_window // 4)
        self._set_active_window(min(self.tx_window, 2 * self.active_window, max(lower, target)))
        self._sample_start = self.last_rx
        self._delivered = 0

    def _deliver(self, chunk):
        self.rx_queue.put_nowait(chunk)
        self.received_bytes += len(chunk)
        self.rx_next += 1
        self._readable.set()

    def _flush_received(self):
        while self._rx_sack & 1 and not self.rx_queue.full():
            self._deliver(self.reorder.pop(self.rx_next))
            self._rx_sack >>= 1

    async def wait_ready(self, timeout=12):
        deadline = time.monotonic() + timeout
        while not self.ready.is_set():
            self._check()
            if time.monotonic() >= deadline:
                raise TimeoutError("peer authentication timed out; check both key directories and tunnel roles")
            await asyncio.sleep(0.03)

    async def write(self, data):
        # A single writer preserves byte-stream order; TLS bridge owns it.
        for offset in range(0, len(data), self.tx_chunk):
            while self.tx_queue.full():
                self._check()
                self._writable.clear()
                await self._writable.wait()
            self._check()
            self.tx_queue.put_nowait(data[offset:offset + self.tx_chunk])
            self.wakeup.set()

    async def read(self, *, coalesce=False):
        self._check()
        while self.rx_queue.empty():
            self._readable.clear()
            await self._readable.wait()
            self._check()
        data = self.rx_queue.get_nowait()
        if coalesce and not self.rx_queue.empty():
            chunks = [data]
            while len(chunks) < IO_BATCH and not self.rx_queue.empty():
                chunks.append(self.rx_queue.get_nowait())
            data = b"".join(chunks)
        if self.reorder:
            before = self.rx_next
            self._flush_received()
            if self.rx_next != before:
                self._send(ACK)
        return data

    def _retransmit(self, seq, pending, now, *, fast=False):
        """Share the retry budget and one congestion reduction per lost flight."""
        if pending.retries >= 10:
            raise TimeoutError("UDP retransmission budget exhausted")
        if pending.sent >= self._last_backoff:
            self._last_backoff = now
            self.backoffs += 1
            self.cwnd = min(self.active_window, max(2.0, self.cwnd / 2))
            self.ssthresh = self.cwnd
            self._reset_delivery()
        pending.retries += 1
        if fast:
            self.fast_retransmissions += 1
        else:
            if seq == self.tx_next - 1 and self.tx_queue.empty():
                self.tail_timeouts += 1
            if self.peer_ack <= seq < self.peer_ack + SACK_SPAN and self._peer_sack >> (seq - self.peer_ack + 1):
                self.sack_timeouts += 1
            pending.timeout = min(3.0, pending.timeout * 2)
        pending.sent = now
        self._send(DATA, seq, pending.data)
        if self.rate > 0:
            self.tokens -= len(pending.data)
        self.retransmissions += 1
        return now + pending.timeout

    def _retry_pending(self, now):
        next_retry = float("inf")
        previous, run = -2, 0
        for seq, pending in list(self.pending.items()):
            deadline = pending.sent + pending.timeout
            if self.rate > 0 and self.tokens < len(pending.data):
                deadline = max(deadline, now + (len(pending.data) - self.tokens) / self.rate)
            elif now >= deadline:
                deadline = self._retransmit(seq, pending, now)
                run = run + 1 if seq == previous + 1 else 1
                previous = seq
                if run == 2:
                    self.timeout_bursts += 1
                    self.burst_packets += 2
                elif run > 2:
                    self.burst_packets += 1
            next_retry = min(next_retry, deadline)
        return next_retry

    def _send_data(self, now):
        if self.peer_paused:
            return
        if now >= self._fast_retry_at:
            self._fast_retry_at = float("inf")
            gap = self.pending.get(self.peer_ack)
            if gap is not None and not gap.retries and now < gap.sent + gap.timeout:
                if self.rate > 0 and self.tokens < len(gap.data):
                    self._fast_retry_at = now + (len(gap.data) - self.tokens) / self.rate
                else:
                    deadline = self._retransmit(self.peer_ack, gap, now, fast=True)
                    self._next_retry = min(self._next_retry, deadline)
        if now >= self._next_retry:
            self._next_retry = self._retry_pending(now)
        if not self.pending and not self.tx_queue.empty() and now - self._last_data > max(1.0, self.rto):
            self.cwnd = min(self.cwnd, INITIAL_CWND)
            self._set_active_window(min(WINDOW, self.tx_window))
            self._base_rtt = None
            self._reset_delivery()
        while (not self.tx_queue.empty() and len(self.pending) < int(self.cwnd)
               and self.tx_next < self.peer_ack + self.active_window
               and (self.rate <= 0 or self.tokens >= self.tx_chunk)):
            data = self.tx_queue.get_nowait()
            self._last_data = now
            self.pending[self.tx_next] = Pending(data, now, self.rto)
            self._next_retry = min(self._next_retry, now + self.rto)
            self._send(DATA, self.tx_next, data)
            self.tx_next += 1
            self.sent_bytes += len(data)
            self.tokens -= len(data)
        if len(self.pending) >= int(self.cwnd) or self.tx_next >= self.peer_ack + self.active_window:
            self._limited_until = self.tx_next
        if self.tx_queue.qsize() <= self.buffer // 2:
            self._writable.set()

    async def _run(self):
        loop = asyncio.get_running_loop()
        timer = None

        def tick():
            nonlocal timer
            timer = None
            self.wakeup.set()

        try:
            hello_at = 0.0
            while self.error is None:
                self.wakeup.clear()
                now = time.monotonic()
                if self.rate > 0:
                    self.tokens = min(max(CHUNK * 8.0, self.tx_chunk), self.tokens + (now - self.token_time) * self.rate)
                    self.token_time = now
                if now - self.last_rx > self.idle_timeout:
                    raise TimeoutError("direct UDP path lost (no authenticated packets); restart both tunnel peers")
                if not self.ready.is_set():
                    if now >= hello_at:
                        self._send(HELLO)
                        hello_at = now + 0.3
                elif not self.peer_paused:
                    self._send_data(now)
                probe_interval = min(self.keepalive, 1.0) if self.peer_paused else self.keepalive
                if self.ready.is_set() and now - self.last_tx >= probe_interval:
                    self._send(PING)
                if timer is None:
                    timer = loop.call_later(0.01, tick)
                await self.wakeup.wait()
        except asyncio.CancelledError:
            pass
        except Exception as error:
            self.fail(error)
        finally:
            if timer is not None:
                timer.cancel()

    def send_state(self):
        """Describe the first constraint on sending the next queued data packet."""
        if self.tx_queue.empty():
            return "empty"
        if self.peer_paused:
            return "paused"
        if self.tx_next >= self.peer_ack + self.tx_window:
            return "window"
        if self.tx_next >= self.peer_ack + self.active_window:
            return "bdp"
        if len(self.pending) >= int(self.cwnd):
            return "cwnd"
        if self.rate > 0 and self.tokens < self.tx_chunk:
            return "rate"
        return "ready"

    def stats(self):
        """Current congestion, queue and counter state for periodic diagnostics."""
        open_gaps = min(self.rx_packet_high + 1, REPLAY_SPAN) - bin(self.rx_packet_bits).count("1")
        return {
            "cwnd": round(self.cwnd, 2),
            "cwnd_bytes": int(self.cwnd) * self.tx_chunk,
            "inflight": len(self.pending),
            "inflight_bytes": len(self.pending) * self.tx_chunk,
            "window": self.tx_window,
            "active_window": self.active_window,
            "ssthresh": round(self.ssthresh, 2),
            "delivery_bps": round(self.delivery_bps),
            "base_rtt_ms": None if self._base_rtt is None else round(self._base_rtt * 1000, 2),
            "max_inflight_bytes": self.tx_window * self.tx_chunk,
            "chunk": self.tx_chunk,
            "peer_chunk": self.peer_chunk,
            "peer_window": self.peer_window,
            "peer_paused": int(self.peer_paused),
            "rx_chunk": self.rx_chunk,
            "rx_window": self.rx_window,
            "credit": self.tx_credit,
            "active_credit": self.active_credit,
            "peer_credit": self.peer_credit,
            "rx_credit": self.rx_credit,
            "sack_span": SACK_SPAN,
            "queue": self.buffer,
            "buffer_budget_mib": self.buffer_budget_mib,
            "rate": self.rate,
            "keepalive": self.keepalive,
            "idle_timeout": self.idle_timeout,
            "srtt_ms": None if self.srtt is None else round(self.srtt * 1000, 2),
            "rttvar_ms": round(self.rttvar * 1000, 2),
            "rto_ms": round(self.rto * 1000, 1),
            "retransmissions": self.retransmissions,
            "fast_retransmissions": self.fast_retransmissions,
            "backoffs": self.backoffs,
            "tail_timeouts": self.tail_timeouts,
            "sack_timeouts": self.sack_timeouts,
            "timeout_bursts": self.timeout_bursts,
            "burst_packets": self.burst_packets,
            "slow_acks": self.slow_acks,
            "udp_rcvbuf": self.udp_rcvbuf,
            "rx_missing": self._unseen_packets - open_gaps,
            "rx_settled": max(0, self.rx_packet_high + 1 - REPLAY_SPAN),
            "rx_open_gaps": open_gaps,
            "rx_reordered": self.rx_reordered,
            "duplicate_data": self.duplicate_data,
            "data_packets": self.data_packets,
            "sent_bytes": self.sent_bytes,
            "received_bytes": self.received_bytes,
            "tx_queue": self.tx_queue.qsize(),
            "rx_queue": self.rx_queue.qsize(),
            "reorder": len(self.reorder),
            "hmac_checks": self.hmac_checks,
            "hmac_failures": self.hmac_failures,
            "rejected": self.rejected,
        }

    async def close(self):
        self.fail(ConnectionError("tunnel closed"))
        if self.runner:
            self.runner.cancel()
            await asyncio.gather(self.runner, return_exceptions=True)
        if self.transport:
            self.transport.close()


async def attach(endpoint, remote, session, own_id, other_id, secret, is_server, **options):
    protocol = ReliableUDP(remote, session, own_id, other_id, secret, is_server,
                           gateway=endpoint.gateway, **options)
    # The asyncio transport takes ownership of the ORIGINAL punched socket.
    await asyncio.get_running_loop().create_datagram_endpoint(lambda: protocol, sock=endpoint.sock)
    return protocol
