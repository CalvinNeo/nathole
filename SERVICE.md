# Persistent tunnel service

`nat4_tunnel.py daemon` runs independently of any application. It supervises one
`serve` or `connect` worker per configured peer, waits for peers across coordinator
timeouts, and restarts failed workers with bounded exponential backoff and jitter.
Existing `keygen`, `serve`, and `connect` commands retain their behavior.

Keep `nat4_service.py` alongside the three existing Python modules. Python 3.8+
and the standard library are sufficient at runtime. Credential generation still
requires OpenSSL on the machine running `keygen`.

```json
{
  "version": 1,
  "retry": {"initial_seconds": 1, "max_seconds": 30},
  "peers": [{
    "name": "laptop",
    "role": "serve",
    "server": "203.0.113.10:40000",
    "room": "my-private-pair",
    "id": "nas",
    "keys": "./tunnel-keys/nas",
    "target": "127.0.0.1:5005"
  }]
}
```

Run `python -u nat4_tunnel.py daemon --config service.json`. Relative credential
paths resolve against the configuration file. Use a distinct room and credential
bundle for each device. A client peer uses `role: "connect"`, `id: "client"`, its
client credentials, and `listen: "127.0.0.1:0"` (an automatically assigned port).
At most 32 peers are allowed. `strategy`, `fanout`, `pps`, `rate_kib`, `port_min`,
`port_max`, and a three-element `probes` array are optional per-peer settings. Only
the lower bounds and the port range are hard requirements; a value above what a
layer can honour is clamped and reported on stderr instead of failing the peer.

## Send windows

The optional `window` setting (`--window` on a standalone worker) limits the
adaptive send window to 1–1,024 packets, default 1,024. The authenticated HELLO
exchange can lower this limit. A peer without an advertisement is assumed to
accept 256 packets. This changes neither the packet format nor the immediate
authenticated ACK for each accepted DATA packet.

`window` in the worker statistics is the negotiated ceiling, not a burst size.
`cwnd` starts at up to four packets, grows by one per new eligible confirmation
below `ssthresh`, then by `1/cwnd`. A fast or timed retry cuts the window and
threshold once per affected flight, even if pacing splits the retries across ticks.
After an idle interval longer than both one second and the retransmission
timeout, a drained sender restarts with at most four packets.

`active_window` starts at up to 256 packets. The sender samples clean payload
delivery over at least 50 ms and one smoothed RTT. It targets twice the product
of `delivery_bps` (bytes per second) and `base_rtt_ms` (converted to seconds),
divided by the negotiated payload size. The low RTT estimate expires after
10 seconds. Each update can double the limit or shrink it by up to a quarter;
the 16-packet floor never overrides a smaller negotiated maximum. Retries and
receiver pauses interrupt sampling. `send_bdp_pct` counts samples limited by
the adaptive window rather than the negotiated ceiling (`send_window_pct`).

## Recovery and credit

The receive bitmap covers the bounded reorder window. Only its first 64 bits
go into each immediate authenticated ACK. Repeated or overlapping reports do
not count the same packet twice. Three distinct later confirmations can trigger
one fast retry of the first outstanding gap after a 10–25 ms reordering grace
period. A paused receiver suppresses retries. `fast_retransmissions` counts
the early retries included in `retransmissions`; timeout recovery remains in
effect and both paths share pacing and the ten-retry budget per packet.

Omit `credit` (`--credit` on a worker) to advertise two receive windows of
payload rounded up to KiB, with a minimum of 1 MiB. `active_credit` follows
twice the active send window with the same rounding and floor, capped at
`credit`, the negotiated per-stream ceiling. A peer without a credit field
keeps the 1 MiB fallback. A fixed `credit` of 1–16,777,216 bytes disables
automatic sizing but still respects the peer limit. The receive side always
accepts at least the legacy 1 MiB.

Up to 16 streams each have a private allowance of at most 1 MiB; they share
one pool for the remainder of the negotiated ceiling. Shrinking the target
never cancels in-flight bytes. CREDIT follows TCP drain, not UDP confirmation.
Closing a stream frees its share. `stream_credit_pct` includes samples blocked
by the active target or shared pool as well as exhausted negotiated credit.

## Embedding in an application

Launch the daemon as a child process with `--control-stdio`, piping stdin and
stdout. Stderr contains human-readable tunnel logs. Stdout contains JSON lines
with `version: 1` and an `event` field:

- `started`: configuration validated and supervision started.
- `peer_starting`: worker `name` and `pid`.
- `peer_ready`: authenticated tunnel `name` and TCP `endpoint`.
- `peer_retry`: worker `name`, `exit_code`, and `retry_seconds`.
- `peer_removed`, `reloaded`, `status`, `command_failed`, `stopped`.

Send one JSON object per line on stdin:

```json
{"id":"update-1","command":"reload"}
{"id":"check-1","command":"status"}
{"command":"stop"}
```

Replace the configuration file atomically before `reload`. The complete new
configuration and credentials are validated before changing workers. Unchanged
peers keep their live connections; removed or changed peers are stopped and
reaped. Invalid updates return `command_failed` without disrupting current peers.
`status` includes readiness, PID, and endpoint for each peer. An empty peer array
is valid, allowing an application to enroll its first device later. Request IDs
are echoed in replies. Credential bytes are never included in events.

Closing stdin stops the daemon and all its workers, including when the parent
process exits. SIGINT/SIGTERM also stop supervision. On Windows, use the stop
command or EOF for graceful shutdown; forcibly terminating the daemon bypasses
Python cleanup. Applications should keep ownership of the stdin pipe and close
it before resorting to process termination.

Reconnection creates a new tunnel. Interrupted TCP streams and application file
transfers are not resumed or replayed. A `connect` listener using port 0 may receive
a new port after reconnecting; use the new `peer_ready` endpoint. This service
does not add relay fallback, remote enrollment, or an unauthenticated network
administration port. The embedding application owns enrollment authorization and
credential storage.

Run `python -B -m unittest -v test_nat4_service test_nat4_tunnel` for service and
tunnel coverage, including real-process reload, retries, EOF shutdown, and data
forwarding.
