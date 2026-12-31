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
positive integers are valid for these numeric preferences, except `rate_kib: 0`
disables pacing. The port range must fit IPv4 ports and span at least four ports.
The daemon limits punching to 512 sockets and 2,000 initiated probes/s per worker;
the round budget reserves three verification PINGs and can reduce fanout further.
Neither setting limits file throughput. The service logs reductions on stderr.

## Payload and queues

`chunk` (`--chunk`) defaults to 1,200 DATA bytes. The IPv4/UDP payload limit,
transport header and HMAC leave at most 65,422 DATA bytes. The optional lab
gateway has a smaller envelope. The framing maximum is not a safe Internet
packet size: allow 113 bytes of overhead on IPv4 without options. Large packets
may fragment or be dropped. The worker does not discover the path MTU or retry
with smaller packets. Use a larger size only if both peers and the path allow it.

`queue` (`--queue`) is a local packet count for each send and receive queue.
It defaults to 512, or the larger of 512 and the receive window when `window`
is set explicitly, subject to the local budget.

`buffer_budget_mib` (`--buffer-budget-mib`) is a positive integer, default 128.
Each worker applies its own budget independently to each queue and window.
For example, `--buffer-budget-mib 256` allows up to 256 MiB of payload per
buffer. The worker first limits the chunk so a 256-packet compatibility window
fits, then caps both default and explicit packet counts at the budget in bytes
divided by the local receive chunk size, rounded down. This does not reserve
memory or limit total process memory. Check `buffer_budget_mib` in worker stats;
it is separate from `udp_rcvbuf` and is not exchanged in HELLO. The negotiated
send size cannot exceed the peer's advertisement. A legacy peer may ignore an
advertisement above its supported range. Receive allowances never fall below
1,200 bytes, 256 packets and 1 MiB of credit for compatibility.

## Send windows

The optional `window` setting (`--window` on a standalone worker) limits the
adaptive send window to 1–65,535 packets, default 1,024. The authenticated HELLO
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
keeps the 1 MiB fallback. A fixed `credit` of 1–67,107,840 bytes disables
automatic sizing but still respects the peer limit. The receive side always
accepts at least the legacy 1 MiB.

Up to 16 streams each have a private allowance of at most 1 MiB; they share
one pool for the remainder of the negotiated ceiling. Shrinking the target
never cancels in-flight bytes. CREDIT follows TCP drain, not UDP confirmation.
Closing a stream frees its share. `stream_credit_pct` includes samples blocked
by the active target or shared pool as well as exhausted negotiated credit.

## Worker diagnostics

Each `[transport] stats` report contains a worker-specific `sample_epoch`,
increasing `sample_no` and elapsed `sample_ms`. Compare cumulative counters only
within one epoch. Reports are normally about two seconds apart.

- `tx_data_pps` excludes retries; `rx_data_pps` counts in-order delivery. The
  corresponding `*_payload_bps` values are **bytes** per second and
  `*_data_mean_bytes` is omitted when no DATA was sent or delivered. `tx_pps`
  and `rx_pps` include control traffic and count sends and HMAC checks.
- `cwnd_mean` and `cwnd_min` use the same roughly 50 ms samples as send states.
  `loop_lag_peak_ms` measures excess sampling delay. `loop_stalls` counts
  delays of at least 25 ms. `udp_rcvbuf` is the OS-reported receive buffer.
- `ack_wait_peak_ms` measures original, unpaused send-to-confirmation time;
  `slow_acks` counts waits reaching 75% of the original timeout.
  `ack_send_peak_ms` measures local preparation after authentication and before
  submitting the ACK. Peaks reset on each report; event counts are cumulative.
- `backoffs` counts congestion reductions. `tail_timeouts` counts timeouts at
  the last sent sequence with an empty queue. `sack_timeouts` counts timeouts
  with a higher sequence selectively acknowledged. `timeout_bursts` and
  `burst_packets` count runs of at least two adjacent sequences retried in one
  timer pass and their packets. These categories can overlap.
- `rx_open_gaps` and `rx_reordered` distinguish holes still open and late
  arrivals inside the 1,024-packet replay window. `rx_missing / rx_settled`
  measures packet numbers missing as they leave that window, including control
  traffic. `duplicate_data` counts already received DATA sequences arriving
  with fresh packet numbers. None of these counters proves physical path loss.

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
