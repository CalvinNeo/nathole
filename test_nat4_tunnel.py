"""Local-only tunnel tests: loss/reorder, TLS authentication and WebDAV data.

Python 3.8+, no pip packages. OpenSSL is needed to generate temporary test keys.
Set NAT4_TEST_KEYS to reuse a previously generated test key directory.
"""

import asyncio
import base64
import contextlib
import hashlib
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import os
from pathlib import Path
import queue
import secrets
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import unittest
from contextlib import ExitStack
from unittest.mock import Mock, patch

import nat4_demo as n
import nat4_rudp as r
import nat4_tunnel as t


class LossyWire:
    def __init__(self):
        self.dropped = set()
        self.count = 0
        self.observed = bytearray()

    def __call__(self, send, data, target):
        self.count += 1
        self.observed.extend(data)
        _, kind, _, number, seq, _, _ = r.HEADER.unpack(data[:r.HEADER.size])
        if kind == r.DATA and seq % 13 == 1 and seq not in self.dropped:
            self.dropped.add(seq)
            return
        if kind == r.ACK and number % 11 == 0:
            return
        loop = asyncio.get_running_loop()
        if number % 7 == 0:
            loop.call_later(0.015, send, data, target)
        else:
            send(data, target)
        if number % 17 == 0:
            loop.call_later(0.01, send, data, target)


def loopback_address(endpoint):
    return "127.0.0.1", endpoint.sock.getsockname()[1]


class TrackedPending(dict):
    scans = 0

    def items(self):
        self.scans += 1
        return super().items()


class DiagnosticsTests(unittest.IsolatedAsyncioTestCase):
    async def test_send_samples_classify_queued_data_and_reset_each_interval(self):
        channel = r.ReliableUDP(("127.0.0.1", 1), "test", "nas", "client", b"k" * 32, True)
        sampler = t.TunnelSampler(channel)
        mux = t.Multiplexer(None, None, True)
        stream = t.Stream(mux, 1)
        mux.streams[1] = stream
        sampler.sample(mux)
        self.assertNotIn("send_samples", sampler.collect())
        channel.ready.set()
        sampler.sample(mux)
        channel.tx_queue.put_nowait(b"data")
        sampler.sample(mux)
        channel.tokens = 0
        sampler.sample(mux)
        channel.pending = dict.fromkeys(range(int(channel.cwnd)))
        sampler.sample(mux)
        channel.tx_next = channel.tx_window
        stream.credit = 0
        sampler.sample(mux)
        channel.peer_paused = True
        sampler.sample(mux)
        values = sampler.collect()
        self.assertEqual(values["send_samples"], 6)
        for state in ("empty", "ready", "rate", "cwnd", "window", "paused"):
            self.assertEqual(values["send_" + state + "_pct"], 16.7)
        self.assertEqual(values["stream_credit_pct"], 33.3)
        stream.tx_fin = True
        sampler.sample(mux)
        values = sampler.collect()
        self.assertEqual(values["send_samples"], 1)
        self.assertEqual(values["send_paused_pct"], 100)
        self.assertEqual(values["send_window_pct"], 0)
        self.assertEqual(values["stream_credit_pct"], 0)
        channel.peer_paused = False
        channel.active_window = channel.tx_next = 32
        sampler.sample(mux)
        values = sampler.collect()
        self.assertEqual(values["send_bdp_pct"], 100)
        self.assertEqual(values["send_window_pct"], 0)

    async def test_worker_cpu_and_packet_rates_use_actual_elapsed_time(self):
        channel = r.ReliableUDP(("127.0.0.1", 1), "test", "nas", "client", b"k" * 32, True)
        with patch.object(t, "time") as clock:
            clock.monotonic.side_effect = [10, 14, 15]
            clock.process_time.side_effect = [1, 4, 4.5]
            sampler = t.TunnelSampler(channel)
            channel.packet_no, channel.hmac_checks = 400, 360
            channel.data_packets, channel.retransmissions, channel.sent_bytes = 210, 10, 180000
            channel.rx_next, channel.received_bytes = 120, 132000
            first = sampler.collect()
            channel.packet_no += 3
            second = sampler.collect()
        self.assertEqual((first["worker_cpu_percent"], first["tx_pps"], first["rx_pps"]), (75, 100, 90))
        self.assertEqual((second["worker_cpu_percent"], second["tx_pps"], second["rx_pps"]), (50, 3, 0))
        self.assertEqual((first["tx_data_pps"], first["tx_data_mean_bytes"], first["tx_payload_bps"]), (50, 900, 45000))
        self.assertEqual((first["rx_data_pps"], first["rx_data_mean_bytes"], first["rx_payload_bps"]), (30, 1100, 33000))
        self.assertEqual((second["tx_data_pps"], second["rx_data_pps"]), (0, 0))
        self.assertNotIn("tx_data_mean_bytes", second)
        self.assertNotIn("rx_data_mean_bytes", second)

    async def test_sampling_peaks_reset_but_epoch_and_stall_count_persist(self):
        channel = r.ReliableUDP(("127.0.0.1", 1), "test", "nas", "client", b"k" * 32, True)
        with patch.object(t, "time") as clock:
            clock.monotonic.side_effect = [10, 10.5, 10.55, 10.65, 10.65, 10.70, 10.70]
            clock.process_time.return_value = 1
            sampler = t.TunnelSampler(channel)
            sampler.sample(None)
            channel.ready.set()
            channel.cwnd = 8.0
            sampler.sample(None)
            channel.cwnd = 4.0
            channel.ack_wait_peak, channel.ack_send_peak = 0.125, 0.00025
            sampler.sample(None)
            first = sampler.collect()
            sampler.sample(None)
            second = sampler.collect()
        self.assertEqual(first["sample_epoch"], second["sample_epoch"])
        self.assertEqual((first["sample_no"], second["sample_no"], first["sample_ms"], second["sample_ms"]), (1, 2, 650, 50))
        self.assertEqual((first["loop_lag_peak_ms"], first["loop_stalls"], second["loop_stalls"]), (50, 1, 1))
        self.assertEqual((first["cwnd_mean"], first["cwnd_min"], second["cwnd_mean"]), (6, 4, 4))
        self.assertEqual((first["ack_wait_peak_ms"], first["ack_send_peak_ms"]), (125, 0.25))
        self.assertEqual((second["ack_wait_peak_ms"], second["ack_send_peak_ms"], second["loop_lag_peak_ms"]), (0, 0, 0))


class WindowControlTests(unittest.IsolatedAsyncioTestCase):
    def sender(self, rate=0, **options):
        return r.ReliableUDP(("127.0.0.1", 1), "test", "nas", "client", b"k" * 32, True,
                             rate=rate, **options)

    def confirm(self, channel, end, now):
        channel.last_rx = now
        for seq in range(channel.peer_ack, end):
            channel._acknowledge(seq, False)
        channel.peer_ack = end

    async def test_replay_window_separates_late_and_aged_out_packets_without_reaccepting_replays(self):
        receiver = self.sender()
        self.assertTrue(receiver._fresh(0))
        self.assertTrue(receiver._fresh(3))
        self.assertEqual(receiver.stats()["rx_open_gaps"], 2)
        self.assertTrue(receiver._fresh(1))
        self.assertFalse(receiver._fresh(1))
        self.assertEqual((receiver.stats()["rx_reordered"], receiver.stats()["rx_missing"]), (1, 0))
        for number in range(4, r.REPLAY_SPAN + 3):
            self.assertTrue(receiver._fresh(number))
        self.assertFalse(receiver._fresh(2))
        stats = receiver.stats()
        self.assertEqual((stats["rx_open_gaps"], stats["rx_missing"], stats["rx_settled"]), (0, 1, 3))
        self.assertTrue(receiver._fresh(3 * r.REPLAY_SPAN + 2))
        stats = receiver.stats()
        self.assertEqual((stats["rx_open_gaps"], stats["rx_missing"]), (r.REPLAY_SPAN - 1, r.REPLAY_SPAN + 1))

    async def test_socket_receive_buffer_is_optional_and_does_not_require_batch_support(self):
        for supported in (False, True):
            receiver = self.sender()
            transport = Mock()
            sock = transport.get_extra_info.return_value
            sock.dup.side_effect = NotImplementedError
            if supported:
                sock.getsockopt.return_value = 123456
            else:
                sock.getsockopt.side_effect = OSError("not available")
            receiver.connection_made(transport)
            try:
                self.assertIsNone(receiver._batch_socket)
                self.assertEqual(receiver.stats()["udp_rcvbuf"], 123456 if supported else None)
                sock.getsockopt.assert_called_once_with(socket.SOL_SOCKET, socket.SO_RCVBUF)
            finally:
                await receiver.close()

    async def test_transport_preferences_follow_framing_and_per_buffer_budget(self):
        small = self.sender(chunk=1, window=1, queue=1, credit=1)
        self.assertEqual((small.tx_chunk, small.tx_window, small.buffer, small.active_credit), (1, 1, 1, 1))
        self.assertEqual((small.rx_chunk, small.rx_window, small.rx_credit), (r.CHUNK, r.WINDOW, r.CREDIT_LIMIT))
        large = self.sender(chunk=9000, window=4096, queue=1000000, credit=32 << 20)
        large._learn_peer(large._advertisement())
        self.assertEqual((large.tx_chunk, large.tx_window, large.tx_credit), (9000, 4096, 32 << 20))
        self.assertEqual(large.stats()["buffer_budget_mib"], 128)
        self.assertEqual(large.buffer, (128 << 20) // 9000)
        largest = self.sender(chunk=999999, window=999999, credit=999999999)
        self.assertEqual(largest.rx_chunk + r.HEADER.size + 32 + 28, 65535)
        self.assertLessEqual(largest.rx_chunk * largest.rx_window, 128 << 20)
        self.assertLessEqual(largest._advertisement().bit_length(), 64)
        self.assertEqual(largest.rx_credit, 65535 * 1024)
        simulated = self.sender(chunk=999999, gateway=("127.0.0.1", 2))
        self.assertEqual(simulated.rx_chunk + r.HEADER.size + 32, n.GATEWAY_PAYLOAD)

    async def test_small_budget_also_bounds_defaults_and_preserves_the_legacy_receive_window(self):
        default = self.sender(buffer_budget_mib=1)
        self.assertEqual((default.rx_chunk, default.rx_window, default.buffer), (1200, (1 << 20) // 1200, 512))
        small = self.sender(buffer_budget_mib=1, chunk=r.MAX_CHUNK)
        self.assertEqual((small.rx_chunk, small.rx_window, small.buffer), (4096, 256, 256))
        self.assertEqual((small.tx_queue.maxsize, small.rx_queue.maxsize), (256, 256))
        self.assertEqual(small.stats()["buffer_budget_mib"], 1)
        small._learn_peer(self.sender(chunk=r.MAX_CHUNK)._advertisement())
        self.assertEqual((small.tx_chunk, small.tx_window), (4096, 256))
        for invalid in (0, -1, True, 1.5, "128", None):
            with self.subTest(invalid=invalid), self.assertRaisesRegex(ValueError, "buffer_budget_mib"):
                self.sender(buffer_budget_mib=invalid)

    async def test_larger_budget_is_local_and_does_not_override_peer_or_wire_limits(self):
        sender = self.sender(buffer_budget_mib=256, chunk=9000, queue=100000, window=50000)
        capacity = (256 << 20) // 9000
        self.assertEqual((sender.rx_window, sender.buffer), (capacity, capacity))
        peer = self.sender(buffer_budget_mib=64, chunk=9000, queue=100, window=50000)
        sender._learn_peer(peer._advertisement())
        self.assertEqual(sender.tx_window, (64 << 20) // 9000)
        self.assertEqual((sender.buffer, peer.buffer), (capacity, 100))
        self.assertEqual(sender.stats()["buffer_budget_mib"], 256)
        self.assertEqual(self.sender(buffer_budget_mib=512, window=100000).rx_window, r.MAX_WINDOW)

    async def test_receive_mask_rolls_high_offsets_into_view_without_scanning_reorder(self):
        class NoScan(dict):
            def __iter__(self):
                raise AssertionError("scanned the reorder buffer")

        receiver = self.sender(queue=1)
        receiver.reorder = NoScan()
        receiver.transport = Mock()
        replies = []
        receiver.send_hook = lambda send, packet, target: replies.append(r.HEADER.unpack_from(packet)[5:])
        sender = r.ReliableUDP(receiver.remote, "test", "client", "nas", b"k" * 32, False)
        sender.transport = Mock()
        sender.transport.sendto = receiver._receive_packet
        for seq, data in ((receiver.rx_window, b"outside"), (receiver.rx_window - 1, b"last"),
                          (64, b"far"), (2, b"two"), (0, b"zero"), (1, b"one"), (1, b"duplicate")):
            sender._send(r.DATA, seq, data)
        high = 1 << 63
        self.assertEqual(replies, [(0, 0), (0, 0), (0, 0), (0, 4), (1, high | 2),
                                   (1, high | 3), (1, high | 3)])
        self.assertEqual(await receiver.read(), b"zero")
        self.assertEqual(replies[-1], (2, (high >> 1) | 1))
        self.assertEqual(await receiver.read(), b"one")
        self.assertEqual(replies[-1], (3, high >> 2))
        self.assertEqual(await receiver.read(), b"two")
        self.assertEqual(len(receiver.reorder), 2)
        self.assertEqual(receiver.stats()["duplicate_data"], 1)
        self.assertEqual(receiver._rx_sack.bit_length(), receiver.rx_window - receiver.rx_next)

    async def flight(self, size=4, rate=0):
        sender = self.sender(rate=rate)
        sender.transport = Mock()
        sender.pending = TrackedPending()
        sender.cwnd = float(size)
        await sender.write(b"x" * size * r.CHUNK)
        sender._send_data(1.0)
        sender.last_rx = 1.03125
        return sender

    async def test_timeout_patterns_are_overlapping_evidence_not_a_loss_count(self):
        sender = await self.flight(6)
        sender._process_ack(0, 1 << 2)
        sender._send_data(1.31)
        stats = sender.stats()
        self.assertEqual((stats["retransmissions"], stats["fast_retransmissions"], stats["backoffs"]), (5, 0, 1))
        self.assertEqual((stats["tail_timeouts"], stats["sack_timeouts"]), (1, 2))
        self.assertEqual((stats["timeout_bursts"], stats["burst_packets"]), (2, 5))
        sender = await self.flight(1)
        await sender.write(b"queued")
        sender._send_data(1.31)
        self.assertEqual((sender.tail_timeouts, sender.timeout_bursts), (0, 0))

    async def test_slow_ack_only_counts_original_unblocked_confirmations(self):
        sender = await self.flight(4)
        sender.last_rx = 1.25
        sender._process_ack(1, 0)
        sender.last_rx = 1.28
        sender._acknowledge(1, True)
        sender.pending[2].retries = 1
        sender._acknowledge(2, False)
        self.assertEqual((sender.ack_wait_peak, sender.slow_acks), (0.25, 1))

    async def test_authenticated_ack_preparation_uses_existing_packet_timestamps(self):
        receiver = self.sender()
        receiver.transport = Mock()
        sender = r.ReliableUDP(receiver.remote, "test", "client", "nas", b"k" * 32, False)
        sender.transport = Mock()
        sender.transport.sendto = receiver._receive_packet
        with patch.object(r, "time") as clock:
            clock.monotonic.side_effect = [1, 1.25, 1.28125]
            sender._send(r.DATA, 0, b"data")
        self.assertEqual(receiver.ack_send_peak, 0.03125)
        self.assertEqual(r.HEADER.unpack_from(receiver.transport.sendto.call_args.args[0])[1], r.ACK)

    async def test_fast_retry_counts_unique_sent_packets_once_then_falls_back_to_timeout(self):
        sender = await self.flight()
        with patch.object(sender, "_acknowledge", wraps=sender._acknowledge) as confirm:
            for repeat in range(5):
                sender._process_ack(0, (1 << 63) | 0b110)
            self.assertEqual(confirm.call_count, 2)
            self.assertEqual(sender._fast_retry_at, float("inf"))
            sender._process_ack(0, 0b1110)
            self.assertEqual(confirm.call_count, 3)
        self.assertTrue(sender.tx_queue.empty())
        deadline = sender._fast_retry_at
        self.assertTrue(sender.last_rx < deadline < 1.3)
        sender._send_data(deadline - 0.001)
        self.assertEqual(sender.retransmissions, 0)
        sender._send_data(deadline)
        self.assertEqual((sender.fast_retransmissions, sender.retransmissions), (1, 1))
        self.assertEqual(sender.pending.scans, 0)
        self.assertEqual((sender.cwnd, sender.ssthresh), (3.5, 3.5))
        retried = sender.transport.sendto.call_args.args[0]
        self.assertEqual(r.HEADER.unpack_from(retried)[3:5], (4, 0))
        sender._process_ack(0, 0b1110)
        sender._send_data(1.3)
        self.assertEqual(sender.retransmissions, 1)
        sender._send_data(deadline + 0.3)
        self.assertEqual((sender.stats()["fast_retransmissions"], sender.retransmissions), (1, 2))
        self.assertEqual(sender.pending[0].timeout, 0.6)
        timing = sender.srtt, sender.rttvar
        sender.last_rx = 1.5
        sender._process_ack(4, 0)
        self.assertEqual((sender.srtt, sender.rttvar), timing)
        self.assertFalse(sender.pending)

    async def test_fast_retry_cancels_on_reordering_or_pause_and_respects_pacing(self):
        for paused in (False, True):
            sender = await self.flight()
            sender._process_ack(0, 0b1110)
            deadline = sender._fast_retry_at
            if paused:
                sender._process_ack(0, 0b1111)
                self.assertTrue(sender.peer_paused)
            else:
                sender._process_ack(4, 0)
            sender._send_data(deadline)
            self.assertEqual(sender.retransmissions, 0)
            self.assertEqual(sender._fast_retry_at, float("inf"))
        sender = await self.flight(rate=10 * r.CHUNK)
        sender._process_ack(0, 0b1110)
        deadline = sender._fast_retry_at
        sender._send_data(deadline)
        self.assertEqual(sender.retransmissions, 0)
        self.assertAlmostEqual(sender._fast_retry_at, deadline + 0.1)
        sender.tokens = r.CHUNK
        sender._send_data(sender._fast_retry_at)
        self.assertEqual((sender.fast_retransmissions, sender.tokens), (1, 0))

    async def test_fast_retry_follows_the_first_unconfirmed_gap_across_mask_shifts(self):
        sender = await self.flight(7)
        sender._process_ack(0, 0b1111010)
        self.assertEqual(set(sender.pending), {0, 2})
        sender._send_data(sender._fast_retry_at)
        self.assertEqual((sender.pending[0].retries, sender.pending[2].retries), (1, 0))
        reduced = sender.cwnd
        sender.last_rx = 1.0625
        sender._process_ack(2, 0)
        self.assertEqual(sender._peer_sack, 0b11110)
        sender._process_ack(0, 0b1111011)
        self.assertFalse(sender.peer_paused)
        self.assertTrue(sender.last_rx < sender._fast_retry_at < 1.3)
        sender._send_data(sender._fast_retry_at)
        self.assertEqual((sender.fast_retransmissions, sender.cwnd), (2, reduced))
        self.assertEqual(sender.pending.scans, 0)

    async def test_auto_credit_negotiates_in_kib_without_raising_legacy_or_fixed_limits(self):
        sender = self.sender()
        peer = self.sender()
        ceiling = 2 * r.DEFAULT_WINDOW * r.CHUNK
        self.assertEqual(sender.rx_credit, ceiling)
        self.assertEqual(sender.tx_credit, r.CREDIT_LIMIT)
        sender._learn_peer(peer._advertisement() & ((1 << 48) - 1))
        self.assertEqual((sender.tx_window, sender.tx_credit), (r.DEFAULT_WINDOW, r.CREDIT_LIMIT))
        sender._learn_peer(peer._advertisement())
        self.assertEqual((sender.tx_credit, sender.active_credit), (ceiling, r.CREDIT_LIMIT))
        sender._set_active_window(513)
        self.assertEqual(sender.active_credit % 1024, 0)
        self.assertTrue(0 <= sender.active_credit - 2 * 513 * r.CHUNK < 1024)
        sender._set_active_window(sender.tx_window)
        self.assertEqual(sender.stats()["active_credit"], ceiling)
        sender.ready.set()
        sender._learn_peer(self.sender(window=256)._advertisement())
        self.assertEqual((sender.tx_window, sender.tx_credit), (r.DEFAULT_WINDOW, ceiling))
        for fixed in (65536, r.CREDIT_LIMIT, r.MAX_CREDIT):
            sender = self.sender(credit=fixed)
            sender._learn_peer(peer._advertisement())
            self.assertEqual(sender.rx_credit, max(r.CREDIT_LIMIT, fixed))
            self.assertEqual(sender.active_credit, min(fixed, ceiling))

    async def test_full_flights_double_then_use_additive_increase(self):
        sender = self.sender(window=12)
        sender.ssthresh = 8.0
        await sender.write(b"x" * (20 * r.CHUNK))
        sender._send_data(0.0)
        self.assertEqual(sender.tx_next, 4)
        self.confirm(sender, 4, 0.01)
        self.assertEqual(sender.cwnd, 8.0)
        sender._send_data(0.01)
        self.assertEqual(len(sender.pending), 8)
        self.confirm(sender, 5, 0.02)
        self.assertEqual(sender.cwnd, 8.125)

    async def test_window_grows_only_after_negotiation_and_a_full_delivery_interval(self):
        sender = self.sender()
        sender._learn_peer(0)
        self.assertEqual((sender.tx_window, sender.active_window), (r.WINDOW, r.WINDOW))
        sender._learn_peer(sender._advertisement())
        self.assertEqual((sender.tx_window, sender.active_window), (r.DEFAULT_WINDOW, r.WINDOW))
        self.assertEqual(sender.ssthresh, r.DEFAULT_WINDOW)
        sender.cwnd = float(r.WINDOW)
        await sender.write(b"x" * (2 * r.WINDOW * r.CHUNK))
        sender._send_data(0.0)
        self.assertEqual(sender.send_state(), "bdp")
        self.confirm(sender, r.WINDOW, 0.0625)
        self.assertEqual(sender.active_window, r.WINDOW)
        sender._send_data(0.0625)
        self.confirm(sender, r.WINDOW + 1, 0.125)
        self.assertEqual(sender.delivery_bps, r.WINDOW * r.CHUNK / 0.0625)
        self.assertEqual(sender.active_window, 2 * r.WINDOW)
        self.assertEqual(sender.cwnd, r.WINDOW + 1)
        self.assertEqual(sender.stats()["base_rtt_ms"], 62.5)
        sender._learn_peer(self.sender(window=256)._advertisement())
        self.assertEqual((sender.active_window, sender.cwnd, sender.ssthresh), (256, 256, 256))
        self.assertEqual(sender.delivery_bps, 0)

    async def test_pacing_caps_delivery_and_a_small_peer_limit_beats_the_floor(self):
        sender = self.sender(rate=64 * r.CHUNK)
        sender.srtt = sender._base_rtt = 0.0625
        sender.last_rx = 0.0
        sender._record_delivery(r.CHUNK)
        for interval in range(16):
            for packet in range(15):
                sender._record_delivery(r.CHUNK)
            sender.last_rx += 0.0625
            sender._record_delivery(r.CHUNK)
            if interval == 0:
                self.assertEqual(sender.active_window, 192)
        self.assertEqual(sender.delivery_bps, sender.rate)
        self.assertEqual(sender.active_window, r.MIN_ADAPTIVE_WINDOW)
        sender._learn_peer((r.HELLO_TAG << 32) | (r.CHUNK << 16) | 1)
        self.assertEqual((sender.cwnd, sender.active_window), (1, 1))
        await sender.write(b"x" * (2 * r.CHUNK))
        sender._send_data(1.0)
        sender._send_data(1.5)
        self.assertEqual((sender.tx_next, sender.cwnd, sender.ssthresh), (1, 1, 1))

    async def test_sparse_traffic_does_not_inflate_cwnd_and_idle_restarts_small(self):
        sender = self.sender()
        await sender.write(b"only one")
        sender._send_data(0.0)
        self.confirm(sender, 1, 0.01)
        self.assertEqual(sender.cwnd, r.INITIAL_CWND)
        sender.cwnd = 100.0
        sender.delivery_bps = 1000000
        await sender.write(b"x" * (10 * r.CHUNK))
        sender._send_data(2.0)
        self.assertEqual(len(sender.pending), r.INITIAL_CWND)
        self.assertEqual(sender.delivery_bps, 0)
        self.assertIsNone(sender.stats()["base_rtt_ms"])
        self.confirm(sender, 5, 2.0625)
        self.assertEqual(sender.stats()["base_rtt_ms"], 62.5)

    async def test_window_shrinks_without_discarding_packets_already_in_flight(self):
        sender = self.sender(window=65)
        sender.cwnd = 65.0
        await sender.write(b"x" * (66 * r.CHUNK))
        sender._send_data(0.0)
        self.confirm(sender, 1, 0.015625)
        self.confirm(sender, 2, 0.078125)
        self.assertEqual((sender.active_window, sender.cwnd), (49, 49))
        sender._send_data(0.078125)
        self.assertEqual((sender.tx_next, len(sender.pending)), (65, 63))
        self.assertEqual(sender.send_state(), "bdp")
        self.confirm(sender, 17, 0.09375)
        sender._send_data(0.09375)
        self.assertEqual((sender.tx_next, len(sender.pending)), (66, 49))

    async def test_expired_rtt_minimum_is_replaced_on_a_busy_path(self):
        sender = self.sender()
        sender.pending[0] = r.Pending(b"first", 0.0, 0.3)
        self.confirm(sender, 1, 0.015625)
        sender.pending[1] = r.Pending(b"next", 1.0, 0.3)
        self.confirm(sender, 2, 1.0625)
        self.assertEqual(sender._base_rtt, 0.015625)
        sender.pending[2] = r.Pending(b"later", r.BASE_RTT_LIFETIME, 0.3)
        self.confirm(sender, 3, r.BASE_RTT_LIFETIME + 0.0625)
        self.assertEqual(sender._base_rtt, 0.0625)

    async def test_paced_retries_reduce_once_per_flight_and_again_on_repeat_timeout(self):
        sender = self.sender(rate=4096)
        sender.cwnd = 16.0
        sender.rto = 0.25
        await sender.write(b"x" * (2 * r.CHUNK))
        sender._send_data(1.0)
        for now, count, expected in ((1.25, 1, 8), (1.5625, 2, 8), (1.75, 3, 4)):
            sender.tokens = r.CHUNK
            sender._send_data(now)
            self.assertEqual(sender.retransmissions, count)
            self.assertEqual((sender.cwnd, sender.ssthresh), (expected, expected))
        self.confirm(sender, 2, 1.875)
        self.assertEqual(sender.cwnd, 4)
        self.assertIsNone(sender.srtt)


class MultiplexerTests(unittest.IsolatedAsyncioTestCase):
    async def test_credit_growth_wakes_sender_and_shrink_waits_for_real_returns(self):
        channel = r.ReliableUDP(("127.0.0.1", 1), "test", "nas", "client", b"k" * 32, True)
        channel._learn_peer(channel._advertisement())
        channel.ready.set()
        mux = t.Multiplexer(asyncio.StreamReader(), None, True, send_credit=channel.tx_credit)
        mux.set_active_credit(channel.active_credit)
        channel.on_credit_change = mux.set_active_credit
        stream = t.Stream(mux, 1)
        mux.streams[1] = stream
        stream._change_credit(-r.CREDIT_LIMIT)
        waiting = asyncio.create_task(stream._wait_credit(1))
        await asyncio.sleep(0)
        self.assertFalse(waiting.done())
        channel._set_active_window(512)
        self.assertEqual(await asyncio.wait_for(waiting, 1), channel.active_credit - r.CREDIT_LIMIT)
        stream._change_credit(-t.BLOCK)
        channel._set_active_window(256)
        self.assertEqual(stream.available_credit, 0)
        self.assertEqual(mux.send_credit - stream.credit, r.CREDIT_LIMIT + t.BLOCK)
        sampler = t.TunnelSampler(channel)
        sampler.sample(mux)
        self.assertEqual(sampler.collect()["stream_credit_pct"], 100)
        for amount in (t.BLOCK + 1, r.CREDIT_LIMIT):
            mux.reader.feed_data(t.FRAME.pack(t.CREDIT, 1, 4) + amount.to_bytes(4, "big"))
        mux.reader.feed_eof()
        with self.assertRaisesRegex(ValueError, "invalid stream credit"):
            await mux._read()
        self.assertEqual(stream.available_credit, 1)
        self.assertEqual(mux.shared_credit, mux.send_credit - r.CREDIT_LIMIT)
        await mux.close()

    async def test_shared_credit_is_rechecked_after_tcp_read_and_released_on_close(self):
        mux = t.Multiplexer(None, None, True, send_credit=2 * r.CREDIT_LIMIT)
        first = t.Stream(mux, 1)
        second = t.Stream(mux, 2, asyncio.StreamReader())
        third = t.Stream(mux, 3)
        mux.streams.update({1: first, 2: second, 3: third})
        second._change_credit(-r.CREDIT_LIMIT)
        second.tasks.append(asyncio.create_task(second._read_tcp()))
        try:
            await asyncio.sleep(0)
            first._change_credit(-mux.send_credit)
            second.reader.feed_data(b"tail")
            await asyncio.sleep(0)
            self.assertTrue(mux.outgoing.empty())
            self.assertEqual((mux.shared_credit, second.available_credit), (0, 0))
            self.assertEqual(third.available_credit, r.CREDIT_LIMIT)
            await first.close()
            await first.close()
            frame = await asyncio.wait_for(mux.outgoing.get(), 1)
            self.assertEqual(frame, t.FRAME.pack(t.DATA, 2, 4) + b"tail")
            self.assertEqual(mux.shared_credit, r.CREDIT_LIMIT - 4)
        finally:
            await mux.close()
        self.assertEqual(mux.shared_credit, r.CREDIT_LIMIT)
        self.assertTrue(second.tasks[0].done())

    async def test_full_send_queue_wakes_on_drain_and_close(self):
        writer = Mock()
        writer.drain = asyncio.Event().wait
        mux = t.Multiplexer(None, writer, True)
        mux.outgoing = asyncio.Queue(1)
        await mux.send(t.DATA, 1, b"first")
        second = asyncio.create_task(mux.send(t.DATA, 1, b"second"))
        await asyncio.sleep(0)
        self.assertFalse(second.done())
        mux.tasks.append(asyncio.create_task(mux._write()))
        try:
            await asyncio.wait_for(second, 1)
            writer.write.assert_called_once_with(t.FRAME.pack(t.DATA, 1, 5) + b"first")
            third = asyncio.create_task(mux.send(t.DATA, 1, b"third"))
            await asyncio.sleep(0)
            self.assertFalse(third.done())
        finally:
            await mux.close()
        with self.assertRaisesRegex(ConnectionError, "multiplexer closed"):
            await asyncio.wait_for(third, 1)


class TransportTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.stack = ExitStack()
        self.channels = []

    async def asyncTearDown(self):
        for channel in self.channels:
            await channel.close()
        # Deliver delayed duplicate datagrams while transports still exist.
        await asyncio.sleep(0.03)
        self.stack.close()

    async def pair(self, hooks=(None, None), keys=None, gateways=(None, None), remotes=None, **options):
        keys = keys or (b"k" * 32, b"k" * 32)
        endpoints = [self.stack.enter_context(n.Endpoint(g)) for g in gateways]
        remotes = remotes or (loopback_address(endpoints[1]), loopback_address(endpoints[0]))
        for i in range(2):
            self.channels.append(await r.attach(endpoints[i], remotes[i], "test-session", str(i), str(1 - i),
                                                keys[i], i == 0, send_hook=hooks[i], **options))
        return self.channels

    async def test_bounded_burst_acks_each_packet_before_reading_the_next(self):
        sender, receiver = await self.pair(rate=0)
        await asyncio.gather(sender.wait_ready(), receiver.wait_ready())
        packets, replies = [], []
        sender.send_hook = lambda send, packet, target: packets.append(packet)
        receiver.send_hook = lambda send, packet, target: replies.append(r.HEADER.unpack_from(packet)[5])
        payload = bytes(range(r.IO_BATCH + 2))
        for seq in range(len(payload)):
            sender._send(r.DATA, seq, payload[seq:seq + 1])

        def next_packet(size):
            self.assertEqual(len(replies), sock.recvfrom.call_count)
            return packets[len(replies)], receiver.remote

        receiver.wakeup.clear()
        with patch.object(receiver, "_batch_socket") as sock:
            sock.recvfrom.side_effect = next_packet
            receiver.datagram_received(packets[0], receiver.remote)
            self.assertEqual(sock.recvfrom.call_count, r.IO_BATCH - 1)
        self.assertEqual(replies, list(range(1, r.IO_BATCH + 1)))
        self.assertFalse(receiver.wakeup.is_set())
        with patch.object(receiver, "_batch_socket", None):
            for packet in packets[r.IO_BATCH:]:
                receiver.datagram_received(packet, receiver.remote)
        self.assertEqual(await receiver.read(coalesce=True), payload[:r.IO_BATCH])
        self.assertEqual(await receiver.read(), payload[-2:-1])
        self.assertEqual(await receiver.read(coalesce=True), payload[-1:])

    async def test_burst_checks_authentication_replays_and_queue_capacity(self):
        sender, receiver = await self.pair(rate=0, queue=2)
        await asyncio.gather(sender.wait_ready(), receiver.wait_ready())
        packets, replies = [], []
        sender.send_hook = lambda send, packet, target: packets.append(packet)
        receiver.send_hook = lambda send, packet, target: replies.append(r.HEADER.unpack_from(packet)[5:])
        for seq, data in enumerate((b"first", b"second", b"third")):
            sender._send(r.DATA, seq, data)
        first, second, third = packets
        invalid = second[:-1] + bytes([second[-1] ^ 1])
        before = receiver.hmac_checks
        with patch.object(receiver, "_batch_socket") as sock:
            sock.recvfrom.side_effect = [(packet, receiver.remote) for packet in (invalid, first, second, third)]
            receiver.datagram_received(first, receiver.remote)
            self.assertEqual(sock.recvfrom.call_count, 3)
            self.assertEqual(receiver.hmac_checks - before, 4)
            self.assertEqual((receiver.hmac_failures, receiver.rejected), (1, 2))
            receiver.datagram_received(third, receiver.remote)
            self.assertEqual(sock.recvfrom.call_count, 3)
        self.assertEqual(replies, [(1, 0), (2, 0), (2, 1)])
        self.assertEqual(await receiver.read(coalesce=True), b"firstsecond")
        self.assertEqual(replies[-1], (3, 0))
        self.assertEqual(await receiver.read(), b"third")

    async def test_full_queue_resumes_at_low_water_and_failure_wakes_both_sides(self):
        channel = r.ReliableUDP(("127.0.0.1", 1), "test", "nas", "client", b"k" * 32, True,
                                rate=0, queue=4, chunk=1)
        await channel.write(b"abcd")
        writer = asyncio.create_task(channel.write(b"e"))
        await asyncio.sleep(0)
        channel.cwnd = 1
        channel._send_data(1.0)
        await asyncio.sleep(0)
        self.assertFalse(writer.done())
        channel.cwnd = 2
        channel._send_data(1.01)
        await asyncio.wait_for(writer, 1)
        self.assertEqual(channel.tx_queue.qsize(), 3)
        await channel.write(b"f")
        blocked = [asyncio.create_task(channel.read()), asyncio.create_task(channel.write(b"g"))]
        await asyncio.sleep(0)
        self.assertFalse(any(task.done() for task in blocked))
        channel.fail(ConnectionError("test disconnect"))
        for task in blocked:
            with self.assertRaisesRegex(ConnectionError, "test disconnect"):
                await asyncio.wait_for(task, 1)
        self.assertEqual(channel.tx_queue.qsize(), 4)

    async def test_lost_final_ack_retries_once_without_duplicate_delivery(self):
        sender, receiver = await self.pair(rate=0)
        await asyncio.gather(sender.wait_ready(), receiver.wait_ready())
        replies = []

        def drop_first(send, packet, target):
            header = r.HEADER.unpack_from(packet)
            if header[1] == r.ACK:
                replies.append(header[5])
                if len(replies) == 1:
                    return
            send(packet, target)

        receiver.send_hook = drop_first
        payload = b"z" * r.CHUNK
        await sender.write(payload)
        self.assertEqual(await asyncio.wait_for(receiver.read(coalesce=True), 2), payload)
        for attempt in range(200):
            if not sender.pending:
                break
            await asyncio.sleep(0.01)
        self.assertEqual((sender.peer_ack, sender.retransmissions, replies), (1, 1, [1, 1]))
        self.assertTrue(receiver.rx_queue.empty())
        self.assertEqual(receiver.received_bytes, len(payload))

    async def test_duplicate_socket_fallback_and_cleanup(self):
        channel = r.ReliableUDP(("127.0.0.1", 1), "test", "nas", "client", b"k" * 32, True)
        transport = Mock()
        transport.get_extra_info.return_value.dup.side_effect = OSError("unavailable")
        channel.connection_made(transport)
        self.assertIsNone(channel._batch_socket)
        await channel.close()
        transport.close.assert_called_once_with()
        sender, receiver = await self.pair(rate=0)
        await asyncio.gather(sender.wait_ready(), receiver.wait_ready())
        duplicate = receiver._batch_socket
        if duplicate is not None:
            self.assertFalse(duplicate.getblocking())
            self.assertEqual(duplicate.getsockname(), receiver.transport.get_extra_info("sockname"))
        receiver.fail(ConnectionError("test disconnect"))
        self.assertIsNone(receiver._batch_socket)
        if duplicate is not None:
            self.assertEqual(duplicate.fileno(), -1)

    async def test_send_loop_reuses_and_cancels_one_timer(self):
        channel = r.ReliableUDP(("127.0.0.1", 1), "test", "nas", "client", b"k" * 32, True)
        with patch.object(asyncio.get_running_loop(), "call_later") as schedule:
            channel.runner = asyncio.create_task(channel._run())
            try:
                await asyncio.sleep(0)
                for attempt in range(4):
                    channel.wakeup.set()
                    await asyncio.sleep(0)
                schedule.assert_called_once()
                schedule.call_args.args[1]()
                await asyncio.sleep(0)
                self.assertEqual(schedule.call_count, 2)
            finally:
                await channel.close()
            schedule.return_value.cancel.assert_called_once_with()

    async def test_cumulative_and_selective_acks_only_count_new_confirmations(self):
        sender, receiver = await self.pair(rate=0)
        await asyncio.gather(sender.wait_ready(), receiver.wait_ready())
        receiver.send_hook = lambda send, packet, target: sender.datagram_received(packet, sender.remote)
        sender.tx_next = 68
        sender._limited_until = sender.tx_next
        sender.pending = TrackedPending((seq, r.Pending(b"data", sender.last_rx, 0.3))
                                        for seq in range(sender.tx_next))

        def acknowledge(ack, *selective):
            receiver.rx_next = ack
            receiver._rx_sack = sum(1 << (seq - ack) for seq in selective)
            receiver._send(r.ACK)

        acknowledge(1, 3, 64)
        self.assertEqual(set(sender.pending), set(range(1, 68)) - {3, 64})
        first = sender.cwnd, sender.srtt, sender.rttvar
        acknowledge(1, 3, 64)
        self.assertEqual((sender.cwnd, sender.srtt, sender.rttvar), first)
        acknowledge(4, 6)
        acknowledge(2, 2, 5)
        self.assertEqual(sender.peer_ack, 4)
        self.assertFalse(sender.peer_paused)
        self.assertEqual(set(sender.pending), set(range(4, 68)) - {5, 6, 64})
        self.assertEqual(sender.cwnd, 11.0)

        acknowledge(4, 4)
        self.assertTrue(sender.peer_paused)
        timing = sender.srtt, sender.rttvar, sender.rto
        acknowledge(8)
        self.assertFalse(sender.peer_paused)
        sender.pending[8].retries = 1
        acknowledge(9)
        self.assertEqual((sender.srtt, sender.rttvar, sender.rto), timing)
        self.assertEqual(set(sender.pending), set(range(9, 68)) - {64})
        self.assertEqual(sender.cwnd, 11.0)
        self.assertEqual(sender.pending.scans, 0)

    async def test_retry_checks_follow_earlier_new_deadlines_and_backoff(self):
        sender = r.ReliableUDP(("127.0.0.1", 1), "test", "nas", "client", b"k" * 32, True, rate=0)
        sender.pending = TrackedPending()
        sender.rto = 1.0
        await sender.write(b"first")
        sender._send_data(10.0)
        sender.rto = 0.125
        await sender.write(b"second")
        sender._send_data(10.125)
        sender._send_data(10.2)
        self.assertEqual(sender.pending.scans, 0)
        with patch.object(sender, "_send") as send:
            sender._send_data(10.25)
            send.assert_called_once_with(r.DATA, 1, b"second")
            self.assertEqual(sender.pending[1].timeout, 0.25)
            sender._send_data(10.4)
            self.assertEqual(sender.pending.scans, 1)
            sender._send_data(10.5)
            self.assertEqual(sender.pending[1].retries, 2)
            sender._send_data(11.0)
        self.assertEqual(sender.pending[0].retries, 1)
        self.assertEqual(sender.pending[1].retries, 3)
        self.assertEqual(sender.retransmissions, 4)

    async def test_rate_limited_retries_share_one_window_reduction(self):
        sender = r.ReliableUDP(("127.0.0.1", 1), "test", "nas", "client", b"k" * 32, True, rate=4096)
        sender.cwnd = 16.0
        sender.rto = 0.25
        await sender.write(b"x" * (2 * r.CHUNK))
        sender._send_data(1.0)
        sender.tokens = 0
        sender._send_data(1.25)
        self.assertEqual((sender.retransmissions, sender.cwnd), (0, 16.0))
        sender.tokens = 4096
        sender._send_data(2.25)
        self.assertEqual((sender.retransmissions, sender.cwnd), (2, 8.0))
        self.assertEqual(sender.tokens, 4096 - 2 * r.CHUNK)
        sender.pending[0].retries = 10
        with self.assertRaisesRegex(TimeoutError, "budget exhausted"):
            sender._send_data(2.75)

    async def test_bidirectional_bytes_survive_loss_reorder_duplicates_and_backpressure(self):
        faults = (LossyWire(), LossyWire())
        a, b = await self.pair(faults)
        await asyncio.gather(a.wait_ready(), b.wait_ready())
        contents = (bytes(range(256)) * 1024, secrets.token_bytes(280000))

        async def receive(channel, length):
            data = bytearray()
            while len(data) < length:
                data.extend(await channel.read())
                # Force receive-queue pressure while the other sender runs.
                if len(data) < 50000:
                    await asyncio.sleep(0.002)
            return bytes(data)

        jobs = [a.write(contents[0]), b.write(contents[1]),
                receive(b, len(contents[0])), receive(a, len(contents[1]))]
        results = await asyncio.wait_for(asyncio.gather(*jobs), 30)
        self.assertEqual(results[2:], list(contents))
        self.assertGreater(a.retransmissions + b.retransmissions, 0)
        self.assertGreater(a.rejected + b.rejected, 0)  # Replayed duplicates.
        self.assertLessEqual(max(len(a.reorder), len(b.reorder)), r.WINDOW)

    async def test_full_receive_queue_pauses_retries_until_a_window_update(self):
        sender, receiver = await self.pair(rate=0, chunk=1, queue=96, keepalive=0.05, idle_timeout=3)
        await asyncio.gather(sender.wait_ready(), receiver.wait_ready())
        loop = asyncio.get_running_loop()
        drop_updates = False

        def forward(send, packet, target):
            loop.call_soon(receiver.datagram_received, packet, receiver.remote)

        def reply(send, packet, target):
            kind = r.HEADER.unpack_from(packet)[1]
            if kind != r.ACK or not drop_updates:
                loop.call_soon(sender.datagram_received, packet, sender.remote)

        async def wait_until(condition):
            while not condition():
                await asyncio.sleep(0.01)

        sender.send_hook, receiver.send_hook = forward, reply
        payload = bytes(range(176))
        await sender.write(payload[:96])
        await asyncio.wait_for(wait_until(lambda: sender.peer_ack == 96), 3)
        sender.cwnd = 96
        await sender.write(payload[96:])
        await asyncio.wait_for(wait_until(lambda: len(receiver.reorder) == 80 and sender.peer_paused), 3)
        self.assertGreater(len(receiver.reorder), r.SACK_SPAN)
        self.assertTrue(sender.pending)
        retries = sender.retransmissions
        await asyncio.sleep(0.35)
        self.assertEqual(sender.retransmissions, retries)
        drop_updates = True
        received = bytearray()
        for _ in payload:
            received.extend(await asyncio.wait_for(receiver.read(), 2))
        self.assertEqual(received, payload)
        await asyncio.wait_for(wait_until(lambda: not sender.peer_paused and not sender.pending), 2)
        drop_updates = False
        await sender.write(b"!")
        self.assertEqual(await asyncio.wait_for(receiver.read(), 2), b"!")

    async def test_hello_negotiates_the_smaller_chunk_and_window(self):
        keys = (b"k" * 32, b"k" * 32)
        endpoints = [self.stack.enter_context(n.Endpoint()) for _ in range(2)]
        remotes = (loopback_address(endpoints[1]), loopback_address(endpoints[0]))
        # The first peer prefers larger values; the second prefers smaller ones.
        a = await r.attach(endpoints[0], remotes[0], "test-session", "0", "1", keys[0], True,
                           chunk=1400, window=512, rate=0, credit=4 << 20)
        b = await r.attach(endpoints[1], remotes[1], "test-session", "1", "0", keys[1], False,
                           chunk=1000, window=64, rate=0, credit=512 * 1024)
        self.channels.extend([a, b])
        await asyncio.gather(a.wait_ready(), b.wait_ready())
        # Each side sends only what the other accepts, and accepts what it advertised.
        self.assertEqual((a.tx_chunk, a.tx_window), (1200, 256))
        self.assertEqual((b.tx_chunk, b.tx_window), (1000, 64))
        self.assertEqual((a.rx_chunk, a.rx_window), (1400, 512))
        self.assertEqual((b.rx_chunk, b.rx_window), (1200, 256))
        # The per-stream credit follows the same rule in each direction.
        self.assertEqual((a.tx_credit, a.rx_credit), (r.CREDIT_LIMIT, 4 << 20))
        self.assertEqual((b.tx_credit, b.rx_credit), (512 * 1024, r.CREDIT_LIMIT))
        payload = secrets.token_bytes(50000)
        received = bytearray()

        async def drain():
            while len(received) < len(payload):
                received.extend(await b.read())

        await asyncio.wait_for(asyncio.gather(a.write(payload), drain()), 30)
        self.assertEqual(bytes(received), payload)

    async def test_wrong_shared_key_never_authenticates(self):
        a, b = await self.pair(keys=(b"a" * 32, b"b" * 32))
        results = await asyncio.gather(a.wait_ready(0.5), b.wait_ready(0.5), return_exceptions=True)
        self.assertTrue(all(isinstance(x, TimeoutError) for x in results))
        self.assertFalse(a.ready.is_set() or b.ready.is_set())
        for channel in self.channels:
            stats = channel.stats()
            self.assertGreater(stats["hmac_checks"], 0)
            self.assertEqual(stats["hmac_failures"], stats["hmac_checks"])
            self.assertEqual(stats["rejected"], stats["hmac_failures"])

    async def test_hmac_counters_distinguish_replays_and_precheck_drops(self):
        sender, receiver = await self.pair()
        await asyncio.gather(sender.wait_ready(), receiver.wait_ready())
        packets = []
        sender.send_hook = lambda send, packet, target: packets.append(packet)
        sender._send(r.PING)
        packet, = packets
        before = receiver.stats()
        receiver.datagram_received(packet, ("127.0.0.1", 0))
        receiver.datagram_received(b"short", receiver.remote)
        receiver.datagram_received(packet, receiver.remote)
        receiver.datagram_received(packet, receiver.remote)
        after = receiver.stats()
        self.assertEqual(after["hmac_checks"], before["hmac_checks"] + 2)
        self.assertEqual(after["hmac_failures"], 0)
        self.assertEqual(after["rejected"], before["rejected"] + 1)

    async def test_short_failed_handshake_still_reports_hmac_failures(self):
        endpoints = [self.stack.enter_context(n.Endpoint()) for _ in range(2)]
        lines = []
        with patch.object(n, "log", lines.append):
            results = await asyncio.gather(
                t.run_tunnel(endpoints[0], loopback_address(endpoints[1]), "test", "nas", "pc",
                             True, b"a" * 32, None, keepalive=0.05, idle_timeout=0.3),
                t.run_tunnel(endpoints[1], loopback_address(endpoints[0]), "test", "pc", "nas",
                             False, b"b" * 32, None, keepalive=0.05, idle_timeout=0.3),
                return_exceptions=True)
        self.assertTrue(all(isinstance(error, ConnectionError) for error in results), results)
        reports = [line for line in lines if line.startswith("[transport] stats ")]
        self.assertEqual(len(reports), 2)
        for line in reports:
            self.assertRegex(line, r"hmac_failures=[1-9]\d*")
            self.assertIn("worker_pid=%d" % os.getpid(), line)

    async def test_lost_peer_times_out_instead_of_leaving_a_hung_stream(self):
        a, b = await self.pair(keepalive=0.05, idle_timeout=0.5)
        await asyncio.gather(a.wait_ready(), b.wait_ready())
        # A silent network blackhole exercises the keepalive deadline. Closing
        # the peer socket instead may immediately return ICMP port-unreachable.
        b.send_hook = lambda send, data, target: None
        for _ in range(30):
            if a.error:
                break
            await asyncio.sleep(0.05)
        self.assertIsInstance(a.error, TimeoutError)
        with self.assertRaises(ConnectionError):
            await a.write(b"cannot-send")

    async def test_keepalive_preserves_strict_nat_mapping_while_idle(self):
        nat_a = self.stack.enter_context(n.Nat(n.NatConfig("127.66.1.2", ttl_ms=600)))
        nat_b = self.stack.enter_context(n.Nat(n.NatConfig("127.66.1.3", ttl_ms=600)))
        a, b = await self.pair(gateways=(nat_a.gateway, nat_b.gateway),
                               remotes=(("127.66.1.3", 20000), ("127.66.1.2", 20000)),
                               keepalive=0.15, idle_timeout=3)
        await asyncio.gather(a.wait_ready(), b.wait_ready())
        await asyncio.sleep(1.8)
        await a.write(b"still-the-same-mapping")
        self.assertEqual(await asyncio.wait_for(b.read(), 2), b"still-the-same-mapping")
        self.assertEqual(nat_a.stats.mappings + nat_b.stats.mappings, 2)
        self.assertEqual(nat_a.stats.expired + nat_b.stats.expired, 0)


class WebDavHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    files = {}
    lock = threading.Lock()

    def log_message(self, *_):
        pass

    def respond(self, status, data=b"", content_type="application/octet-stream"):
        self.send_response(status)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Content-Type", content_type)
        self.end_headers()
        self.wfile.write(data)

    def do_PUT(self):
        data = self.rfile.read(int(self.headers["Content-Length"]))
        with self.lock:
            self.files[self.path] = data
        self.respond(201)

    def do_GET(self):
        with self.lock:
            data = self.files[self.path]
        self.respond(200, data)

    def do_PROPFIND(self):
        self.respond(207, b'<d:multistatus xmlns:d="DAV:"><d:response/></d:multistatus>', "application/xml")


def webdav_round_trip(port, name, content):
    with contextlib.closing(http.client.HTTPConnection("127.0.0.1", port, timeout=30)) as connection:
        # A real HTTP/1.1 keep-alive connection carrying WebDAV methods.
        headers = {"Authorization": "Basic " + base64.b64encode(b"testuser:test-password").decode()}
        connection.request("PUT", "/" + name, body=content, headers=headers)
        response = connection.getresponse()
        assert response.status == 201
        response.read()
        connection.request("PROPFIND", "/", headers={"Depth": "1", **headers})
        response = connection.getresponse()
        assert response.status == 207 and b"multistatus" in response.read()
        connection.request("GET", "/" + name, headers=headers)
        response = connection.getresponse()
        downloaded = response.read()
        assert response.status == 200 and hashlib.sha256(downloaded).digest() == hashlib.sha256(content).digest()
        return len(downloaded)


class TestKeys:
    def __init__(self):
        self.temp = None
        if os.environ.get("NAT4_TEST_KEYS"):
            self.path = Path(os.environ["NAT4_TEST_KEYS"])
        else:
            self.temp = tempfile.TemporaryDirectory(prefix="nat4-test-")
            self.path = t.keygen(Path(self.temp.name) / "keys")

    def close(self):
        if self.temp:
            resolved = Path(self.temp.name).resolve()
            assert resolved.parent == Path(tempfile.gettempdir()).resolve()
            assert resolved.name.startswith("nat4-test-")
            self.temp.cleanup()


class ForwardingTests(unittest.IsolatedAsyncioTestCase):
    @classmethod
    def setUpClass(cls):
        cls.keys = TestKeys()

    @classmethod
    def tearDownClass(cls):
        cls.keys.close()

    async def asyncSetUp(self):
        self.stack = ExitStack()
        self.tasks = []
        self.http = ThreadingHTTPServer(("127.0.0.1", 0), WebDavHandler)
        self.http.daemon_threads = True
        self.http_thread = threading.Thread(target=self.http.serve_forever, daemon=True)
        self.http_thread.start()

    async def asyncTearDown(self):
        for task in self.tasks:
            task.cancel()
        await asyncio.gather(*self.tasks, return_exceptions=True)
        await asyncio.sleep(0.04)
        self.stack.close()
        await asyncio.get_running_loop().run_in_executor(None, self.http.shutdown)
        self.http.server_close()
        self.http_thread.join(2)

    async def tunnels(self, hooks=(None, None), target=None, server_context=None, client_context=None):
        endpoints = [self.stack.enter_context(n.Endpoint()) for _ in range(2)]
        nas_secret, nas_context = t.credentials(self.keys.path / "nas", True)
        pc_secret, pc_context = t.credentials(self.keys.path / "client", False)
        ready = [asyncio.Future(), asyncio.Future()]

        def mark(index, mux):
            if not ready[index].done():
                ready[index].set_result(mux)

        for i, secret, context in ((0, nas_secret, server_context or nas_context),
                                   (1, pc_secret, client_context or pc_context)):
            self.tasks.append(asyncio.create_task(t.run_tunnel(
                endpoints[i], loopback_address(endpoints[1 - i]), "webdav-test", str(i), str(1 - i),
                i == 0, secret, context, target=target or self.http.server_address,
                listen=("127.0.0.1", 0), on_ready=lambda mux, index=i: mark(index, mux),
                send_hook=hooks[i], keepalive=0.3, idle_timeout=3)))
        deadline = asyncio.get_running_loop().time() + 20
        while not all(future.done() for future in ready):
            for task in self.tasks:
                if task.done():
                    await task  # Surface handshake failure immediately.
            if asyncio.get_running_loop().time() > deadline:
                raise TimeoutError("tunnel startup timed out")
            await asyncio.sleep(0.01)
        return [future.result() for future in ready]

    async def test_webdav_upload_download_listing_concurrency_and_encryption_with_loss(self):
        faults = (LossyWire(), LossyWire())
        _, pc = await self.tunnels(faults)
        content = b"unique-private-webdav-payload-" * 8000
        loop = asyncio.get_running_loop()
        jobs = [loop.run_in_executor(None, webdav_round_trip, pc.listen[1], str(i), content + bytes([i]))
                for i in range(3)]
        self.assertEqual(await asyncio.wait_for(asyncio.gather(*jobs), 60), [len(content) + 1] * 3)
        for wire in faults:
            self.assertNotIn(b"unique-private-webdav-payload", wire.observed)
            self.assertNotIn(b"Authorization: Basic", wire.observed)
            self.assertGreater(len(wire.dropped), 0)

    async def test_tcp_half_close_delivers_request_then_response(self):
        async def reply_after_eof(reader, writer):
            try:
                request = await reader.read()
                writer.write(b"response:" + request)
                await writer.drain()
            finally:
                await t.close_writer(writer)

        server = await asyncio.start_server(reply_after_eof, "127.0.0.1", 0)
        try:
            _, pc = await self.tunnels(target=server.sockets[0].getsockname())
            reader, writer = await asyncio.open_connection(*pc.listen)
            writer.write(b"request-body")
            await writer.drain()
            writer.write_eof()
            self.assertEqual(await asyncio.wait_for(reader.read(), 5), b"response:request-body")
            await t.close_writer(writer)
        finally:
            server.close()
            await server.wait_closed()

    async def test_path_loss_closes_live_tcp_stream_before_waiting_for_listener(self):
        _, client = await self.tunnels()

        async def wait_for_open():
            while not client.streams:
                await asyncio.sleep(0.01)
            await next(iter(client.streams.values())).opened.wait()

        reader, writer = await asyncio.open_connection(*client.listen)
        try:
            await asyncio.wait_for(wait_for_open(), 3)
            self.tasks[0].cancel()
            await asyncio.gather(self.tasks[0], return_exceptions=True)
            await asyncio.wait([self.tasks[1]], timeout=6)
            self.assertTrue(self.tasks[1].done())
            self.assertIsNotNone(client.error)
            self.assertFalse(client.streams)
            self.assertFalse(client.listener.is_serving())
            with contextlib.suppress(ConnectionError):
                self.assertEqual(await asyncio.wait_for(reader.read(1), 1), b"")
        finally:
            await t.close_writer(writer)

    async def test_refused_target_closes_only_that_stream(self):
        # A bound but non-listening TCP socket deterministically refuses connect.
        with socket.socket() as unavailable:
            unavailable.bind(("127.0.0.1", 0))
            _, pc = await self.tunnels(target=unavailable.getsockname())
            reader, writer = await asyncio.open_connection(*pc.listen)
            try:
                with contextlib.suppress(ConnectionError):
                    self.assertEqual(await asyncio.wait_for(reader.read(1), 5), b"")
            finally:
                await t.close_writer(writer)
            self.assertTrue(all(not task.done() for task in self.tasks))

    async def test_untrusted_tls_certificate_is_rejected(self):
        # Keep the UDP secret correct, but remove trust in the private CA.
        client = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        folder = self.keys.path / "client"
        client.load_cert_chain(str(folder / "cert.pem"), str(folder / "key.pem"))
        with self.assertRaises((ssl.SSLError, ConnectionError)):
            await self.tunnels(client_context=client)
        errors = [task.exception() for task in self.tasks if task.done() and not task.cancelled()]
        self.assertTrue(any(isinstance(error, ssl.SSLError) for error in errors), errors)

    async def test_nas_requires_a_client_certificate(self):
        client = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        client.load_verify_locations(cafile=str(self.keys.path / "client" / "ca.pem"))
        with self.assertRaises((ssl.SSLError, ConnectionError)):
            await self.tunnels(client_context=client)
        errors = [task.exception() for task in self.tasks if task.done() and not task.cancelled()]
        self.assertTrue(any(isinstance(error, ssl.SSLError) for error in errors), errors)


class CLIForwardingTests(unittest.TestCase):
    def test_real_coordinator_socket_handoff_and_webdav_three_processes(self):
        keys = TestKeys()
        http = ThreadingHTTPServer(("127.0.0.1", 0), WebDavHandler)
        http.daemon_threads = True
        thread = threading.Thread(target=http.serve_forever, daemon=True)
        thread.start()
        processes = []
        logs = []
        base = [sys.executable, "-B", "-u"]
        directory = Path(__file__).resolve().parent

        def child(command):
            process = subprocess.Popen(base + command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                       text=True, bufsize=1,
                                       creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0)
            processes.append(process)
            lines = queue.Queue()
            log = []
            logs.append(log)

            def read():
                for line in process.stdout:
                    log.append(line)
                    lines.put(line)

            threading.Thread(target=read, daemon=True).start()
            return lines

        def wait_line(lines, needle):
            while True:
                line = lines.get(timeout=20)
                if needle in line:
                    return line

        try:
            server = child([str(directory / "nat4_demo.py"), "server", "--bind", "127.0.0.1:0",
                            "--round-ms", "700", "--rounds", "2"])
            target = wait_line(server, "TCP=").split("TCP=", 1)[1].split()[0]
            common = [str(directory / "nat4_tunnel.py")]
            nas = child(common + ["serve", "--server", target, "--keys", str(keys.path / "nas"),
                                  "--target", n.addr_text(http.server_address)])
            pc = child(common + ["connect", "--server", target, "--keys", str(keys.path / "client"),
                                 "--listen", "127.0.0.1:0"])
            wait_line(nas, "TUNNEL_READY")
            line = wait_line(pc, "TUNNEL_READY")
            local = n.address(line.split("listen=", 1)[1].split()[0])
            payload = secrets.token_bytes(1024 * 1024)
            self.assertEqual(webdav_round_trip(local[1], "cli-file", payload), len(payload))
            self.assertTrue(all(process.poll() is None for process in processes))
        except BaseException:
            for log in logs:
                print("".join(log))
            raise
        finally:
            for process in processes:
                if process.poll() is None:
                    process.terminate()
                process.wait(timeout=5)
                process.stdout.close()
            http.shutdown()
            http.server_close()
            thread.join(2)
            keys.close()


if __name__ == "__main__":
    unittest.main(verbosity=2)
