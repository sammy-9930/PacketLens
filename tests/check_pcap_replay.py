#!/usr/bin/env python3
"""Verify both output paths against the same generated Ethernet PCAP."""

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
BINARY = Path(os.environ.get("PACKETLENS_BINARY", ROOT / "cpp-sniffer")).resolve()


class PcapReplayTest(unittest.TestCase):
    def test_replays_ipv4_and_ipv6(self):
        with tempfile.TemporaryDirectory() as folder:
            capture = Path(folder) / "sample.pcap"
            subprocess.run(
                [sys.executable, str(ROOT / "benchmarks/replay.py"),
                 "--packets", "4", "--write-pcap", str(capture)], check=True
            )
            command = [str(BINARY), "--pcap", str(capture)]
            summary = subprocess.run(command, check=True, capture_output=True, text=True)
            self.assertIn("4 packets total", summary.stdout)
            self.assertIn("protocols=UDP(17)=2, No Next Header(59)=2", summary.stdout)
            self.assertIn("Mb/s IP session average", summary.stdout)
            replay = subprocess.run(
                [command[0], "--packet-lines", *command[1:]],
                check=True, capture_output=True, text=True,
            )
            self.assertEqual(replay.stdout.splitlines(), [
                "IPv4 192.0.2.1 -> 198.51.100.2 protocol=UDP(17) bytes=20",
                "IPv6 ::1 -> ::2 protocol=No Next Header(59) bytes=40",
            ] * 2)

            replay = subprocess.run(
                [command[0], "--threaded", "--metrics-only", *command[1:]],
                check=True, capture_output=True, text=True,
            )
            intervals = [json.loads(line) for line in replay.stdout.splitlines()]
            self.assertTrue(intervals[-1]["final"])
            self.assertEqual(sum(interval["decoded"] for interval in intervals), 4)
            self.assertEqual(sum(interval["bytes"] for interval in intervals), 120)
            self.assertEqual(sum(interval["skipped"] for interval in intervals), 0)
            for protocol in ("17", "59"):
                self.assertEqual(sum(i["protocols"].get(protocol, 0) for i in intervals), 2)

            config = Path(folder) / "capture.conf"
            config.write_text(f"backend=pcap\npcap_file={capture}\ncpus=3\nqueue_capacity=1\nstats=true\n")
            configured = subprocess.run([command[0], "--config", str(config)],
                                        check=True, capture_output=True, text=True)
            self.assertIn("4 packets total", configured.stdout)
            self.assertIn("queue_high_water=1 ", configured.stderr)

            config.write_text("backend=hex-stdin\nqueue_capacity=0\n")
            invalid = subprocess.run([command[0], "--config", str(config)],
                                     capture_output=True, text=True)
            self.assertEqual(invalid.returncode, 1)
            self.assertIn("queue_capacity must be a positive integer", invalid.stderr)

    def test_logging_keeps_metrics_on_stdout(self):
        binary = str(BINARY)
        packet = "450000140000000040110000c0000201c6336402\n"
        replay_args = ["--metrics-only", "--hex-stdin"]
        default = subprocess.run([binary, *replay_args], input=packet,
                                 check=True, capture_output=True, text=True)
        self.assertEqual(default.stderr, "")
        with tempfile.TemporaryDirectory() as folder:
            config = Path(folder) / "capture.conf"
            config.write_text("backend=hex-stdin\nmetrics_only=true\nlog_level=info\n")
            for args in (["--log-level", "info", *replay_args], ["--config", str(config)]):
                with self.subTest(args=args):
                    replay = subprocess.run([binary, *args], input=packet,
                                            check=True, capture_output=True, text=True)
                    self.assertEqual(sum(json.loads(line)["decoded"]
                                         for line in replay.stdout.splitlines()), 1)
                    self.assertRegex(replay.stderr, r"(?m)^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z \[info\]")
                    self.assertIn("capture starting backend=hex-stdin", replay.stderr)
                    self.assertIn("capture stopped reason=end-of-input packets_read=1", replay.stderr)

            missing = Path(folder) / "missing.pcap"
            failed = subprocess.run([binary, "--metrics-only", "--pcap", str(missing)],
                                    capture_output=True, text=True)
            self.assertEqual(failed.returncode, 1)
            self.assertEqual(failed.stdout, "")
            self.assertIn("[error] cpp-sniffer:", failed.stderr)
            self.assertIn(str(missing), failed.stderr)

            config.write_text("backend=hex-stdin\nlog_level=invalid\n")
            invalid = subprocess.run([binary, "--config", str(config)], capture_output=True, text=True)
            self.assertEqual(invalid.returncode, 1)
            self.assertIn("log_level must be error, warn, info, or debug", invalid.stderr)

    def test_debug_and_warning_levels_preserve_output_separation(self):
        binary = str(BINARY)
        debug = subprocess.run(
            [binary, "--log-level", "debug", "--metrics-only", "--hex-stdin"],
            input="\n4500\n", check=True, capture_output=True, text=True,
        )
        self.assertEqual(sum(json.loads(line)["skipped"] for line in debug.stdout.splitlines()), 1)
        self.assertIn("[info] cpp-sniffer: capture starting", debug.stderr)
        self.assertIn("[debug] cpp-sniffer: IPv4 header is truncated", debug.stderr)

        with open("/dev/full", "w") as full:
            warning = subprocess.run(
                [binary, "--log-level", "warn", "--packet-lines", "--hex-stdin"],
                input="450000140000000040110000c0000201c6336402\n",
                stdout=full, stderr=subprocess.PIPE, text=True,
            )
        self.assertEqual(warning.returncode, 1)
        self.assertIn("[warning] cpp-sniffer: packet formatter could not write", warning.stderr)
        self.assertIn("[error] cpp-sniffer: capture output write failed", warning.stderr)
        self.assertNotIn("[info]", warning.stderr)
        self.assertNotIn("[debug]", warning.stderr)

        invalid = subprocess.run([binary, "--log-level", "verbose", "--hex-stdin"],
                                 capture_output=True, text=True)
        self.assertEqual(invalid.returncode, 2)
        self.assertIn("[error] cpp-sniffer: --log-level requires one value", invalid.stderr)

    def test_traffic_rankings_merge_workers_and_distinguish_ports(self):
        ipv4 = "4500001c0000000040110000c0000201c6336402"
        udp = "04d2003500080000"
        other_port = "04d2003600080000"
        fragment = "4500001c0000000140110000c0000201c6336402" + udp
        # One IPv6 hop-by-hop header before UDP.
        ipv6 = "6000000000100040" + "0" * 31 + "1" + "0" * 31 + "2"
        hop_by_hop = "1100000000000000"
        packets = "\n".join([ipv4 + udp, ipv4 + udp, ipv4 + other_port,
                             fragment, ipv6 + hop_by_hop + udp]) + "\n"

        with tempfile.TemporaryDirectory() as folder:
            config = Path(folder) / "traffic.conf"
            config.write_text("backend=hex-stdin\ncpus=3\nmetrics_only=true\ntop_traffic=true\n")
            binary = str(BINARY)
            for args in (["--top-traffic", "--metrics-only", "--hex-stdin"],
                         ["--config", str(config)]):
                with self.subTest(args=args):
                    replay = subprocess.run([binary, *args], input=packets,
                                            check=True, capture_output=True, text=True)
                    intervals = [json.loads(line) for line in replay.stdout.splitlines()]
                    expected = {
                        "top_sources": {"192.0.2.1": (4, 112), "::1": (1, 56)},
                        "top_destinations": {"198.51.100.2": (4, 112), "::2": (1, 56)},
                        "top_flows": {
                            "UDP(17) 192.0.2.1:1234 -> 198.51.100.2:53": (2, 56),
                            "UDP(17) 192.0.2.1:1234 -> 198.51.100.2:54": (1, 28),
                            "UDP(17) 192.0.2.1 -> 198.51.100.2": (1, 28),
                            "UDP(17) [::1]:1234 -> [::2]:53": (1, 56),
                        },
                    }
                    for key, ranking in expected.items():
                        totals = {}
                        for interval in intervals:
                            entries = interval[key]
                            self.assertEqual(entries, sorted(entries, key=lambda entry: (
                                -entry["bytes"], -entry["packets"], entry["label"])))
                            for entry in entries:
                                count, size = totals.get(entry["label"], (0, 0))
                                totals[entry["label"]] = (count + entry["packets"], size + entry["bytes"])
                        self.assertEqual(totals, ranking)


if __name__ == "__main__":
    unittest.main()
