import json
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch


sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

import analyze_pcap_threshold as threshold
from write_native_pcap_manifest import capture_counts, write_manifest


def fixture_rows(offset=0):
    events = (
        # Time, sender, payload, SYN, ACK, frame acknowledged.
        (100.010, "client", 0, 1, 0, 0),
        (100.110, "server", 0, 1, 1, 1),
        (100.111, "client", 0, 0, 1, 2),
        (100.121, "client", 20, 0, 1, 0),
        (100.210, "server", 0, 0, 1, 4),
        (100.221, "client", 30, 0, 1, 0),
        (100.260, "server", 50, 0, 1, 6),
        (100.310, "client", 0, 0, 1, 7),
        (100.360, "server", 60, 0, 1, 0),
        (100.370, "server", 70, 0, 1, 0),
    )
    rows = []
    for frame, (time, role, length, syn, ack, target) in enumerate(events, 1):
        ports = (40000, 9300) if role == "client" else (9300, 40000)
        fields = (frame, f"{time + offset:.6f}", 7, *ports, length, syn, ack,
                  target or "", "", "", "")
        rows.append("\t".join(map(str, fields)))
    return "\n".join(rows)


def timing_sample(start=100, end=101, trial=0):
    return {
        "trial": trial, "critical_arc_wall_ns": 300_000_000,
        "stage_started_utc": datetime.fromtimestamp(start, timezone.utc).isoformat(),
        "stage_finished_utc": datetime.fromtimestamp(end, timezone.utc).isoformat(),
    }


class PcapThresholdTests(unittest.TestCase):
    def test_reduced_capture_is_only_accepted_on_loopback(self):
        payload = {
            "campaign_id": "test-pcap-k11-reference", "route": "eu_to_us",
            "participants": [6], "concurrent_pair_values": [1],
            "modes": ["reference-itemwise"], "trials": 3, "warmup": 1,
        }
        validate = threshold.validate_cell_workload
        with self.assertRaisesRegex(ValueError, "requires 20 measured trials"):
            validate(payload, payload["campaign_id"], "eu_to_us", 11, "reference")
        validate({**payload, "route": "loopback"}, payload["campaign_id"], "loopback", 11, "reference")
        validate({**payload, "trials": 20, "warmup": 5}, payload["campaign_id"], "eu_to_us", 11, "reference")

    def test_route_does_not_mix_runtime_or_hosts_with_matching_binaries(self):
        client = {
            "role": "client", "trials": 20, "warmup": 5,
            "runtime": {"service_port": 9300}, "transport_security": {"mechanism": "ZeroMQ CURVE"},
            "environment": {"host_product_uuid": "test-client"},
        }
        server = {"role": "server", "environment": {"host_product_uuid": "test-server"}}
        capture = {"client": {"interface": "eth0"}, "server": {"interface": "ens5"}}

        def cell(c, s, interfaces):
            return {"campaign_id": "wan-cell", "role_binary_hashes": {"client": "a", "server": "b"},
                    "gateway_binary_sha256": "c", "match_context": threshold.match_context(c, s, interfaces)}

        original = cell(client, server, capture)
        threshold.validate_route_cells("eu_to_us", [original, cell(client, server, capture)])
        for changed in (
            cell({**client, "runtime": {"service_port": 9301}}, server, capture),
            cell(client, {**server, "environment": {"host_product_uuid": "other-server"}}, capture),
            cell(client, server, {**capture, "server": {"interface": "eth0"}}),
        ):
            with self.assertRaisesRegex(ValueError, "match_context differs across cells"):
                threshold.validate_route_cells("eu_to_us", [original, changed])

    def test_uses_local_windows_and_intervening_ack_for_each_sender(self):
        samples = {"client": [timing_sample()], "server": [timing_sample(850, 851)]}
        packets = {
            "client": threshold.parse_packets(fixture_rows(), 9300),
            "server": threshold.parse_packets(fixture_rows(750), 9300),
        }
        row, = threshold.trace_trials(samples, packets)
        self.assertAlmostEqual(row["syn_ack_rtt_ms"], 100)
        self.assertEqual(row["latency_ms"], 300)
        for role, frames in (("client", (4, 5, 6)), ("server", (7, 8, 9))):
            gap, = row["captures"][role]["outgoing_ack_gaps"]
            self.assertEqual((gap["before_frame"], gap["ack_frame"], gap["after_frame"]), frames)

    def test_rejects_missing_or_ambiguous_stream_coverage(self):
        streams = threshold.parse_packets(fixture_rows(), 9300)
        self.assertEqual(set(threshold.trial_streams([timing_sample()], streams)), {0})
        with self.assertRaisesRegex(ValueError, "multiple TCP streams"):
            threshold.trial_streams([timing_sample()], {7: streams[7], 8: streams[7]})
        with self.assertRaisesRegex(ValueError, "missing TCP connection"):
            threshold.trial_streams([timing_sample(110, 111)], streams)
        with self.assertRaisesRegex(ValueError, "without a SYN"):
            threshold.trial_streams([timing_sample()], {7: streams[7][1:]})
        with self.assertRaisesRegex(ValueError, "overlapping"):
            threshold.trial_streams([timing_sample(), timing_sample(100, 102, 1)], streams)

    def test_capture_manifest_binds_timing_bytes_and_rejects_drops(self):
        timing = {"campaign_id": "local-pcap-k11-reference", "role": "client",
                  "route": "eu_to_us", "runtime": {"service_port": 9300}}
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            pcap = root / "test.pcap"
            pcap.write_bytes(b"fixture")
            timing_path = root / "test.json"
            timing_path.write_text(json.dumps(timing))
            log = root / "test.pcap.tcpdump.log"
            log.write_text("10 packets captured\n0 packets dropped by kernel\n")
            path = write_manifest(pcap, timing_path, "eth0", 9300)
            log.unlink()
            with patch.object(threshold.subprocess, "run", return_value=subprocess.CompletedProcess(
                ["tshark"], 0, stdout=fixture_rows()
            )):
                streams, captures = threshold.read_capture(pcap, timing_path, timing)
                self.assertEqual(len(streams[7]), 10)
                self.assertEqual(captures["packet_counts"], {"captured": 10, "dropped": 0})
                manifest = json.loads(path.read_text())
                manifest["packet_counts"]["dropped"] = 1
                path.write_text(json.dumps(manifest))
                with self.assertRaisesRegex(ValueError, "kernel drops"):
                    threshold.read_capture(pcap, timing_path, timing)
                timing_path.write_text(json.dumps(timing, indent=2))
                with self.assertRaisesRegex(ValueError, "does not match capture or timing"):
                    threshold.read_capture(pcap, timing_path, timing)

    def test_missing_capture_counter_is_not_zero_drops(self):
        with self.assertRaisesRegex(ValueError, "missing or ambiguous tcpdump dropped"):
            capture_counts("1 packet captured\n")
        self.assertEqual(capture_counts("1 packet captured\n0 packets dropped by kernel\n"),
                         {"captured": 1, "dropped": 0})

    def test_contrast_keeps_k11_control_and_reference_separate(self):
        def latency(k, mode):
            return 700 + (200 if k > 9 and mode == "reference" else 0)

        cells = [
            {"k": k, "configuration": mode,
             "median_latency_ms": latency(k, mode),
             "trials": [{"syn_ack_rtt_ms": 100, "latency_ms": latency(k, mode)}]}
            for k in threshold.ITEM_COUNTS
            for mode in threshold.MODES
        ]
        report = threshold.contrasts(cells, "eu_to_us", rounds=10)
        step = report["versus_k9"][0]
        self.assertEqual(step["k"], 11)
        self.assertEqual(step["delta_in_baseline_rtts"],
                         {"reference": 2, "coalesced": 0, "bjp": 0})
        self.assertEqual(step["reference_excess_in_baseline_rtts"], {"coalesced": 2, "bjp": 2})
        self.assertEqual(step["delta_in_baseline_rtts_ci95"]["reference"], [2, 2])


if __name__ == "__main__":
    unittest.main()
