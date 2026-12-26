import copy
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

from write_native_network_manifest import build_manifest, netem_counter_delta, validate_tc_snapshot, PROFILES


def result_payload(campaign="netem-loss5", role="client", route="eu_to_us"):
    return {
        "schema": "oasis-preswap-cloud-v8", "role": role, "route": route,
        "campaign_id": campaign, "authenticated_transport": True,
        "transport_security": {"mechanism": "ZeroMQ CURVE"},
        "runtime": {"service_port": 9300, "profiling_mode": "timing"},
        "environment": {"protocol_source_sha256": "a" * 64},
        "provenance": {"runner_sha256": "b" * 64}, "samples": [{"trial": 0}],
    }


def snapshot(profile="loss5", direction="dst", port=9300):
    options = {"limit": 1000, "ecn": False, "gap": 0}
    if profile in ("loss5", "burst5"):
        options["loss-random"] = {"loss": .05, "correlation": .25 if profile == "burst5" else 0}
    else:
        options["delay"] = {"delay": .02, "jitter": 0 if profile == "delay20" else .01,
                            "correlation": 0}
    if profile == "reorder10":
        options.update(reorder={"reorder": .1, "correlation": .5}, gap=1)
    qdiscs = [
        {"kind": "prio", "handle": "1:", "root": True,
         "options": {"bands": 3, "priomap": [0] * 16, "multiqueue": False}},
        {"kind": "netem", "handle": "30:", "parent": "1:3", "options": options},
    ]
    header = {"protocol": "ip", "pref": 3, "kind": "flower", "chain": 0}
    filters = [header, {**header, "options": {
        "handle": 1, "classid": "1:3", "skip_hw": True, "not_in_hw": True,
        "keys": {"eth_type": "ipv4", "ip_proto": "tcp", f"{direction}_port": port}}}]
    return qdiscs, filters


def encode_snapshot(value):
    return "\n".join(json.dumps(part) for part in value) + "\n"


def evidence(profile="loss5", direction="dst", before=None, after=None, fmt="json-v1"):
    default = snapshot(profile, direction)
    return "".join(
        f"oasis_netem_profile={action} device=ens5 profile={profile} "
        f"direction=egress filter={direction} service_port=9300 tc_format={fmt}\n"
        + encode_snapshot(value if value is not None else default)
        for action, value in (("apply", before), ("observe", after)))


class NativeNetworkManifestTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.result = self.root / "result.json"
        self.result.write_text(json.dumps(result_payload()))
        self.tc = self.root / "tc.txt"

    def build(self, **kwargs):
        options = dict(role="client", route="eu_to_us", campaign_id="netem-loss5",
                       profile="loss5", endpoint="client", service_port=9300, tc_path=self.tc)
        options.update(kwargs)
        return build_manifest(self.result, **options)

    def test_all_profiles_and_endpoint_directions(self):
        for profile in PROFILES:
            for role, direction in (("client", "dst"), ("server", "src")):
                with self.subTest(profile=profile, role=role):
                    self.result.write_text(json.dumps(result_payload(role=role)))
                    self.tc.write_text(evidence(profile, direction))
                    result = self.build(profile=profile, role=role, endpoint=role)
                    self.assertTrue(result["local_profile_applied"])
                    self.assertEqual(result["filter_direction"], direction)
                    self.assertEqual(result["sample_count"], 1)
                    self.assertEqual(result["tc_observations"]["apply"]["filter_keys"][f"{direction}_port"], 9300)

    def test_delay_cannot_substitute_for_loss(self):
        self.tc.write_text(evidence(before=snapshot("delay20")))
        with self.assertRaisesRegex(ValueError, "netem parameters"):
            self.build()

    def test_iproute2_reported_prng_seed_is_preserved_and_must_match(self):
        before, after = snapshot(), snapshot()
        for value in (before, after):
            value[0][1]["options"]["seed"] = 2**64 - 1
        self.tc.write_text(evidence(before=before, after=after))
        self.assertEqual(self.build()["tc_observations"]["observe"]["netem"]["seed"], 2**64 - 1)
        for seed in (True, -1, 2**64, "12", 12):
            after[0][1]["options"]["seed"] = seed
            self.tc.write_text(evidence(before=before, after=after))
            with self.assertRaisesRegex(ValueError, "netem PRNG seed"):
                self.build()

    def test_counter_evidence_requires_traffic_and_no_reset(self):
        before, after = snapshot(), snapshot()
        before[0][1].update(bytes=0, packets=0, drops=0)
        after[0][1].update(bytes=200, packets=2, drops=1)
        self.tc.write_text(evidence(before=before, after=after, fmt="json-v2"))
        self.assertEqual(netem_counter_delta(self.build()["tc_observations"]),
                         {"bytes": 200, "packets": 2, "drops": 1})
        for initial, final, reason in (
            (before, before, "without any transmitted"),
            (after, before, "counters decreased"),
            (before, snapshot(), "nonnegative netem"),
        ):
            self.tc.write_text(evidence(before=initial, after=final, fmt="json-v2"))
            with self.assertRaisesRegex(ValueError, reason):
                self.build()

    def test_each_netem_parameter_and_extra_impairments_are_checked(self):
        for profile in PROFILES:
            original = snapshot(profile)
            options = original[0][1]["options"]
            paths = [(key, sub) for key, value in options.items() if isinstance(value, dict)
                     for sub in value]
            paths += [("limit",), ("gap",), ("ecn",)]
            for path in paths:
                with self.subTest(profile=profile, path=path):
                    changed = copy.deepcopy(original)
                    target = changed[0][1]["options"]
                    for key in path[:-1]:
                        target = target[key]
                    target[path[-1]] = (not target[path[-1]] if path == ("ecn",)
                                        else target[path[-1]] + 1)
                    self.tc.write_text(evidence(profile, after=changed))
                    with self.assertRaisesRegex(ValueError, "netem parameters"):
                        self.build(profile=profile)
            changed = copy.deepcopy(original)
            changed[0][1]["options"]["duplicate"] = {"duplicate": .1, "correlation": 0}
            with self.assertRaises(ValueError):
                validate_tc_snapshot(encode_snapshot(changed).splitlines(), profile, "dst", 9300)

    def test_missing_wrong_and_additional_filters_fail_closed(self):
        mutations = [
            lambda q, f: f.clear(),
            lambda q, f: f.pop(),
            lambda q, f: f.append(copy.deepcopy(f[-1])),
            lambda q, f: f[-1]["options"]["keys"].update(dst_port=9000),
            lambda q, f: f[-1]["options"]["keys"].update(ip_proto="udp"),
            lambda q, f: f[-1]["options"]["keys"].update(src_port=9300),
            lambda q, f: f[-1]["options"].update(classid="1:1"),
            lambda q, f: f[-1]["options"].update(skip_hw=False),
            lambda q, f: f[-1]["options"].update(actions=[{"kind": "drop"}]),
            lambda q, f: f[-1].update(pref=1),
            lambda q, f: q[1].update(parent="1:2"),
            lambda q, f: q[0]["options"].update(priomap=[2] * 16),
            lambda q, f: q.append(copy.deepcopy(q[1])),
        ]
        for index, mutate in enumerate(mutations):
            with self.subTest(index=index):
                value = snapshot()
                mutate(*value)
                self.tc.write_text(evidence(after=value))
                with self.assertRaises(ValueError):
                    self.build()

    def test_legacy_malformed_duplicate_and_reordered_evidence_rejected(self):
        valid = evidence()
        cases = [valid.replace("tc_format=json-v1", ""),
                 valid.replace('"loss": 0.05', '"loss": 0.05, "loss": 0.05'),
                 valid + "trailing garbage\n",
                 valid.replace("oasis_netem_profile=observe", "oasis_netem_profile=apply"),
                 valid.replace("oasis_netem_profile=apply", "oasis_netem_profile=observe", 1),
                 valid.replace("service_port=9300", "service_port=9300 service_port=9000", 1),
                 "oasis_netem_profile=apply device=ens5 profile=loss5 direction=egress "
                 "filter=dst service_port=9300\nqdisc netem 30: root delay 100ms\n"]
        for value in cases:
            with self.subTest(value=value[:80]):
                self.tc.write_text(value)
                with self.assertRaises(ValueError):
                    self.build()

    def test_unshaped_endpoint_evidence_rules(self):
        self.tc.write_text("stale evidence\n")
        with self.assertRaisesRegex(ValueError, "must not claim"):
            self.build(endpoint="server")
        with self.assertRaisesRegex(ValueError, "requires local"):
            self.build(tc_path=None)
        self.assertFalse(self.build(endpoint="server", tc_path=None)["local_profile_applied"])

    def test_port_and_result_metadata_are_bound(self):
        payload = result_payload()
        payload["runtime"]["service_port"] = 9000
        self.result.write_text(json.dumps(payload))
        with self.assertRaisesRegex(ValueError, "port"):
            self.build(endpoint="server", tc_path=None)

    def test_real_tc_profiles_in_isolated_namespace(self):
        if not all(shutil.which(command) for command in ("unshare", "ip", "tc")):
            self.skipTest("kernel profile gate requires unshare, ip and tc")
        probe = subprocess.run(["unshare", "-Urn", "true"], capture_output=True)
        if probe.returncode:
            self.skipTest("unprivileged user/network namespaces are disabled")
        # sudo is unnecessary inside this private user/network namespace.
        shim = self.root / "sudo"
        shim.write_text('#!/bin/sh\n[ "$1" = "-n" ] && shift\nexec "$@"\n')
        shim.chmod(0o700)
        script = ROOT / "scripts/cloud_netem_profile.sh"
        environment = {**os.environ, "PATH": f"{self.root}:{os.environ['PATH']}", "PORT": "9300"}
        for profile in PROFILES:
            for role, direction in (("client", "dst"), ("server", "src")):
                with self.subTest(profile=profile, role=role):
                    result = subprocess.run([
                        "unshare", "-Urn", "bash", "-ec",
                        'ip link set lo up\n'
                        'bash "$1" apply lo "$2" egress "$3"\n'
                        'python3 -c \'import socket; s=socket.socket(); '
                        's.bind(("127.0.0.1", 9300)); s.listen(); '
                        'c=socket.create_connection(s.getsockname(), 5); a,_=s.accept(); '
                        'a.close(); c.close(); s.close()\'\n'
                        'bash "$1" observe lo "$2" egress "$3"\n'
                        'bash "$1" clear lo "$2" egress "$3"\n'
                        'tc -j qdisc show dev lo | python3 -c '
                        '\'import json,sys; assert all(q["handle"] == "0:" '
                        'for q in json.load(sys.stdin))\'',
                        "netem-test", str(script), profile, direction,
                    ], env=environment, capture_output=True, text=True, timeout=15)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.result.write_text(json.dumps(result_payload(role=role)))
                    self.tc.write_text(result.stdout)
                    manifest = self.build(profile=profile, role=role, endpoint=role)
                    self.assertTrue(manifest["local_profile_applied"])
                    self.assertGreater(netem_counter_delta(manifest["tc_observations"])["packets"], 0)


if __name__ == "__main__":
    unittest.main()
