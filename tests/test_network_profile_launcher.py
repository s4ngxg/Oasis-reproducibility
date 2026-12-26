import json
import fcntl
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class NetworkProfileLauncherTests(unittest.TestCase):
    def environment(self, root: Path, fail_netem=False):
        for name in ("initiator_public.key", "responder_public.key",
                     "responder_secret.key"):
            path = root / name
            path.write_text("a" * 40 + "\n", encoding="ascii")
            if name.endswith("_secret.key"):
                path.chmod(0o600)
        binaries = root / "bin"
        binaries.mkdir()
        sudo = binaries / "sudo"
        sudo.write_text('#!/bin/sh\n[ "$1" = "-n" ] && shift\nexec "$@"\n',
                        encoding="ascii")
        sudo.chmod(0o755)
        tc = binaries / "tc"
        tc.write_text(
            '#!/bin/sh\nprintf "%s\\n" "$*" >> "$TC_COMMANDS"\n'
            'case "$*" in\n'
            '  *"handle 30: netem"*) [ "$FAIL_NETEM" = "1" ] && exit 29 ;;\n'
            '  "-j qdisc show"*) printf "%s\\n" "$TC_QDISC" ;;\n'
            '  "-j filter show"*) printf "[]\\n" ;;\n'
            'esac\nexit 0\n', encoding="ascii")
        tc.chmod(0o755)
        return {**os.environ, "PATH": f"{binaries}:{os.environ['PATH']}",
                "TC_COMMANDS": str(root / "commands.txt"),
                "TC_QDISC": '[{"kind":"noqueue","handle":"0:","root":true}]',
                "FAIL_NETEM": "1" if fail_netem else "0"}

    def test_filters_are_tcp_only_and_default_traffic_is_unshaped(self):
        for direction, field in (("src", "src"), ("dst", "dst")):
            with self.subTest(direction=direction), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                env = self.environment(root)
                subprocess.run(
                    ["bash", str(ROOT / "scripts/cloud_netem_profile.sh"),
                     "apply", "ens5", "loss5", "egress", direction],
                    env=env, check=True, capture_output=True, text=True)
                commands = (root / "commands.txt").read_text(encoding="ascii")
                self.assertIn("priomap " + " ".join(["0"] * 16), commands)
                self.assertIn(f"flower skip_hw ip_proto tcp {field}_port 9300 classid 1:3", commands)
                self.assertIn("-j filter show dev ens5 parent 1:", commands)

    def test_partial_apply_failure_is_cleaned_before_launching_campaign(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            env = self.environment(root, fail_netem=True)
            env.update({"NETWORK_PROFILE": "loss5", "PROFILE_ENDPOINT": "server",
                        "NETWORK_INTERFACE": "ens5", "OUTPUT_DIR": str(root / "results")})
            result = subprocess.run(
                ["bash", str(ROOT / "scripts/run_native_network_profile_role.sh"),
                 "server", "eu_to_us", "rollback-test", str(root)],
                env=env, capture_output=True, text=True)
            self.assertEqual(result.returncode, 29, result.stderr)
            commands = (root / "commands.txt").read_text(encoding="ascii").splitlines()
            self.assertEqual(commands[-1], "qdisc del dev ens5 root handle 1: prio")
            self.assertFalse(list((root / "results").glob("*.json")))

    def test_existing_explicit_qdisc_is_not_replaced_or_cleared(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            env = self.environment(root)
            env.update({"NETWORK_PROFILE": "loss5", "PROFILE_ENDPOINT": "server",
                        "NETWORK_INTERFACE": "ens5", "OUTPUT_DIR": str(root / "results"),
                        "TC_QDISC": '[{"kind":"fq_codel","handle":"4:","root":true}]'})
            result = subprocess.run(
                ["bash", str(ROOT / "scripts/run_native_network_profile_role.sh"),
                 "server", "eu_to_us", "foreign-qdisc", str(root)],
                env=env, capture_output=True, text=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("explicitly configured qdisc", result.stderr)
            self.assertEqual((root / "commands.txt").read_text().splitlines(),
                             ["-j qdisc show dev ens5"])

    def test_concurrent_netem_lease_rejects_before_querying_tc(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            env = self.environment(root)
            env.update({"NETWORK_PROFILE": "loss5", "PROFILE_ENDPOINT": "server",
                        "NETWORK_INTERFACE": "ens5", "OUTPUT_DIR": str(root / "results")})
            with open("/proc/self/ns/net", "rb") as lease:
                fcntl.flock(lease, fcntl.LOCK_EX | fcntl.LOCK_NB)
                result = subprocess.run(
                    ["bash", str(ROOT / "scripts/run_native_network_profile_role.sh"),
                     "server", "eu_to_us", "busy-qdisc", str(root)],
                    env=env, capture_output=True, text=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("holds this network namespace", result.stderr)
            self.assertFalse((root / "commands.txt").exists())

    def test_invalid_service_port_fails_before_tc(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            env = self.environment(root)
            env.update({"NETWORK_PROFILE": "loss5", "PROFILE_ENDPOINT": "server",
                        "NETWORK_INTERFACE": "ens5", "OUTPUT_DIR": str(root / "results"),
                        "BASE_PORT": "22"})
            result = subprocess.run(
                ["bash", str(ROOT / "scripts/run_native_network_profile_role.sh"),
                 "server", "eu_to_us", "invalid-port", str(root)],
                env=env, capture_output=True, text=True)
            self.assertEqual(result.returncode, 2, result.stderr)
            self.assertFalse((root / "commands.txt").exists())

    def test_invalid_campaign_prefix_fails_before_credentials_or_tc(self):
        for prefix in ("", "../escape", "/tmp/escape", "has space", "-bad",
                       "a" * 129):
            with self.subTest(prefix=prefix), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                env = self.environment(root)
                env.update({"NETWORK_PROFILE": "loss5", "PROFILE_ENDPOINT": "server",
                            "NETWORK_INTERFACE": "ens5", "OUTPUT_DIR": str(root / "results")})
                result = subprocess.run(
                    ["bash", str(ROOT / "scripts/run_native_network_profile_role.sh"),
                     "server", "eu_to_us", prefix, str(root)],
                    env=env, capture_output=True, text=True)
                self.assertEqual(result.returncode, 2, result.stderr)
                self.assertFalse((root / "commands.txt").exists())

    def test_missing_credentials_fails_before_tc(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            env = self.environment(root)
            env.update({"NETWORK_PROFILE": "loss5", "PROFILE_ENDPOINT": "server",
                        "NETWORK_INTERFACE": "ens5", "OUTPUT_DIR": str(root / "results")})
            result = subprocess.run(
                ["bash", str(ROOT / "scripts/run_native_network_profile_role.sh"),
                 "server", "eu_to_us", "missing-auth", str(root / "does-not-exist")],
                env=env, capture_output=True, text=True)
            self.assertEqual(result.returncode, 1, result.stderr)
            self.assertFalse((root / "commands.txt").exists())

    def test_loopback_route_rejects_nonlocal_peer_or_interface(self):
        for peer, interface in (("192.0.2.1", "lo"), ("127.0.0.1", "ens5")):
            with self.subTest(peer=peer, interface=interface), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                env = self.environment(root)
                env.update({"NETWORK_PROFILE": "loss5", "NETWORK_INTERFACE": interface,
                            "OUTPUT_DIR": str(root / "results")})
                result = subprocess.run(
                    ["bash", str(ROOT / "scripts/run_native_network_profile_role.sh"),
                     "client", "loopback", "invalid-loopback", str(root), peer],
                    env=env, capture_output=True, text=True)
                self.assertEqual(result.returncode, 2, result.stderr)
                self.assertFalse((root / "commands.txt").exists())

    def test_existing_evidence_is_not_overwritten_or_shaped(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            output = root / "results"
            output.mkdir()
            existing = output / "preserved-loss5-server.json"
            existing.write_text("original\n", encoding="ascii")
            env = self.environment(root)
            env.update({"NETWORK_PROFILE": "loss5", "PROFILE_ENDPOINT": "server",
                        "NETWORK_INTERFACE": "ens5", "OUTPUT_DIR": str(output)})
            result = subprocess.run(
                ["bash", str(ROOT / "scripts/run_native_network_profile_role.sh"),
                 "server", "eu_to_us", "preserved", str(root)],
                env=env, capture_output=True, text=True)
            self.assertEqual(result.returncode, 1, result.stderr)
            self.assertEqual(existing.read_text(encoding="ascii"), "original\n")
            self.assertFalse((root / "commands.txt").exists())


if __name__ == "__main__":
    unittest.main()
