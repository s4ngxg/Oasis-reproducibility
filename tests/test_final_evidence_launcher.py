from __future__ import annotations

import json
import os
import fcntl
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
LAUNCHER = ROOT / "scripts" / "run_final_evidence_role.sh"
NETWORK_PROFILE = ROOT / "scripts" / "run_native_network_profile_role.sh"


class FinalEvidenceLauncherTests(unittest.TestCase):
    def dry_run(
        self, profile: str, overrides: dict[str, str] | None = None
    ) -> dict[str, object]:
        environment = dict(os.environ)
        environment["DRY_RUN"] = "1"
        environment.update(overrides or {})
        process = subprocess.run(
            [
                str(LAUNCHER),
                "server",
                "eu_to_us",
                profile,
                f"test-{profile}",
                str(ROOT),
            ],
            cwd=ROOT,
            env=environment,
            capture_output=True,
            text=True,
            check=True,
        )
        return json.loads(process.stdout)

    def test_final_profiles_have_fixed_workloads_and_one_shared_port(self) -> None:
        expected = {
            "primary": ([3, 5, 8, 16], [1], 100, 10, 9300),
            "load": ([8, 16], [1, 64, 128, 1024], 20, 5, 9300),
            "load-1024": ([8, 16], [1024], 20, 5, 9300),
            "load-fixed-p": ([3, 5, 8, 16], [64], 20, 5, 9300),
            "allocation": ([8, 16], [1, 128], 10, 2, 9300),
            "syscall": ([8], [1, 128], 5, 1, 9300),
            "pcap": ([8], [1], 20, 5, 9300),
            "discontinuity": ([3, 5, 6, 7, 8, 9, 12, 16], [1], 50, 10, 9300),
            "discontinuity-allocation": (
                [3, 5, 6, 7, 8, 9, 12, 16], [1], 10, 2, 9300
            ),
            "discontinuity-syscall": (
                [3, 5, 6, 7, 8, 9, 12, 16], [1], 5, 1, 9300
            ),
        }
        for profile, values in expected.items():
            report = self.dry_run(profile)
            participants, pairs, trials, warmup, service_port = values
            self.assertEqual(report["participants"], participants)
            self.assertEqual(report["concurrent_pair_values"], pairs)
            self.assertEqual(report["measured_trials"], trials)
            self.assertEqual(report["warmup_trials"], warmup)
            self.assertEqual(report["pedersen_generator_probe"], profile in {"primary", "load-1024"})
            self.assertEqual(report["service_port"], service_port)
            self.assertEqual(report["public_listener_count"], 1)
            self.assertEqual(len(report["modes"]), 5)

    def test_client_requires_server_address(self) -> None:
        process = subprocess.run(
            [
                str(LAUNCHER),
                "client",
                "eu_to_us",
                "primary",
                "missing-server",
                str(ROOT),
            ],
            cwd=ROOT,
            capture_output=True,
            text=True,
        )
        self.assertEqual(process.returncode, 2)

    def test_packet_capture_profiles_select_one_cell(self) -> None:
        modes = {
            "reference": "reference-itemwise",
            "coalesced": "phase-coalesced-batch-verification",
            "bjp": "batch-joint-presigning-batch-verification",
        }
        for items in (9, 11, 13, 15):
            for suffix, mode in modes.items():
                profile = f"pcap-k{items}-{suffix}"
                with self.subTest(profile=profile):
                    report = self.dry_run(profile)
                    self.assertEqual(report["participants"], [(items + 1) // 2])
                    self.assertEqual(report["concurrent_pair_values"], [1])
                    self.assertEqual(report["modes"], [mode])
                    self.assertTrue(report["campaign_id"].endswith(f"-{profile}"))

    def test_comparator_profile_opts_in_to_six_modes(self) -> None:
        report = self.dry_run("comparator")
        self.assertEqual(len(report["modes"]), 6)
        self.assertIn("reference-itemwise", report["modes"])
        self.assertIn("overlapped-independent-itemwise", report["modes"])
        self.assertEqual(report["participants"], [5, 6, 7, 8, 16])
        self.assertEqual(report["concurrent_pair_values"], [1, 64, 128, 1024])

    def test_invalid_campaign_id_fails_before_dry_run(self) -> None:
        for campaign in ("../escape", "/tmp/escape", "has space", "-bad", "a" * 129):
            with self.subTest(campaign=campaign):
                process = subprocess.run(
                    [str(LAUNCHER), "server", "eu_to_us", "primary", campaign, str(ROOT)],
                    cwd=ROOT,
                    env={**os.environ, "DRY_RUN": "1"},
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(process.returncode, 2)

    def test_existing_output_is_not_overwritten(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "scripts").mkdir()
            launcher = root / "scripts" / LAUNCHER.name
            shutil.copyfile(LAUNCHER, launcher)
            campaign = "existing-output-regression"
            output = root / "results" / "cloud" / "final" / f"{campaign}-server.json"
            output.parent.mkdir(parents=True, exist_ok=True)
            output.write_text("preserved\n", encoding="ascii")
            process = subprocess.run(
                ["bash", str(launcher), "server", "eu_to_us", "primary", campaign, str(root)],
                env={**os.environ, "DRY_RUN": "0"},
                capture_output=True,
                text=True,
                timeout=10,
            )
            self.assertEqual(process.returncode, 1, process.stderr)
            self.assertIn("evidence already exists", process.stderr)
            self.assertEqual(output.read_text(encoding="ascii"), "preserved\n")

    def test_active_launcher_lock_rejects_second_runner(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "scripts").mkdir()
            launcher = root / "scripts" / LAUNCHER.name
            shutil.copyfile(LAUNCHER, launcher)
            output = root / "results" / "cloud" / "final"
            output.mkdir(parents=True)
            with (output / ".campaign-server.launcher.lock").open("w") as lock:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                process = subprocess.run(
                    ["bash", str(launcher), "server", "eu_to_us", "primary", "campaign", str(root)],
                    env={**os.environ, "DRY_RUN": "0"},
                    capture_output=True, text=True, timeout=10,
                )
                self.assertEqual(process.returncode, 1, process.stderr)
                self.assertIn("already running", process.stderr)
                self.assertFalse(list(output.glob("*.json")))

    def test_shared_base_port_override_preserves_fixed_workloads(self) -> None:
        for profile in (
            "primary", "load", "load-fixed-p", "allocation", "syscall", "pcap",
            "discontinuity", "discontinuity-allocation", "discontinuity-syscall"
        ):
            report = self.dry_run(
                profile, {"BASE_PORT": "9300"}
            )
            self.assertEqual(report["service_port"], 9300)

    def test_network_fault_runner_and_qdisc_profile_parse(self) -> None:
        for script in (
            NETWORK_PROFILE,
            ROOT / "scripts" / "cloud_netem_profile.sh",
        ):
            subprocess.run(["bash", "-n", str(script)], cwd=ROOT, check=True)
        result = subprocess.run(
            [str(ROOT / "scripts" / "cloud_netem_profile.sh"),
             "clear", "lo", "jitter20", "egress"],
            cwd=ROOT, capture_output=True, text=True, check=True,
        )
        self.assertEqual(result.returncode, 0)

    def test_network_profile_selects_endpoint_port_direction(self) -> None:
        script = (ROOT / "scripts" / "cloud_netem_profile.sh").read_text(
            encoding="utf-8"
        )
        self.assertIn('src_port "$PORT"', script)
        self.assertIn('dst_port "$PORT"', script)
        runner = NETWORK_PROFILE.read_text(encoding="utf-8")
        self.assertIn('CAMPAIGN_ID="${CAMPAIGN_PREFIX}-${PROFILE}"', runner)
        self.assertIn('${CAMPAIGN_ID}-${ROLE}.json', runner)
        for filter_direction in ("src", "dst"):
            subprocess.run(
                [
                    str(ROOT / "scripts" / "cloud_netem_profile.sh"),
                    "clear", "lo", "jitter20", "egress", filter_direction,
                ],
                cwd=ROOT,
                check=True,
                capture_output=True,
                text=True,
            )


if __name__ == "__main__":
    unittest.main()
