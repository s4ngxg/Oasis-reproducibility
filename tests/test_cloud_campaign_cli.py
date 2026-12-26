import json
import os
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock


ROOT = Path(__file__).resolve().parents[1]
RUNNER = ROOT / "scripts" / "run_cloud_campaign.py"
sys.path.insert(0, str(ROOT / "scripts"))

import run_cloud_campaign  # noqa: E402


class CloudCampaignCliTests(unittest.TestCase):
    def test_phase_journal_preflight_counts_warmups_and_all_modes(self):
        stages = run_cloud_campaign.make_stages(
            "journal-capacity", [8, 16], [1024], list(run_cloud_campaign.DEFAULT_MODES), 20, 5
        )
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "not-created" / "journal"
            storage = SimpleNamespace(f_files=4_000_000, f_favail=3_000_000, f_bavail=40, f_frsize=4096)

            def stat(path):
                if path != Path(directory):
                    raise FileNotFoundError(path)
                return storage

            with mock.patch.dict(os.environ, {"OASIS_PHASE_JOURNAL_ROOT": str(root)}), \
                    mock.patch.object(run_cloud_campaign.os, "statvfs", side_effect=stat):
                check = run_cloud_campaign.phase_journal_capacity(stages)
            self.assertFalse(root.exists())
            self.assertEqual(check["filesystem_sample_path"], directory)
            self.assertEqual(check["max_stage_phase_records"], 160_768)
            self.assertEqual(check["phase_records_if_all_stages_retained"], 7_628_800)
            self.assertEqual(check["free_bytes_observed"], 163_840)
            self.assertTrue(check["inodes_fit_one_stage_records"])
            self.assertFalse(check["inodes_fit_all_stage_records"])

    def test_server_rejects_insufficient_journal_inodes_before_launch(self):
        args = [str(RUNNER), "--role", "server", "--route", "loopback", "--campaign-id", "low-inodes",
                "--output", "/tmp/oasis-must-not-run-with-low-inodes.json"]
        with mock.patch.object(sys, "argv", args), \
                mock.patch.object(run_cloud_campaign, "campaign_capacity",
                                  return_value={"nofile_budget_sufficient": True,
                                                "estimated_pid_budget_sufficient": None}), \
                mock.patch.object(run_cloud_campaign, "phase_journal_capacity",
                                  return_value={"inodes_fit_one_stage_records": False, "free_inodes_observed": 1,
                                                "max_stage_phase_records": 160_768}), \
                mock.patch.object(run_cloud_campaign, "ensure_native_build") as build, \
                mock.patch.object(sys, "stderr") as stderr:
            with self.assertRaises(SystemExit) as rejected:
                run_cloud_campaign.main()
        self.assertEqual(rejected.exception.code, 2)
        build.assert_not_called()
        self.assertTrue(any("below the largest stage" in str(call) for call in stderr.write.call_args_list))

    def test_pedersen_probe_rejects_different_point_or_binary(self):
        binary = Path("/fixture/preswap_server")
        expected = run_cloud_campaign.PEDERSEN_RFC9380_SEC1
        with mock.patch.object(run_cloud_campaign, "sha256", return_value="a" * 64):
            with mock.patch.object(run_cloud_campaign.subprocess, "run") as runner:
                runner.return_value.stdout = expected + "\n"
                self.assertEqual(run_cloud_campaign.read_pedersen_generator(binary, "a" * 64),
                                 {"sec1_uncompressed_hex": expected, "binary_sha256": "a" * 64})
                with self.assertRaisesRegex(RuntimeError, "binary changed"):
                    run_cloud_campaign.read_pedersen_generator(binary, "b" * 64)
                runner.return_value.stdout = "04" + "00" * 64
                with self.assertRaisesRegex(RuntimeError, "does not load the RFC 9380"):
                    run_cloud_campaign.read_pedersen_generator(binary, "a" * 64)

    def run_dry(self, *extra):
        return subprocess.run(
            [
                sys.executable,
                str(RUNNER),
                "--role",
                "server",
                "--route",
                "test_to_us",
                "--campaign-id",
                "dry-run-test",
                "--participants",
                "3",
                "--modes",
                "batch-joint-presigning-batch-verification",
                "--trials",
                "1",
                "--warmup",
                "0",
                "--base-port",
                "30000",
                "--output",
                "/tmp/oasis-cloud-dry-run-unused.json",
                "--dry-run",
                *extra,
            ],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=False,
        )

    def test_dry_run_reports_one_shared_service_port(self):
        process = self.run_dry()
        self.assertEqual(process.returncode, 0, process.stderr)
        report = json.loads(process.stdout)
        self.assertEqual(report["stage_count"], 1)
        self.assertEqual(report["service_port"], 30000)
        self.assertEqual(report["public_listener_count"], 1)
        self.assertEqual(report["maximum_parallel_pairs"], 3)
        expected_workers = min(max(1, os.cpu_count() or 1), 3)
        self.assertEqual(report["worker_pool_size"], expected_workers)
        self.assertEqual(
            report["server_process_upper_bound"], expected_workers + 1
        )

    def test_failed_client_stage_records_unconfirmed_pairs_separately(self):
        stage = run_cloud_campaign.Stage(3, 2, "reference-itemwise", 0, False)
        args = SimpleNamespace(
            profile_sample_interval_ms=10, record_outcomes=True, campaign_id="fault-study",
            route="sg_to_us", role="client", host="localhost", bind="127.0.0.1",
            base_port=9300, io_timeout_ms=100, auth_paths={}, profiling_mode="timing",
            completion_ack_timeout_ms=10, completion_retries=1,
            completion_retry_delay_ms=0, process_timeout_seconds=1,
            stage_outcomes=[], planned_stages=2, schedule_sha256="a" * 64,
            participant_values=[3], concurrent_pair_values=[2], mode_values=["reference-itemwise"],
            trials=2, warmup=0, outcome_runner_sha256="b" * 64,
            environment={"binary_sha256": "c" * 64, "protocol_source_sha256": "d" * 64},
        )
        failed = mock.Mock(returncode=7, pid=1234)
        failed.communicate.return_value = ("", "test failure")
        failed.poll.return_value = 7
        remaining = mock.Mock(pid=1235)
        remaining.poll.return_value = None
        with mock.patch.object(run_cloud_campaign, "command_for", side_effect=lambda *_: ["test"]), \
                mock.patch.object(run_cloud_campaign, "StageProcessSampler"), \
                mock.patch.object(run_cloud_campaign.subprocess, "Popen", side_effect=[failed, remaining]):
            with self.assertRaisesRegex(RuntimeError, "pair=0 rc=7"):
                run_cloud_campaign.run_client_stage(args, stage, 0)
        remaining.kill.assert_called_once()
        with tempfile.TemporaryDirectory() as temporary:
            args.output = Path(temporary) / "campaign.json"
            run_cloud_campaign.persist_stage_outcome(args, stage, 0, {
                "status": "aborted", **args.client_stage_failure,
            })
            report = json.loads(args.output.with_suffix(".outcomes.json").read_text())
            row = report["stages"][0]
            self.assertEqual(report["planned_stages"], 2)
            self.assertEqual(row["attempted_pairs"], 2)
            self.assertEqual(row["failed_pairs"], 1)
            self.assertEqual(row["completed_pairs"], 0)
            self.assertEqual(row["unconfirmed_pairs"], 1)
            self.assertFalse(args.output.exists())

    def test_timeout_does_not_hide_other_verified_pairs_or_create_a_failure_verdict(self):
        stage = run_cloud_campaign.Stage(3, 2, "reference-itemwise", 0, False)
        args = SimpleNamespace(
            profile_sample_interval_ms=10, record_outcomes=True, campaign_id="fault-study",
            host="localhost", bind="127.0.0.1", base_port=9300, io_timeout_ms=100,
            auth_paths={}, profiling_mode="timing", completion_ack_timeout_ms=10,
            completion_retries=1, completion_retry_delay_ms=0, process_timeout_seconds=1,
        )
        pending = mock.Mock(pid=1234)
        pending.poll.return_value = None
        pending.communicate.side_effect = [subprocess.TimeoutExpired("fixture", 1), ("", "")]
        good = mock.Mock(pid=1235)
        good.poll.return_value = 0
        good.communicate.return_value = ("valid", "")
        row = {"pair_id": 1, "wall_ns": 50, "verifier_fallbacks": 2}
        with (
            mock.patch.object(run_cloud_campaign, "command_for", return_value=["test"]),
            mock.patch.object(run_cloud_campaign, "StageProcessSampler"),
            mock.patch.object(run_cloud_campaign.subprocess, "Popen", side_effect=[pending, good]),
            mock.patch.object(run_cloud_campaign, "collect_client_row", return_value=row) as collect,
        ):
            with self.assertRaises(subprocess.TimeoutExpired):
                run_cloud_campaign.run_client_stage(args, stage, 0)
        pending.kill.assert_called_once()
        good.kill.assert_not_called()
        collect.assert_called_once()
        outcome = args.client_stage_failure
        self.assertEqual((outcome["attempted_pairs"], outcome["completed_pairs"],
                          outcome["failed_pairs"], outcome["unconfirmed_pairs"]), (2, 1, 0, 1))
        self.assertEqual(outcome["completed_pair_latencies"], [{"pair_id": 1, "wall_ns": 50}])
        self.assertEqual(outcome["verifier_fallbacks"], 2)

    def test_load_dimensions_are_independent(self):
        process = self.run_dry(
            "--participants", "8,16", "--concurrent-pairs", "1,128"
        )
        self.assertEqual(process.returncode, 0, process.stderr)
        report = json.loads(process.stdout)
        self.assertEqual(report["stage_count"], 4)
        self.assertEqual(report["maximum_parallel_pairs"], 128)
        self.assertEqual(report["service_port"], 30000)
        self.assertEqual(report["public_listener_count"], 1)

    def test_worker_pool_is_capped_by_parallel_sessions(self):
        process = self.run_dry("--concurrent-pairs", "1", "--worker-count", "8")
        self.assertEqual(process.returncode, 0, process.stderr)
        report = json.loads(process.stdout)
        self.assertEqual(report["worker_pool_size"], 1)
        self.assertEqual(report["server_process_upper_bound"], 2)

    def test_cycle_rejects_two_participants(self):
        process = self.run_dry("--participants", "2")
        self.assertNotEqual(process.returncode, 0)
        self.assertIn("integers >= 3", process.stderr)

    def test_duplicate_participants_are_rejected(self):
        process = self.run_dry("--participants", "3,3")
        self.assertNotEqual(process.returncode, 0)
        self.assertIn("must not contain duplicates", process.stderr)

    def test_syscall_dry_run_has_no_filesystem_side_effect(self):
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary) / "must-not-be-created"
            process = self.run_dry(
                "--profiling-mode", "syscall",
                "--profile-output-dir", str(output),
            )
            self.assertEqual(process.returncode, 0, process.stderr)
            self.assertFalse(output.exists())

    def test_identifier_paths_are_rejected_before_dry_run(self):
        for field, value in (("--campaign-id", "../escape"),
                             ("--route", "/tmp/escape"),
                             ("--campaign-id", "has space"),
                             ("--route", "-bad")):
            with self.subTest(field=field, value=value):
                process = self.run_dry(field, value)
                self.assertNotEqual(process.returncode, 0)

    def test_existing_output_is_not_overwritten(self):
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary) / "existing.json"
            output.write_text("preserved\n", encoding="ascii")
            process = subprocess.run(
                [sys.executable, str(RUNNER),
                 "--role", "server", "--route", "test_to_us",
                 "--campaign-id", "no-overwrite", "--participants", "3",
                 "--modes", "batch-joint-presigning-batch-verification",
                 "--trials", "1", "--warmup", "0", "--base-port", "30000",
                 "--output", str(output)],
                cwd=ROOT, capture_output=True, text=True, check=False,
            )
            self.assertNotEqual(process.returncode, 0)
            self.assertIn("output already exists", process.stderr)
            self.assertEqual(output.read_text(encoding="ascii"), "preserved\n")

    def test_completed_stage_cleanup_removes_only_its_worker_journal(self):
        with tempfile.TemporaryDirectory() as temporary:
            with mock.patch.dict(
                os.environ, {"OASIS_PHASE_JOURNAL_ROOT": temporary}
            ):
                journal = run_cloud_campaign.worker_phase_journal_dir(
                    "cleanup-test", 2, 0
                )
                self._write_phase_record(journal, expiry=int(time.time()) + 3600)
                other = Path(temporary) / "unrelated"
                other.mkdir()
                report = run_cloud_campaign.cleanup_worker_phase_journals(
                    "cleanup-test", 2, 1
                )
                self.assertEqual(report[0]["status"], "retained-unexpired")
                self.assertTrue(journal.exists())
                self.assertTrue((journal / ".completed").exists())
                self.assertFalse((journal / ".retired").exists())
                self.assertTrue(other.exists())

    @staticmethod
    def _write_phase_record(directory: Path, *, expiry: int,
                            name: str = "00" * 32 + "-00000000.phase") -> Path:
        sid = bytes.fromhex("00" * 32)
        request = b"request"
        state = b"state"
        header = (
            b"OASISPH1" + sid + (0).to_bytes(8, "big") +
            expiry.to_bytes(8, "big") + len(request).to_bytes(8, "big") +
            len(state).to_bytes(4, "big")
        )
        path = directory / name
        path.write_bytes(header + request + state)
        path.chmod(0o600)
        return path

    def test_cleanup_prunes_only_expired_records_and_keeps_tombstone(self):
        with tempfile.TemporaryDirectory() as temporary:
            with mock.patch.dict(
                os.environ, {"OASIS_PHASE_JOURNAL_ROOT": temporary}
            ):
                journal = run_cloud_campaign.worker_phase_journal_dir(
                    "expired-cleanup", 3, 0
                )
                self._write_phase_record(journal, expiry=int(time.time()) - 1)
                report = run_cloud_campaign.cleanup_worker_phase_journals(
                    "expired-cleanup", 3, 1
                )
                self.assertEqual(report[0]["status"], "retired")
                self.assertFalse(list(journal.glob("*.phase")))
                self.assertTrue((journal / ".retired").is_file())
                with self.assertRaisesRegex(RuntimeError, "retired"):
                    run_cloud_campaign.worker_phase_journal_dir(
                        "expired-cleanup", 3, 0
                    )

    def test_cleanup_fails_closed_on_unknown_or_pending_state(self):
        with tempfile.TemporaryDirectory() as temporary:
            with mock.patch.dict(
                os.environ, {"OASIS_PHASE_JOURNAL_ROOT": temporary}
            ):
                journal = run_cloud_campaign.worker_phase_journal_dir(
                    "uncertain-cleanup", 4, 0
                )
                (journal / "unknown").write_text("do not remove")
                with self.assertRaisesRegex(RuntimeError, "unknown"):
                    run_cloud_campaign.cleanup_worker_phase_journals(
                        "uncertain-cleanup", 4, 1
                    )
                self.assertTrue((journal / "unknown").exists())

    def test_mode_order_is_deterministic_and_position_counterbalanced(self):
        modes = list(run_cloud_campaign.DEFAULT_MODES)
        orders = [
            run_cloud_campaign.ordered_modes(
                "campaign-a", 8, 64, modes, trial, False
            )
            for trial in range(len(modes))
        ]
        self.assertEqual(
            orders,
            [
                run_cloud_campaign.ordered_modes(
                    "campaign-a", 8, 64, modes, trial, False
                )
                for trial in range(len(modes))
            ],
        )
        for position in range(len(modes)):
            self.assertEqual(
                {order[position] for order in orders}, set(modes)
            )

    def test_execution_id_is_fresh_per_mode_but_workload_seed_is_paired(self):
        first = run_cloud_campaign.Stage(8, 64, "reference-itemwise", 3, False)
        second = run_cloud_campaign.Stage(
            8, 64, "batch-joint-presigning-batch-verification", 3, False
        )
        self.assertNotEqual(
            run_cloud_campaign.execution_id("campaign-a", first, 7),
            run_cloud_campaign.execution_id("campaign-a", second, 7),
        )
        self.assertEqual(
            run_cloud_campaign.context_seed("campaign-a", first, 7),
            run_cloud_campaign.context_seed("campaign-a", second, 7),
        )

    def test_completion_retry_frames_do_not_change_logical_schedule(self):
        stage = run_cloud_campaign.Stage(
            8, 15, "phase-coalesced-itemwise", 0, False
        )
        row = {
            "sent_frames": 3,
            "received_frames": 3,
        }
        run_cloud_campaign.validate_native_row(row, stage, "client")

    def test_relic_provenance_accepts_only_the_pinned_commit(self):
        completed = subprocess.CompletedProcess(
            args=[], returncode=0,
            stdout=run_cloud_campaign.RELIC_COMMIT + "\n", stderr="",
        )
        with mock.patch.object(
            run_cloud_campaign.subprocess, "run", return_value=completed
        ):
            self.assertEqual(
                run_cloud_campaign.verified_relic_commit(Path("/unused")),
                run_cloud_campaign.RELIC_COMMIT,
            )

    def test_relic_provenance_rejects_a_different_commit(self):
        completed = subprocess.CompletedProcess(
            args=[], returncode=0, stdout="0" * 40 + "\n", stderr="",
        )
        with mock.patch.object(
            run_cloud_campaign.subprocess, "run", return_value=completed
        ):
            with self.assertRaisesRegex(RuntimeError, "commit mismatch"):
                run_cloud_campaign.verified_relic_commit(Path("/unused"))


if __name__ == "__main__":
    unittest.main()
