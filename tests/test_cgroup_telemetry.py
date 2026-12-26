import sys
import unittest
from pathlib import Path
from unittest.mock import patch
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from run_cloud_campaign import (
    StageProcessSampler,
    campaign_capacity,
    cgroup_cpu_snapshot,
    cgroup_counter_delta,
    cgroup_cpu_stat_path,
    cgroup_interval,
    cgroup_memory_snapshot,
    cgroup_pids_headroom,
)
from resource import RLIM_INFINITY
from analyze_cloud_results import complete_counter_sum, format_synchronized_rss, synchronized_peak_rss


class CgroupTelemetryTests(unittest.TestCase):
    def test_nested_pid_limit_counts_tighter_parent_and_stays_inside_mount(self):
        with tempfile.TemporaryDirectory() as directory:
            mount = Path(directory) / "cgroup"
            member = mount / "account" / "benchmark"
            member.mkdir(parents=True)
            for path, limit, current in ((member, "max", "10"), (member.parent, "2048", "32"),
                                         (mount, "8192", "50"), (mount.parent, "2", "2")):
                (path / "pids.max").write_text(limit)
                (path / "pids.current").write_text(current)
            with patch("run_cloud_campaign.cgroup_v2_location", return_value=(member, mount)):
                snapshot = cgroup_pids_headroom()
                self.assertEqual(snapshot["available_tasks"], 2016)
                self.assertEqual([x["cgroup"] for x in snapshot["finite_limits"]], [str(member.parent), str(mount)])
                with patch("run_cloud_campaign.resource.getrlimit", return_value=(RLIM_INFINITY, RLIM_INFINITY)):
                    client = campaign_capacity("client", 1024, 4, "timing")
                    server = campaign_capacity("server", 1024, 4, "timing")
                self.assertTrue(client["nofile_budget_sufficient"])
                self.assertEqual(client["estimated_additional_peak_tasks"], 3073)
                self.assertFalse(client["estimated_pid_budget_sufficient"])
                self.assertEqual(server["estimated_additional_peak_tasks"], 17)
                self.assertTrue(server["estimated_pid_budget_sufficient"])

    def test_unavailable_pid_controller_is_unknown_not_unlimited(self):
        with patch("run_cloud_campaign.cgroup_v2_location", side_effect=OSError("not delegated")), \
                patch("run_cloud_campaign.resource.getrlimit", return_value=(1024, 65535)):
            capacity = campaign_capacity("client", 1024, 4, "syscall")
        self.assertIsNone(capacity["estimated_pid_budget_sufficient"])
        self.assertFalse(capacity["nofile_budget_sufficient"])
        self.assertEqual(capacity["estimated_additional_peak_tasks"], 4097)

    def test_changed_source_invalidates_interval(self):
        before = {"source": "/cgroup/a/cpu.stat", "source_identity": [1, 2],
                  "nr_periods": 10, "nr_throttled": 3, "throttled_usec": 50}
        counters, stable = cgroup_interval(before, dict(before))
        self.assertTrue(stable)
        self.assertEqual(counters["nr_throttled"], 0)
        for change in ({"source": "/cgroup/b/cpu.stat"}, {"source_identity": [1, 3]}):
            counters, stable = cgroup_interval(before, {**before, **change})
            self.assertFalse(stable)
            self.assertTrue(all(value is None for value in counters.values()))

    def test_nested_membership_uses_its_own_counters(self):
        with patch.object(Path, "read_text", side_effect=[
                "0::/user.slice/session.scope\n",
                "1 0 0:1 / /sys/fs/cgroup rw - cgroup2 cgroup rw\n"]):
            self.assertEqual(cgroup_cpu_stat_path(),
                             Path("/sys/fs/cgroup/user.slice/session.scope/cpu.stat"))

    def test_subtree_mount_mapping(self):
        with patch.object(Path, "read_text", side_effect=[
                "0::/parent/child\n",
                "1 0 0:1 /parent /sys/fs/cgroup rw - cgroup2 cgroup rw\n"]):
            self.assertEqual(cgroup_cpu_stat_path(), Path("/sys/fs/cgroup/child/cpu.stat"))

    def test_unreadable_and_absent_counters_are_unknown(self):
        with patch.object(Path, "read_text", side_effect=OSError("unavailable")):
            self.assertTrue(all(v is None for v in cgroup_cpu_snapshot().values()))
        with patch.object(Path, "read_text", return_value="usage_usec 42\n"):
            self.assertTrue(all(v is None for v in cgroup_cpu_snapshot().values()))

    def test_missing_or_reset_interval_is_not_zero(self):
        for start, end in ((None, 4), (4, None), (8, 4)):
            self.assertIsNone(cgroup_counter_delta({"n": start}, {"n": end})["n"])
        self.assertEqual(cgroup_counter_delta({"n": 4}, {"n": 4})["n"], 0)

    def test_incomplete_total_is_unknown(self):
        self.assertIsNone(complete_counter_sum([0, None, 2]))
        self.assertIsNone(complete_counter_sum([]))
        self.assertEqual(complete_counter_sum([0, 0]), 0)
        self.assertEqual(complete_counter_sum([1, 2]), 3)

    def test_rss_authority_requires_same_snapshot_field(self):
        self.assertEqual(
            synchronized_peak_rss({
                "synchronized_peak_aggregate_rss_kb": 1234,
                "sum_process_peak_rss_kb": 9999,
                "rss_measurement": "synchronized-aggregate-snapshot",
                "rss_sampling_complete": True,
            }),
            1234,
        )
        self.assertIsNone(synchronized_peak_rss({"sum_process_peak_rss_kb": 9999}))

    def test_rss_renderer_ignores_legacy_peak_sum(self):
        self.assertEqual(
            format_synchronized_rss({
                "median_client_process_peak_rss_sum_kb": 9999,
                "median_server_process_peak_rss_sum_kb": 8888,
            }),
            "N/A",
        )
        self.assertEqual(
            format_synchronized_rss({
                "median_client_process_peak_rss_sum_kb": 9999,
                "median_server_process_peak_rss_sum_kb": 8888,
                "median_client_synchronized_peak_aggregate_rss_kb": 1234,
                "median_server_synchronized_peak_aggregate_rss_kb": 2345,
            }),
            "1234/2345",
        )

    def test_memory_current_missing_is_unknown(self):
        with patch.object(Path, "read_text", side_effect=OSError("unavailable")):
            self.assertIsNone(cgroup_memory_snapshot()["current_bytes"])

    def test_memory_current_gauge_has_source_identity(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "memory.current"
            path.write_text("456789\n")
            with patch("run_cloud_campaign.cgroup_memory_current_path", return_value=path):
                memory = cgroup_memory_snapshot()
            self.assertEqual(memory["current_bytes"], 456789)
            self.assertEqual(memory["source"], str(path))
            self.assertEqual(memory["source_identity"],
                             [path.stat().st_dev, path.stat().st_ino])

    def test_sampler_does_not_label_sequential_reads_as_synchronized(self):
        sampler = StageProcessSampler(1)
        sampler._pids = {1}
        sampler._identities = {1: 42}
        with patch.object(sampler, "_rss_kb", return_value=100), \
             patch.object(sampler, "_process_identity", return_value=42), \
             patch("run_cloud_campaign.Path.read_text",
                   return_value="0.00 0.00 0.00 1/1 1\n"), \
             patch("run_cloud_campaign.cgroup_memory_snapshot",
                   return_value={"current_bytes": None}):
            result = sampler.finish()
        self.assertIsNone(result["synchronized_peak_aggregate_rss_kb"])
        self.assertEqual(result["rss_measurement"], "sequential-per-process-read")
        self.assertTrue(result["rss_sampling_complete"])

    def test_sampler_without_processes_does_not_fabricate_zero_memory(self):
        result = StageProcessSampler(1).finish()
        self.assertEqual(result["sample_count"], 0)
        self.assertIsNone(result["sequential_peak_aggregate_rss_kb"])
        self.assertIsNone(result["peak_cgroup_memory_current_bytes"])
        self.assertIsNone(result["median_load1"])

    def test_missing_rss_or_reused_pid_is_unknown_not_zero(self):
        for identity, rss in ((42, None), (43, 9999)):
            sampler = StageProcessSampler(1)
            sampler._pids = {1}
            sampler._identities = {1: 42}
            with patch.object(sampler, "_process_identity", return_value=identity), \
                 patch.object(sampler, "_rss_kb", return_value=rss), \
                 patch("run_cloud_campaign.cgroup_memory_snapshot",
                       return_value={"current_bytes": None}), \
                 patch.object(Path, "read_text", side_effect=OSError("unavailable")):
                result = sampler.finish()
            self.assertIsNone(result["sequential_peak_aggregate_rss_kb"])
            self.assertFalse(result["rss_sampling_complete"])
            self.assertEqual(result["rss_max_missing_processes"], 1)
            self.assertIsNone(result["median_load1"])
            self.assertGreaterEqual(result["rss_max_read_span_ns"], 0)

    def test_changed_kernel_memory_source_invalidates_peak(self):
        sampler = StageProcessSampler(1)
        sampler._pids = {1}
        sampler._identities = {1: 42}
        with patch.object(sampler, "_process_identity", return_value=42), \
             patch.object(sampler, "_rss_kb", return_value=100), \
             patch.object(Path, "read_text", return_value="0 0 0 1/1 1"), \
             patch("run_cloud_campaign.cgroup_memory_snapshot", side_effect=[
                 {"current_bytes": 1000, "source": "/a/memory.current",
                  "source_identity": [1, 2]},
                 {"current_bytes": 2000, "source": "/a/memory.current",
                  "source_identity": [1, 3]},
             ]):
            sampler._sample()
            result = sampler.finish()
        self.assertIsNone(result["peak_cgroup_memory_current_bytes"])
        self.assertFalse(result["kernel_memory_source_stable"])

    def test_unqualified_or_sequential_rss_cannot_be_promoted(self):
        for row in (
            {"synchronized_peak_aggregate_rss_kb": 1234},
            {"synchronized_peak_aggregate_rss_kb": 1234,
             "rss_measurement": "sequential-per-process-read"},
            {"synchronized_peak_aggregate_rss_kb": 1234,
             "rss_measurement": "synchronized-aggregate-snapshot",
             "rss_sampling_complete": False},
        ):
            self.assertIsNone(synchronized_peak_rss(row))
