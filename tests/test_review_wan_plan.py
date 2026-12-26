import json
import os
import shlex
import subprocess
import sys
import tempfile
import unittest
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "plan_review_wan.py"


class ReviewWanPlanTests(unittest.TestCase):
    def plan(self, root):
        config = Path(root)
        argv = [sys.executable, str(SCRIPT), "--label", "review-a", "--server-ip", "192.0.2.10",
                "--workers", "4", "--out", str(config / "plan.json")]
        for region in ("server", "eu", "sg"):
            argv.extend((f"--{region}-interface", f"if-{region}"))
        for role in ("server-eu", "server-sg", "eu", "sg"):
            credentials = config / f"with space {role}"
            credentials.mkdir()
            argv.extend((f"--{role}-auth", str(credentials)))
        proc = subprocess.run(argv, cwd=ROOT, capture_output=True, text=True, timeout=20)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        return json.loads((config / "plan.json").read_text()), argv

    def test_plan_keeps_routes_and_output_paths_disjoint(self):
        with tempfile.TemporaryDirectory() as root:
            plan, argv = self.plan(root)
            campaigns = plan["campaigns"]
            self.assertEqual(len(campaigns), 36)
            self.assertEqual(len({row["campaign_id"] for row in campaigns}), 36)
            self.assertEqual(Counter(item["group"] for item in campaigns),
                             {"h2": 4, "comparator": 2, "pcap": 24, "fault": 6})
            output = {}
            for item in campaigns:
                route = item["route"][:2]
                self.assertTrue(item["roles"]["server"]["argv"][-1].endswith(f"with space server-{route}"))
                self.assertTrue(item["roles"]["client"]["argv"][-2].endswith(f"with space {route}"))
                for role, args in item["roles"].items():
                    self.assertEqual(shlex.split(args["shell"]), args["argv"])
                    for file in args["evidence"]:
                        self.assertIn(f"{item['campaign_id']}-{role}", file)
                        self.assertNotIn(file, output)
                        output[file] = True
            analysis = plan["analysis_commands_after_copying_evidence"]
            self.assertEqual(shlex.split(analysis["fault"]).count("--pair"), 6)
            self.assertEqual(shlex.split(analysis["h2"]).count("--load-1024"), 2)
            refusal = subprocess.run(argv, cwd=ROOT, capture_output=True, text=True, timeout=20)
            self.assertNotEqual(refusal.returncode, 0)
            self.assertIn("File exists", refusal.stderr)

    def test_generated_campaign_ids_match_launcher_dry_run(self):
        with tempfile.TemporaryDirectory() as root:
            plan, _ = self.plan(root)
            for profile, participants, pairs, probe in (
                ("pcap-k11-reference", [6], [1], False),
                ("load-1024", [8, 16], [1024], True),
                ("loss5", [3, 5, 8, 16], [64], False),
            ):
                row = next(r for r in plan["campaigns"] if r["route"] == "sg_to_us" and r["profile"] == profile)
                for role, role_plan in row["roles"].items():
                    dry = subprocess.run(role_plan["argv"], cwd=ROOT, env={**os.environ, "DRY_RUN": "1"},
                                         check=True, capture_output=True, text=True, timeout=20)
                    schedule = json.loads(dry.stdout)
                    self.assertEqual(schedule["campaign_id"], row["campaign_id"])
                    self.assertEqual(schedule["role"], role)
                    self.assertEqual(schedule["participants"], participants)
                    self.assertEqual(schedule["concurrent_pair_values"], pairs)
                    self.assertEqual(schedule["pedersen_generator_probe"], probe)
