import os
import subprocess
import tempfile
import unittest
from pathlib import Path


SCRIPT = Path(__file__).resolve().parents[1] / "scripts/capture_native_campaign.sh"


class CaptureNativeCampaignTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.capture = self.root / "trial.pcap"
        self.log = self.capture.with_suffix(".pcap.tcpdump.log")
        self.marker = self.root / "started"
        self.executable("sudo", '#!/bin/sh\nshift\nexec "$@"\n')
        self.env = {**os.environ, "PATH": f"{self.root}:{os.environ['PATH']}"}

    def executable(self, name, content):
        path = self.root / name
        path.write_text(content)
        path.chmod(0o755)

    def launch(self):
        return subprocess.run(
            ["bash", str(SCRIPT), "lo", "9300", str(self.capture), "--",
             "touch", str(self.marker)],
            env=self.env, capture_output=True, text=True, timeout=8,
        )

    def test_capture_stream_stays_readable_and_stops_after_the_campaign(self):
        self.executable("tcpdump", """#!/usr/bin/env python3
import signal
import sys

def stop(signum, frame):
    sys.stdout.buffer.write(b"flushed")
    sys.exit(0)

assert sys.argv[sys.argv.index("-w") + 1] == "-"
assert "--immediate-mode" in sys.argv
signal.signal(signal.SIGINT, stop)
sys.stderr.write("tcpdump: listening on lo, link-type EN10MB\\n")
sys.stderr.flush()
signal.pause()
""")
        result = self.launch()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(self.marker.exists())
        self.assertEqual(self.capture.read_bytes(), b"flushed")

    def test_capture_start_failure_does_not_run_the_campaign(self):
        self.executable("tcpdump", "#!/bin/sh\nexit 3\n")
        result = self.launch()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("tcpdump is not listening", result.stderr)
        self.assertFalse(self.marker.exists())

    def test_existing_log_is_not_reused(self):
        self.log.write_text("retained")
        self.executable("tcpdump", "#!/bin/sh\nexit 3\n")
        result = self.launch()
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(self.log.read_text(), "retained")
        self.assertFalse(self.marker.exists())


if __name__ == "__main__":
    unittest.main()
