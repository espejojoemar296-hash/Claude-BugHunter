import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from cbh import safety


class EmergencyStopTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.marker = Path(self.temp.name) / "config" / "emergency-stop.json"
        self.env = patch.dict(os.environ, {"CBH_EMERGENCY_STOP_FILE": str(self.marker)})
        self.env.start()

    def tearDown(self):
        self.env.stop()
        self.temp.cleanup()

    def test_default_is_not_stopped(self):
        self.assertFalse(safety.emergency_stop_active())
        self.assertFalse(safety.emergency_stop_status()["active"])

    def test_stop_blocks_until_explicit_reset(self):
        result = safety.engage_emergency_stop("test requested stop")
        self.assertTrue(result["active"])
        self.assertTrue(safety.emergency_stop_active())
        self.assertEqual(safety.emergency_stop_status()["reason"], "test requested stop")
        cleared = safety.clear_emergency_stop()
        self.assertFalse(cleared["active"])
        self.assertFalse(safety.emergency_stop_active())

    def test_corrupt_marker_fails_closed(self):
        self.marker.parent.mkdir(parents=True)
        self.marker.write_text("{broken", encoding="utf-8")
        self.assertTrue(safety.emergency_stop_active())

    def test_symlinked_parent_fails_closed(self):
        real = Path(self.temp.name) / "real"
        real.mkdir()
        link = Path(self.temp.name) / "linked"
        link.symlink_to(real, target_is_directory=True)
        with patch.dict(os.environ, {"CBH_EMERGENCY_STOP_FILE": str(link / "stop.json")}):
            self.assertTrue(safety.emergency_stop_active())

    def test_cli_http_is_blocked_before_network_access(self):
        from cbh import cli
        safety.engage_emergency_stop()
        with patch("urllib.request.urlopen") as network:
            status, headers, body = cli.http_get("https://example.invalid/")
        self.assertEqual(status, 0)
        self.assertEqual(headers, {})
        self.assertIn("emergency stop", body)
        network.assert_not_called()


if __name__ == "__main__":
    unittest.main()
