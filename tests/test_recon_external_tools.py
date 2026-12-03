import unittest
from unittest.mock import patch

from engine import recon
from cbh import cli


class ExternalReconToolSafetyTests(unittest.TestCase):
    def test_gau_is_not_launched_as_an_unchecked_network_subprocess(self):
        messages = []
        with patch.object(recon, "which", return_value="/usr/bin/gau"):
            with patch("subprocess.run") as run:
                result = recon._gau_urls(
                    type("Scope", (), {"seeds": ["https://api.example.test"]})(),
                    messages.append,
                )

        self.assertEqual(result, {})
        run.assert_not_called()
        self.assertTrue(any("disabled until guarded transport" in message for message in messages))


class CliReconExternalToolSafetyTests(unittest.TestCase):
    def test_subfinder_is_not_launched_as_an_unchecked_network_subprocess(self):
        with patch("cbh.safety.emergency_stop_active", return_value=False):
            with patch.object(cli, "has_cmd", return_value=True):
                with patch.object(cli, "run_cmd") as run:
                    self.assertEqual(cli.recon_subdomains_via_subfinder("example.test"), set())
        run.assert_not_called()


if __name__ == "__main__":
    unittest.main()
