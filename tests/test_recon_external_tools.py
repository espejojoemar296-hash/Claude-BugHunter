import unittest
from unittest.mock import patch

from engine import recon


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


if __name__ == "__main__":
    unittest.main()
