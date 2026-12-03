import unittest
from unittest.mock import patch

from cbh import policy_screen


class PolicyScreenTests(unittest.TestCase):
    def test_policy_flags_are_reported_for_human_review(self):
        html = b"<html><body><h1>Rules</h1><p>Denial of service and social engineering are prohibited. Personal data must not be accessed.</p></body></html>"
        with patch.object(policy_screen, "_fetch_policy_page",
                          return_value=(html, "https://hackerone.com/programs/demo")):
            result = policy_screen.screen_policy("https://hackerone.com/programs/demo")
        self.assertEqual(result["policy_status"], "fetched_for_review")
        categories = {item["category"] for item in result["policy_flags"]}
        self.assertIn("testing_restrictions", categories)
        self.assertIn("data_handling", categories)
        self.assertEqual(len(result["policy_sha256"]), 64)
        self.assertIn("not AI", result["policy_summary"])

    def test_policy_fetch_failure_is_unverified_not_approved(self):
        with patch.object(policy_screen, "_fetch_policy_page",
                          side_effect=OSError("offline")):
            result = policy_screen.screen_policy("https://hackerone.com/programs/demo")
        self.assertEqual(result["policy_status"], "unverified")
        self.assertIn("no testing permission", result["policy_summary"])

    def test_short_or_unreadable_policy_is_unverified(self):
        with patch.object(policy_screen, "_fetch_policy_page",
                          return_value=(b"<html><body>tiny</body></html>",
                                        "https://hackerone.com/programs/demo")):
            result = policy_screen.screen_policy("https://hackerone.com/programs/demo")
        self.assertEqual(result["policy_status"], "unverified")

    def test_non_https_url_is_unverified_without_network_fetch(self):
        with patch.object(policy_screen, "_fetch_policy_page") as fetch:
            result = policy_screen.screen_policy("http://hackerone.com/programs/demo")
        self.assertEqual(result["policy_status"], "unverified")
        fetch.assert_not_called()


if __name__ == "__main__":
    unittest.main()
