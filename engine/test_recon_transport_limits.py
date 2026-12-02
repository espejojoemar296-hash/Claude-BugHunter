import unittest
from unittest.mock import patch

import recon


class ReconTransportLimitTests(unittest.TestCase):
    def test_probe_follows_only_scope_approved_redirects(self):
        with patch.object(recon, "_pinned_get", side_effect=[
            (302, {"Location": "/next"}, ""),
            (200, {"Content-Type": "text/plain"}, "landed"),
        ]) as pinned, patch.object(recon, "_emergency_stopped", return_value=False):
            result = recon._probe(
                "https://example.test/start",
                allow=lambda url: url == "https://example.test/next",
            )
        self.assertEqual(result, (200, "landed"))
        self.assertEqual([call.args[0] for call in pinned.call_args_list], [
            "https://example.test/start", "https://example.test/next"
        ])

    @patch.object(recon, "_pinned_get", return_value=(0, {}, "response exceeded 5 MiB safety limit"))
    @patch.object(recon, "_emergency_stopped", return_value=False)
    def test_get_maps_transport_limit_failure_to_empty_result(self, _stopped, pinned):
        body, final, headers = recon._get("https://example.test/")
        self.assertEqual((body, final, headers), ("", "https://example.test/", {}))
        pinned.assert_called_once_with("https://example.test/", 20)

    @patch.object(recon, "_pinned_get", return_value=(200, {"Content-Type": "text/plain"}, "ok"))
    @patch.object(recon, "_emergency_stopped", return_value=False)
    def test_get_returns_body_and_normalized_headers(self, _stopped, pinned):
        body, final, headers = recon._get("https://example.test/")
        self.assertEqual((body, final), ("ok", "https://example.test/"))
        self.assertEqual(headers, {"content-type": "text/plain"})
        pinned.assert_called_once_with("https://example.test/", 20)

    @patch.object(recon, "_pinned_get", return_value=(200, {}, "ok"))
    @patch.object(recon, "_emergency_stopped", return_value=True)
    def test_get_obeys_emergency_stop_before_network(self, _stopped, pinned):
        result = recon._get("https://example.test/")
        self.assertEqual(result, ("", "https://example.test/", {}))
        pinned.assert_not_called()

    @patch.object(recon, "_pinned_get", return_value=(302, {"location": "/next"}, "redirect"))
    @patch.object(recon, "_emergency_stopped", return_value=False)
    def test_probe_returns_first_hop_status_and_body(self, _stopped, pinned):
        result = recon._probe("https://example.test/")
        self.assertEqual(result, (302, "redirect"))
        pinned.assert_called_once_with("https://example.test/", 12)

    @patch.object(recon, "_pinned_get", return_value=(0, {}, "response exceeded 5 MiB safety limit"))
    @patch.object(recon, "_emergency_stopped", return_value=False)
    def test_probe_maps_oversized_response_to_failure(self, _stopped, pinned):
        self.assertEqual(recon._probe("https://example.test/"), (0, ""))
        pinned.assert_called_once()

    @patch.object(recon, "_pinned_get")
    @patch.object(recon, "_emergency_stopped", return_value=True)
    def test_probe_obeys_emergency_stop_before_network(self, _stopped, pinned):
        result = recon._probe("https://example.test/")
        self.assertEqual(result, (0, ""))
        pinned.assert_not_called()

    def test_pinned_get_delegates_to_shared_pinned_transport(self):
        with patch("cbh.cli.http_get", return_value=(200, {}, "ok")) as transport:
            self.assertEqual(recon._pinned_get("https://example.test/", 9), (200, {}, "ok"))
        transport.assert_called_once_with(
            "https://example.test/", timeout=9,
            headers={"User-Agent": recon._UA, "Accept-Encoding": "identity"},
            follow_redirects=False,
        )


if __name__ == "__main__":
    unittest.main()
