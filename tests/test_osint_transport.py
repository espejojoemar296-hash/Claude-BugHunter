import json
import unittest
from urllib.parse import parse_qs, urlsplit
from unittest.mock import patch

from engine import osint


class GuardedOsintTransportTests(unittest.TestCase):
    def test_certificate_lookup_uses_pinned_transport_and_parses_names(self):
        payload = json.dumps([
            {"name_value": "api.example.test\nwww.example.test"},
            {"name_value": "*.wild.example.test"},
        ])
        with patch("cbh.safety.emergency_stop_active", return_value=False):
            with patch("cbh.cli.http_get", return_value=(200, {}, payload)) as transport:
                names = osint.enumerate_subdomains("example.test", log=lambda _message: None)

        self.assertEqual(names, {"example.test", "api.example.test", "www.example.test"})
        self.assertFalse(transport.call_args.kwargs["follow_redirects"])
        self.assertEqual(transport.call_args.kwargs["timeout"], 25)
        query = parse_qs(urlsplit(transport.call_args.args[0]).query)
        self.assertEqual(query["q"], ["%.example.test"])
        self.assertEqual(transport.call_args.kwargs["headers"]["Accept-Encoding"], "identity")

    def test_emergency_stop_prevents_certificate_lookup_and_host_probe(self):
        with patch("cbh.safety.emergency_stop_active", return_value=True):
            with patch("cbh.cli.http_get") as transport:
                self.assertEqual(
                    osint.enumerate_subdomains("example.test", log=lambda _message: None),
                    {"example.test"},
                )
                self.assertIsNone(osint.probe("example.test"))
        transport.assert_not_called()

    def test_host_probe_does_not_follow_redirects(self):
        with patch("cbh.safety.emergency_stop_active", return_value=False):
            with patch("cbh.cli.http_get", return_value=(302, {"Location": "https://elsewhere.test/"}, "")) as transport:
                result = osint.probe("example.test")

        self.assertEqual(result["status"], 302)
        self.assertEqual(result["url"], "https://example.test/")
        self.assertFalse(transport.call_args.kwargs["follow_redirects"])
        transport.assert_called_once()

    def test_host_batch_uses_only_guarded_probe_function(self):
        expected = {"host": "example.test", "url": "https://example.test/", "status": 200}
        with patch("cbh.safety.emergency_stop_active", return_value=False):
            with patch.object(osint, "probe", return_value=expected) as probe:
                targets, tool = osint.probe_hosts(["example.test"], log=lambda _message: None)

        self.assertEqual(targets, [expected])
        self.assertEqual(tool, "BugHunterAI pinned HTTP transport")
        probe.assert_called_once_with("example.test")


if __name__ == "__main__":
    unittest.main()
