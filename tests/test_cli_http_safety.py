import unittest
from unittest.mock import Mock, patch

from cbh import cli


class HttpGetSafetyTests(unittest.TestCase):
    def setUp(self):
        self.proxy = cli._HTTP_OPENER
        cli._HTTP_OPENER = None

    def tearDown(self):
        cli._HTTP_OPENER = self.proxy

    @patch("cbh.safety.emergency_stop_active", return_value=True)
    @patch("cbh.cli.urllib.request.build_opener")
    def test_emergency_stop_blocks_before_open(self, build_opener, _stop):
        result = cli.http_get("https://example.test/")
        self.assertEqual(result, (0, {}, "emergency stop active"))
        build_opener.assert_not_called()

    @patch("cbh.safety.emergency_stop_active", return_value=False)
    @patch.object(cli, "_public_http_destination", return_value=False)
    @patch("cbh.cli.urllib.request.build_opener")
    def test_private_destination_is_blocked(self, build_opener, _public, _stop):
        result = cli.http_get("http://127.0.0.1/")
        self.assertEqual(result, (0, {}, "blocked non-public or unresolvable destination"))
        build_opener.return_value.open.assert_not_called()

    @patch("cbh.safety.emergency_stop_active", return_value=False)
    @patch.object(cli, "_public_http_destination", return_value=True)
    @patch("cbh.cli.urllib.request.build_opener")
    def test_response_body_is_bounded(self, build_opener, _public, _stop):
        response = Mock()
        response.status = 200
        response.code = 200
        response.headers = {}
        response.read.return_value = b"x" * (cli.MAX_HTTP_RESPONSE_BYTES + 1)
        build_opener.return_value.open.return_value = response
        result = cli.http_get("https://example.test/")
        self.assertEqual(result, (0, {}, "response exceeded 5 MiB safety limit"))
        response.read.assert_called_once_with(cli.MAX_HTTP_RESPONSE_BYTES + 1)
        response.close.assert_called_once()

    @patch("cbh.safety.emergency_stop_active", return_value=False)
    @patch.object(cli, "_public_http_destination", side_effect=[True, False])
    @patch("cbh.cli.urllib.request.build_opener")
    def test_redirect_destination_is_checked_before_second_request(
        self, build_opener, _public, _stop
    ):
        response = Mock()
        response.status = 302
        response.code = 302
        response.headers = {"Location": "http://127.0.0.1/admin"}
        build_opener.return_value.open.return_value = response
        result = cli.http_get("https://example.test/", follow_redirects=True)
        self.assertEqual(result, (0, {}, "blocked non-public or unresolvable destination"))
        build_opener.return_value.open.assert_called_once()
        response.close.assert_called_once()

    @patch("cbh.safety.emergency_stop_active", return_value=False)
    @patch.object(cli, "_public_http_destination", return_value=True)
    @patch("cbh.cli.urllib.request.build_opener")
    def test_successful_response_returns_status_headers_and_body(
        self, build_opener, _public, _stop
    ):
        response = Mock()
        response.status = 200
        response.code = 200
        response.headers = {"Content-Type": "text/plain"}
        response.read.return_value = b"ok"
        build_opener.return_value.open.return_value = response
        result = cli.http_get("https://example.test/", follow_redirects=False)
        self.assertEqual(result, (200, {"Content-Type": "text/plain"}, "ok"))
        response.close.assert_called_once()

    @patch("cbh.cli.socket.getaddrinfo")
    def test_dns_mixed_public_and_private_answers_are_rejected(self, getaddrinfo):
        getaddrinfo.return_value = [
            (2, 1, 6, "", ("93.184.216.34", 443)),
            (2, 1, 6, "", ("127.0.0.1", 443)),
        ]
        self.assertFalse(cli._public_http_destination("https://example.test/"))

    def test_url_credentials_are_rejected(self):
        self.assertFalse(cli._public_http_destination("https://user:pass@example.test/"))

    def test_non_http_schemes_are_rejected(self):
        self.assertFalse(cli._public_http_destination("file:///etc/passwd"))

    @patch("cbh.safety.emergency_stop_active", return_value=False)
    def test_explicit_proxy_mode_fails_closed(self, _stop):
        cli._HTTP_OPENER = object()
        result = cli.http_get("https://example.test/")
        self.assertEqual(result[0], 0)
        self.assertIn("configured proxy disabled", result[2])


if __name__ == "__main__":
    unittest.main()
