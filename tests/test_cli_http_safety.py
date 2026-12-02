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
    @patch("cbh.cli._resolve_public_http_addresses")
    def test_emergency_stop_blocks_before_dns_or_connect(self, resolve, _stop):
        result = cli.http_get("https://example.test/")
        self.assertEqual(result, (0, {}, "emergency stop active"))
        resolve.assert_not_called()

    @patch("cbh.safety.emergency_stop_active", return_value=False)
    @patch("cbh.cli._resolve_public_http_addresses", return_value=[])
    @patch("cbh.cli._PinnedHTTPConnection")
    def test_private_destination_is_blocked(self, connection, _resolve, _stop):
        result = cli.http_get("http://127.0.0.1/")
        self.assertEqual(result, (0, {}, "blocked non-public or unresolvable destination"))
        connection.assert_not_called()

    @patch("cbh.safety.emergency_stop_active", return_value=False)
    @patch("cbh.cli._resolve_public_http_addresses", return_value=["93.184.216.34"])
    @patch("cbh.cli._PinnedHTTPConnection")
    def test_connection_uses_the_checked_ip_and_original_host(self, connection_cls, _resolve, _stop):
        response = Mock()
        response.status = 200
        response.getheaders.return_value = [("Content-Type", "text/plain")]
        response.read.side_effect = [b"ok", b""]
        connection = connection_cls.return_value
        connection.getresponse.return_value = response

        result = cli.http_get("http://example.test/path?q=1", follow_redirects=False)

        self.assertEqual(result, (200, {"Content-Type": "text/plain"}, "ok"))
        connection_cls.assert_called_once_with("example.test", 80, "93.184.216.34", 5)
        connection.request.assert_called_once_with("GET", "/path?q=1", headers={})
        connection.close.assert_called_once()

    @patch("cbh.safety.emergency_stop_active", return_value=False)
    @patch("cbh.cli._resolve_public_http_addresses", side_effect=[["93.184.216.34"], []])
    @patch("cbh.cli._PinnedHTTPConnection")
    def test_redirect_destination_is_resolved_and_blocked_before_connect(
        self, connection_cls, _resolve, _stop
    ):
        response = Mock()
        response.status = 302
        response.getheaders.return_value = [("Location", "http://127.0.0.1/admin")]
        response.getheader.return_value = "http://127.0.0.1/admin"
        connection_cls.return_value.getresponse.return_value = response

        result = cli.http_get("http://example.test/", follow_redirects=True)

        self.assertEqual(result, (0, {}, "blocked non-public or unresolvable destination"))
        connection_cls.assert_called_once()
        connection_cls.return_value.close.assert_called_once()

    @patch("cbh.safety.emergency_stop_active", side_effect=[False, False, False, True])
    @patch("cbh.cli._resolve_public_http_addresses", return_value=["93.184.216.34"])
    @patch("cbh.cli._PinnedHTTPConnection")
    def test_emergency_stop_interrupts_streaming_response(self, connection_cls, _resolve, _stop):
        response = Mock()
        response.status = 200
        response.getheaders.return_value = []
        response.read.return_value = b"partial"
        connection_cls.return_value.getresponse.return_value = response

        result = cli.http_get("http://example.test/")

        self.assertEqual(result, (0, {}, "emergency stop active"))
        response.read.assert_called_once_with(64 * 1024)
        connection_cls.return_value.close.assert_called_once()

    @patch("cbh.safety.emergency_stop_active", return_value=False)
    @patch("cbh.cli._resolve_public_http_addresses", return_value=["93.184.216.34"])
    @patch("cbh.cli._PinnedHTTPConnection")
    def test_response_body_is_bounded(self, connection_cls, _resolve, _stop):
        response = Mock()
        response.status = 200
        response.getheaders.return_value = []
        response.read.return_value = b"x" * (cli.MAX_HTTP_RESPONSE_BYTES + 1)
        connection_cls.return_value.getresponse.return_value = response

        result = cli.http_get("http://example.test/")

        self.assertEqual(result, (0, {}, f"response exceeded {cli.MAX_HTTP_RESPONSE_BYTES} byte safety limit"))
        response.read.assert_called_once_with(64 * 1024)
        connection_cls.return_value.close.assert_called_once()

    @patch("cbh.safety.emergency_stop_active", return_value=False)
    @patch("cbh.cli._resolve_public_http_addresses", side_effect=[["93.184.216.34"], ["93.184.216.35"]])
    @patch("cbh.cli._PinnedHTTPConnection")
    def test_cross_origin_redirect_does_not_forward_sensitive_headers(
        self, connection_cls, _resolve, _stop
    ):
        first = Mock()
        first.status = 302
        first.getheaders.return_value = [("Location", "http://other.example/next")]
        first.getheader.return_value = "http://other.example/next"
        second = Mock()
        second.status = 200
        second.getheaders.return_value = []
        second.read.side_effect = [b"ok", b""]
        connection_cls.return_value.getresponse.side_effect = [first, second]

        result = cli.http_get(
            "http://example.test/start",
            headers={"Authorization": "Bearer secret", "Cookie": "sid=secret", "Accept": "text/plain"},
        )

        self.assertEqual(result, (200, {}, "ok"))
        self.assertEqual(connection_cls.call_count, 2)
        self.assertEqual(connection_cls.return_value.request.call_args_list[1].kwargs["headers"], {"Accept": "text/plain"})

    @patch("cbh.cli.socket.getaddrinfo")
    def test_dns_mixed_public_and_private_answers_are_rejected(self, getaddrinfo):
        getaddrinfo.return_value = [
            (2, 1, 6, "", ("93.184.216.34", 443)),
            (2, 1, 6, "", ("127.0.0.1", 443)),
        ]
        self.assertEqual(cli._resolve_public_http_addresses("https://example.test/"), [])

    @patch("cbh.cli.socket.create_connection")
    def test_pinned_http_socket_does_not_resolve_original_hostname(self, create_connection):
        connection = cli._PinnedHTTPConnection("example.test", 80, "93.184.216.34", 3)
        fake_socket = Mock()
        create_connection.return_value = fake_socket

        connection.connect()

        create_connection.assert_called_once_with(("93.184.216.34", 80), 3, None)
        self.assertIs(connection.sock, fake_socket)

    @patch("cbh.cli.socket.create_connection")
    def test_https_pin_preserves_original_hostname_for_tls_sni(self, create_connection):
        raw_socket = Mock()
        tls_socket = Mock()
        create_connection.return_value = raw_socket
        connection = cli._PinnedHTTPSConnection("example.test", 443, "93.184.216.34", 4)
        context = Mock()
        context.wrap_socket.return_value = tls_socket
        connection._context = context

        connection.connect()

        create_connection.assert_called_once_with(("93.184.216.34", 443), 4, None)
        context.wrap_socket.assert_called_once_with(raw_socket, server_hostname="example.test")
        self.assertIs(connection.sock, tls_socket)

    @patch("cbh.safety.emergency_stop_active", return_value=False)
    def test_explicit_proxy_mode_fails_closed(self, _stop):
        cli._HTTP_OPENER = object()
        result = cli.http_get("https://example.test/")
        self.assertEqual(result[0], 0)
        self.assertIn("configured proxy disabled", result[2])

    def test_url_credentials_are_rejected(self):
        self.assertEqual(cli._resolve_public_http_addresses("https://user:pass@example.test/"), [])

    def test_non_http_schemes_are_rejected(self):
        self.assertEqual(cli._resolve_public_http_addresses("file:///etc/passwd"), [])


if __name__ == "__main__":
    unittest.main()
