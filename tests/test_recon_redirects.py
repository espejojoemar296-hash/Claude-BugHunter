import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from unittest.mock import patch

from cbh import cli


class ReconRedirectTests(unittest.TestCase):
    def test_first_hop_is_recorded_and_redirect_target_is_never_requested(self):
        requests = []

        class RedirectingHandler(BaseHTTPRequestHandler):
            def do_GET(self):
                requests.append(self.path)
                if self.path == "/start":
                    self.send_response(302)
                    self.send_header("Location", "/destination")
                else:
                    self.send_response(200)
                self.end_headers()

            def log_message(self, *args):
                pass

        previous_opener = cli._HTTP_OPENER
        with HTTPServer(("127.0.0.1", 0), RedirectingHandler) as server:
            thread = threading.Thread(target=server.serve_forever)
            thread.start()
            url = f"http://127.0.0.1:{server.server_port}/start"
            try:
                # The local HTTP server is a test fixture, not a target. Permit
                # this address only inside this test so the production public-IP
                # guard remains unchanged.
                with patch.object(cli, "_resolve_public_http_addresses", return_value=["127.0.0.1"]):
                    with patch.object(cli, "_HTTP_OPENER", None):
                        code, headers, _ = cli.http_get(url, follow_redirects=False)
                        self.assertEqual(code, 302)
                        self.assertEqual(headers["Location"], "/destination")

                        # Proxy mode is intentionally fail-closed: a proxy hides
                        # its destination DNS resolution from the local guard.
                        cli.configure_http_proxy("http://127.0.0.1:1")
                        blocked = cli.http_get(url, follow_redirects=False)
                        self.assertEqual(blocked[0], 0)
                        self.assertIn("configured proxy disabled", blocked[2])

                    # Direct mode follows only the redirect chain whose every hop
                    # passes the destination guard.
                    with patch.object(cli, "_HTTP_OPENER", None):
                        self.assertEqual(cli.http_get(url)[0], 200)
            finally:
                cli._HTTP_OPENER = previous_opener
                server.shutdown()
                thread.join()

        self.assertEqual(requests, ["/start", "/start", "/destination"])


if __name__ == "__main__":
    unittest.main()
