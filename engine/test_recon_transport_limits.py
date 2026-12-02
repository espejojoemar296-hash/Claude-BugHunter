import gzip
import unittest
from unittest.mock import Mock, patch

import recon


class ReconTransportLimitTests(unittest.TestCase):
    def _response(self, chunks, headers=None):
        response = Mock()
        response.status_code = 200
        response.url = "https://example.test/"
        response.headers = headers or {}
        response.encoding = "utf-8"
        # requests.Response.iter_content yields decoded (decompressed) chunks.
        response.iter_content.return_value = iter(chunks)
        return response

    @patch.object(recon, "_public_destination", return_value=True)
    @patch.object(recon, "_emergency_stopped", return_value=False)
    def test_rejects_response_larger_than_limit(self, _stopped, _public):
        response = self._response([b"x" * (recon.MAX_RESPONSE_BYTES + 1)])
        with patch.object(recon._SESS, "get", return_value=response):
            body, final, headers = recon._get("https://example.test/")
        self.assertEqual((body, final, headers), ("", "https://example.test/", {}))
        response.close.assert_called_once()

    @patch.object(recon, "_public_destination", return_value=True)
    @patch.object(recon, "_emergency_stopped", return_value=False)
    def test_rejects_decompressed_gzip_payload_over_limit(self, _stopped, _public):
        # Model requests' iter_content contract: gzip wire bytes are expanded
        # before chunks reach recon._get, so the cap must apply to this payload.
        wire_payload = gzip.compress(b"x" * (recon.MAX_RESPONSE_BYTES + 1))
        expanded_payload = gzip.decompress(wire_payload)
        response = self._response(
            [expanded_payload], {"content-encoding": "gzip"}
        )
        with patch.object(recon._SESS, "get", return_value=response):
            body, final, headers = recon._get("https://example.test/")
        self.assertEqual((body, final, headers), ("", "https://example.test/", {}))
        response.close.assert_called_once()

    @patch.object(recon, "_public_destination", return_value=True)
    @patch.object(recon, "_emergency_stopped", return_value=False)
    def test_accepts_response_at_limit(self, _stopped, _public):
        response = self._response([b"x" * recon.MAX_RESPONSE_BYTES])
        with patch.object(recon._SESS, "get", return_value=response):
            body, final, headers = recon._get("https://example.test/")
        self.assertEqual(len(body), recon.MAX_RESPONSE_BYTES)
        self.assertEqual(final, "https://example.test/")
        response.close.assert_called_once()


    @patch.object(recon, "_public_destination", return_value=True)
    @patch.object(recon, "_emergency_stopped", return_value=False)
    def test_probe_returns_status_and_closes_response(self, _stopped, _public):
        response = self._response([b"safe body"], {"location": "/next"})
        response.status_code = 302
        with patch.object(recon._SESS, "get", return_value=response) as get:
            result = recon._probe("https://example.test/")
        self.assertEqual(result, (302, "safe body"))
        get.assert_called_once_with(
            "https://example.test/", timeout=12,
            allow_redirects=False, stream=True
        )
        response.close.assert_called_once()

    @patch.object(recon, "_public_destination", return_value=True)
    @patch.object(recon, "_emergency_stopped", return_value=False)
    def test_probe_rejects_oversized_response(self, _stopped, _public):
        response = self._response([b"x" * (recon.MAX_RESPONSE_BYTES + 1)])
        with patch.object(recon._SESS, "get", return_value=response):
            result = recon._probe("https://example.test/")
        self.assertEqual(result, (0, ""))
        response.close.assert_called_once()

    @patch.object(recon, "_public_destination", return_value=True)
    @patch.object(recon, "_emergency_stopped", return_value=True)
    def test_probe_obeys_emergency_stop_before_network(self, _stopped, _public):
        with patch.object(recon._SESS, "get") as get:
            result = recon._probe("https://example.test/")
        self.assertEqual(result, (0, ""))
        get.assert_not_called()



    @patch.object(recon, "_public_destination", return_value=True)
    @patch.object(recon, "_emergency_stopped", side_effect=[False, True])
    def test_probe_stops_while_streaming(self, _stopped, _public):
        response = self._response([b"first chunk", b"second chunk"])
        with patch.object(recon._SESS, "get", return_value=response):
            result = recon._probe("https://example.test/")
        self.assertEqual(result, (0, ""))
        response.close.assert_called_once()

    def test_target_session_does_not_inherit_environment_proxies(self):
        self.assertFalse(recon._SESS.trust_env)



if __name__ == "__main__":
    unittest.main()
