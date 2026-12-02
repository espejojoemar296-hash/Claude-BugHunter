import gzip
import io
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
    def test_rejects_gzip_expansion_larger_than_limit(self, _stopped, _public):
        expanded = b"x" * (recon.MAX_RESPONSE_BYTES + 1)
        compressed = expanded
        response = self._response([compressed], {"content-encoding": "gzip"})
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


if __name__ == "__main__":
    unittest.main()
