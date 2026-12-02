from concurrent.futures import ThreadPoolExecutor
from threading import Barrier
from unittest import TestCase
from unittest.mock import patch
from urllib.parse import urlparse

import osint


class ProbeBodyTests(TestCase):
    def test_concurrent_fingerprints_use_their_own_guarded_response_body(self):
        barrier = Barrier(2)

        def guarded_get(url, timeout):
            host = urlparse(url).hostname
            barrier.wait(timeout=5)
            return 200, {"Server": "fixture"}, f"<title>{host}</title>"

        hosts = ["one.example.test", "two.example.test"]
        with patch.object(osint, "_transport_get", side_effect=guarded_get), \
             patch("cbh.safety.emergency_stop_active", return_value=False), \
             ThreadPoolExecutor(2) as pool:
            results = list(pool.map(osint.probe, hosts))

        self.assertEqual([result["title"] for result in results], hosts)
        self.assertEqual([result["server"] for result in results], ["fixture", "fixture"])
