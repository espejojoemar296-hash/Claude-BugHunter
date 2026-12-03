import json
import unittest
from unittest.mock import Mock, patch

import recon
from scope import Scope


class OpenAPIReadOnlyTests(unittest.TestCase):
    def test_recon_maps_writes_but_never_probes_them(self):
        spec = {
            "security": [{"session": []}],
            "paths": {"/api/items": {"get": {}, "post": {}, "delete": {}}},
        }
        scope = Scope(["example.test"], seeds=["https://example.test"])
        for intrusive in (False, True):
            with self.subTest(intrusive=intrusive), \
                 patch.object(recon, "_probe", return_value=(200, json.dumps(spec))), \
                 patch.object(recon, "_pinned_get", return_value=(401, {}, "")) as request, \
                 patch.object(recon, "_emergency_stopped", return_value=False):
                items = recon.openapi_recon(scope, log=Mock(), allow_intrusive=intrusive)
                self.assertEqual({item["method"] for item in items}, {"GET", "POST", "DELETE"})
                self.assertEqual(request.call_count, 1)
                self.assertEqual(request.call_args.args[0], "https://example.test/api/items")
