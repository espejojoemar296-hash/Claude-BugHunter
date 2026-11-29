import tempfile
import threading
import unittest
from pathlib import Path

from cbh.verification import run_synthetic_fixture_suite, verify_local_findings


class SafeVerificationTests(unittest.TestCase):
    def test_synthetic_detector_fixture_suite_passes_without_execution(self):
        result = run_synthetic_fixture_suite()
        self.assertTrue(result["passed"], result["missing"])
        self.assertEqual(result["network_requests"], 0)
        self.assertEqual(result["execution"], "AST parse only; no code executed")

    def test_ast_finding_is_reproduced_but_not_confirmed(self):
        source = (
            "from flask import request\n"
            "def route(cursor):\n"
            "    value = request.args.get('name')\n"
            "    query = f\\\"SELECT * FROM users WHERE name = '{value}'\\\"\n"
            "    cursor.execute(query)\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "route.py").write_text(source, encoding="utf-8")
            findings = [{"path": "route.py", "line": 5, "category": "tainted_sql_query"}]
            summary = verify_local_findings(root, findings)
            self.assertEqual(findings[0]["verification_status"], "STATICALLY_REPRODUCED")
            self.assertIn("not proof of exploitability", findings[0]["verification_note"])
            self.assertEqual(summary["network_requests"], 0)
            self.assertFalse(summary["target_code_executed"])

    def test_changed_source_is_not_reproduced(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "safe.py").write_text("value = 1\n", encoding="utf-8")
            findings = [{"path": "safe.py", "line": 1, "category": "tainted_sql_query"}]
            verify_local_findings(root, findings)
            self.assertEqual(findings[0]["verification_status"], "NOT_REPRODUCED")

    def test_unsafe_finding_path_is_not_opened(self):
        with tempfile.TemporaryDirectory() as tmp:
            findings = [{"path": "../outside.py", "line": 1, "category": "tainted_sql_query"}]
            verify_local_findings(tmp, findings)
            self.assertEqual(findings[0]["verification_status"], "UNVERIFIED")
            self.assertEqual(findings[0]["verification_method"], "source_location")

    def test_stop_event_marks_findings_stopped(self):
        event = threading.Event()
        event.set()
        with tempfile.TemporaryDirectory() as tmp:
            findings = [{"path": "missing.py", "line": 1, "category": "tainted_sql_query"}]
            verify_local_findings(tmp, findings, stop_event=event)
            self.assertEqual(findings[0]["verification_status"], "STOPPED")


if __name__ == "__main__":
    unittest.main()
