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
        source = """from flask import request
def route(cursor):
    value = request.args.get('name')
    query = f"SELECT * FROM users WHERE name = '{value}'"
    cursor.execute(query)
"""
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

    def test_non_python_candidate_is_rechecked_against_current_rule(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = root / "app.js"
            source.write_text("const result = eval(input);\\n", encoding="utf-8")
            findings = [{"path": "app.js", "line": 1, "category": "dynamic_code_execution"}]
            verify_local_findings(root, findings)
            self.assertEqual(findings[0]["verification_status"], "STATICALLY_REPRODUCED")
            self.assertEqual(findings[0]["verification_method"], "static_line_pattern")

            source.write_text("const result = safeParse(input);\\n", encoding="utf-8")
            verify_local_findings(root, findings)
            self.assertEqual(findings[0]["verification_status"], "NOT_REPRODUCED")

    def test_unknown_heuristic_category_is_not_misreported_as_reproduced(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "app.js").write_text("const value = 1;\\n", encoding="utf-8")
            findings = [{"path": "app.js", "line": 1, "category": "future_unregistered_rule"}]
            verify_local_findings(root, findings)
            self.assertEqual(findings[0]["verification_status"], "UNVERIFIED")
            self.assertEqual(findings[0]["verification_method"], "static_line_pattern")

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
