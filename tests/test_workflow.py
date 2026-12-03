import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from cbh import workflow


class WorkflowReportTests(unittest.TestCase):
    def test_local_only_run_writes_three_part_review_and_skips_unapproved_network_work(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            assessment_state = {
                "status": "completed",
                "phase": "completed",
                "findings": [
                    {"category": "command_execution", "priority": "P2_REVIEW", "status": "CANDIDATE_NOT_CONFIRMED"}
                ],
                "verification_summary": {"checked": 1},
                "report": "local-report.md",
            }
            with patch("cbh.assessment.start", return_value=(True, {"status": "queued"})), patch(
                "cbh.assessment.status", return_value=assessment_state
            ):
                workflow._STOP.clear()
                workflow._run(root, {"id": "test-run", "program": "Example"})
            result = workflow.status()
            self.assertEqual(result["status"], "completed")
            self.assertEqual(result["legal_risk"]["level"], "REVIEW_REQUIRED")
            self.assertEqual(result["potential"]["label"], "HEURISTIC_TRIAGE_ESTIMATE")
            report = Path(result["report"])
            self.assertTrue(report.is_file())
            text = report.read_text(encoding="utf-8")
            self.assertIn("Legitimacy / evidence-process indicator", text)
            self.assertIn("Potential / triage estimate", text)
            self.assertIn("Legal and policy risk", text)
            self.assertIn("No live target authorization passed", text)


if __name__ == "__main__":
    unittest.main()
