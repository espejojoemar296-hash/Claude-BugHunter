import json
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from cbh import assessment


class AssessmentTests(unittest.TestCase):
    def test_weak_jwt_rule_compiles_and_matches_both_quote_styles(self):
        rules = {category: pattern for category, pattern, _ in assessment._RULES}
        pattern = rules["weak_jwt_verification"]
        self.assertIsNotNone(pattern.search('jwt.decode(token, options={"verify_signature": False})'))
        self.assertIsNotNone(pattern.search("jwt.decode(token, options={'verify_signature': False})"))

    def test_start_rejects_symlinked_assessment_root(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            real_root = base / "real-project"
            real_root.mkdir()
            linked_root = base / "linked-project"
            linked_root.symlink_to(real_root, target_is_directory=True)
            with self.assertRaisesRegex(ValueError, "must not be a symbolic link"):
                assessment.start(linked_root)

    def test_local_scan_saves_redacted_candidates_and_report(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "sample.py").write_text(
                "value = eval(user_input)\n"
                "password = 'THIS_IS_A_FAKE_SECRET_VALUE_12345'\n",
                encoding="utf-8",
            )
            started, initial = assessment.start(root)
            self.assertTrue(started)
            self.assertEqual(initial["mode"], "local_only")
            self.assertEqual(initial["network_testing"], "BLOCKED")
            deadline = time.time() + 5
            state = assessment.status()
            while time.time() < deadline and state.get("status") in ("queued", "running"):
                time.sleep(0.02)
                state = assessment.status()
            self.assertEqual(state["status"], "completed", state)
            self.assertEqual(state["simulation"]["network_requests"], 0)
            self.assertFalse(state["simulation"]["executed_target_code"])
            self.assertTrue(Path(state["report"]).is_file())
            findings = state["findings"]
            self.assertTrue(any(x["category"] == "dynamic_code_execution" for x in findings))
            secret = next(x for x in findings if x["category"] == "possible_token_assignment")
            self.assertEqual(secret["snippet"], "[POTENTIAL SECRET REDACTED]")
            self.assertTrue(all(x["status"] in ("CANDIDATE_NOT_CONFIRMED", "REDACTED_CANDIDATE") for x in findings))
            self.assertTrue(all(x["confidence"] == "heuristic_only" for x in findings))
            self.assertTrue(all("priority" in x and "risk_score" in x for x in findings))
            self.assertIn("Priority counts", Path(state["report"]).read_text(encoding="utf-8"))
            self.assertEqual(len(assessment.history(root)), 1)

    def test_stale_running_assessment_is_marked_interrupted_after_process_restart(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            aid = "stale-job"
            job_dir = root / ".bughunter-assessments" / aid
            job_dir.mkdir(parents=True)
            (job_dir / "state.json").write_text(json.dumps({
                "id": aid, "status": "running", "phase": "local_scan",
                "root": str(root), "created_at": 1,
            }), encoding="utf-8")
            with patch.object(assessment, "_JOB", {"status": "idle", "phase": "idle"}), patch.object(assessment, "_THREAD", None):
                state = assessment.status(root)
            self.assertEqual(state["status"], "interrupted")
            self.assertEqual(state["phase"], "interrupted")
            self.assertIn("checkpointed", state["stop_reason"])
            persisted = json.loads((job_dir / "state.json").read_text(encoding="utf-8"))
            self.assertEqual(persisted["status"], "interrupted")

    def test_scan_resumes_from_per_file_checkpoint_without_rescanning_completed_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "a.py").write_text("eval(first_input)\\n", encoding="utf-8")
            (root / "b.py").write_text("eval(second_input)\\n", encoding="utf-8")
            assessment._STOP.clear()
            with patch.object(assessment, "_read_document", wraps=assessment._read_document) as reader:
                with patch.object(assessment, "_MAX_FILES", 1):
                    first = assessment._scan(root, "resume-checkpoint")
                self.assertEqual(first["files_scanned"], 1)
                self.assertEqual(reader.call_count, 1)
                with patch.object(assessment, "_MAX_FILES", 10):
                    resumed = assessment._scan(root, "resume-checkpoint")
                self.assertEqual(resumed["files_scanned"], 2)
                self.assertEqual(reader.call_count, 2)
            self.assertEqual(len(resumed["findings"]), 2)
            checkpoint = root / ".bughunter-assessments" / "resume-checkpoint" / "scan-checkpoint.json"
            saved = json.loads(checkpoint.read_text(encoding="utf-8"))
            self.assertEqual(saved["files_scanned"], 2)
            self.assertEqual(len(saved["processed"]), 2)

    def test_scan_stops_at_wall_clock_budget_and_marks_partial_result(self):
        import tempfile
        from pathlib import Path
        from unittest.mock import patch

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "sample.py").write_text("print('safe')\\n", encoding="utf-8")
            with patch.object(assessment, "_MAX_SCAN_SECONDS", 1):
                with patch.object(assessment.time, "monotonic", side_effect=[0.0, 2.0]):
                    result = assessment._scan(root, "time-limited")
            self.assertTrue(result["time_limit_reached"])
            self.assertEqual(result["files_scanned"], 0)

    def test_docx_decompression_is_bounded(self):
        import zipfile
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "compressed-bomb.docx"
            with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as archive:
                archive.writestr("word/document.xml", b"x" * 10_000_001)
            self.assertLess(path.stat().st_size, assessment._MAX_FILE_BYTES)
            with self.assertRaisesRegex(ValueError, "extraction limit"):
                assessment._read_document(path)

    def test_local_scan_includes_python_ast_taint_trace(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "route.py").write_text(
                "from flask import request\n"
                "def handler(cursor):\n"
                "    name = request.args.get('name')\n"
                "    query = f\"SELECT * FROM users WHERE name = '{name}'\"\n"
                "    cursor.execute(query)\n",
                encoding="utf-8",
            )
            result = assessment._scan(root, "ast-taint-test")
            finding = next(x for x in result["findings"] if x["category"] == "tainted_sql_query")
            self.assertEqual(finding["confidence"], "static_taint_candidate")
            self.assertIn("request/input -> cursor.execute", finding["trace"])
            self.assertEqual(finding["status"], "CANDIDATE_NOT_CONFIRMED")
            self.assertTrue(assessment._simulate(result["findings"])["paths"])

    def test_local_scan_detects_high_risk_deserialization_jwt_and_shell_patterns(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "unsafe.py").write_text(
                "pickle.loads(blob)\n"
                "yaml.load(payload)\n"
                "jwt.decode(token, options={\"verify_signature\": False})\n"
                "subprocess.run(command, shell=True)\n"
                "yaml.load(payload, Loader=yaml.SafeLoader)\n",
                encoding="utf-8",
            )
            result = assessment._scan(root, "expanded-patterns")
            categories = {item["category"] for item in result["findings"]}
            self.assertTrue({
                "unsafe_pickle_load", "unsafe_yaml_load",
                "weak_jwt_verification", "shell_true_command_execution",
            }.issubset(categories), categories)
            self.assertEqual(sum(item["category"] == "unsafe_yaml_load" for item in result["findings"]), 1)
            self.assertTrue(all(item["status"] == "CANDIDATE_NOT_CONFIRMED" for item in result["findings"]))

    def test_triage_ranks_review_effort_without_confirming_findings(self):
        secret = assessment._triage({"category": "possible_token_assignment", "status": "REDACTED_CANDIDATE"})
        debug = assessment._triage({"category": "debug_mode", "status": "CANDIDATE_NOT_CONFIRMED"})
        self.assertGreater(secret["risk_score"], debug["risk_score"])
        self.assertEqual(secret["priority"], "P1_REVIEW")
        self.assertEqual(secret["confidence"], "heuristic_only")
        self.assertIn("not proof", secret["triage_note"])

    def test_assessment_deduplicates_identical_candidates(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "a.py").write_text("eval(x); eval(x)\n", encoding="utf-8")
            result = assessment._scan(root, "dedupe-test")
            self.assertEqual(len(result["findings"]), 1)

    def test_scan_excludes_git_and_dependency_directories(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ".git").mkdir()
            (root / ".git" / "bad.py").write_text("eval(x)\n", encoding="utf-8")
            (root / "node_modules").mkdir()
            (root / "node_modules" / "bad.py").write_text("eval(x)\n", encoding="utf-8")
            result = assessment._scan(root, "skip-test")
            self.assertEqual(result["files_scanned"], 0)
            self.assertEqual(result["findings"], [])

    def test_assessment_history_ignores_symlinked_state_paths(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "workspace"
            base = root / ".bughunter-assessments"
            base.mkdir(parents=True)
            outside = Path(tmp) / "outside"
            outside.mkdir()
            external_state = outside / "state.json"
            external_state.write_text(json.dumps({
                "id": "linked", "status": "running", "phase": "external",
                "root": str(root),
            }), encoding="utf-8")
            (base / "linked").symlink_to(outside, target_is_directory=True)
            regular = base / "regular"
            regular.mkdir()
            (regular / "state.json").symlink_to(external_state)
            self.assertEqual(assessment._latest_state(root), None)
            self.assertEqual(assessment.history(root), [])

if __name__ == "__main__":
    unittest.main()
