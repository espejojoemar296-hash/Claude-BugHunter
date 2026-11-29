import json
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

from cbh.engagement import run_approved_engagement


class ApprovedEngagementTests(unittest.TestCase):
    def setUp(self):
        self.policy_patcher = patch(
            "cbh.authorization._fetch_policy_page",
            return_value=(b"synthetic current policy page", "https://hackerone.com/programs/local-test/policy"),
        )
        self.policy_patcher.start()
        self.addCleanup(self.policy_patcher.stop)

    def _fixture(self, root, target="localhost:3002"):
        scope = root / "scope.md"
        scope.write_text(
            "# Scope - local test\n\n## In scope\n- localhost\n\n## Out of scope\n- admin.localhost\n",
            encoding="utf-8",
        )
        from cbh.authorization import create_evidence_record
        evidence = create_evidence_record(
            program_id="local-test",
            program_url="https://hackerone.com/programs/local-test",
            policy_url="https://hackerone.com/programs/local-test/policy",
            policy_snapshot="Synthetic local fixture policy allowing localhost.",
            scope_file=scope, assets_in_scope=["localhost"],
            expires_at=(datetime.now(timezone.utc) + timedelta(days=2)).isoformat(),
            reviewed_by="test", authorization_confirmed=True,
            vault_dir=root / ".bughunter-authorization",
        )
        config = root / "approved.json"
        config.write_text(json.dumps({
            "name": "local-test",
            "target": target,
            "scope_file": "scope.md",
            "authorization_file": ".bughunter-authorization/" + evidence["record_file"],
            "seeds": ["http://localhost:3002"],
        }), encoding="utf-8")
        return config

    def test_out_of_scope_target_is_rejected_before_engine(self):
        with tempfile.TemporaryDirectory() as tmp:
            config = self._fixture(Path(tmp), "evil.example")
            with self.assertRaisesRegex(ValueError, "not authorized"):
                run_approved_engagement(config, mock=True)

    def test_out_of_scope_seed_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            config = self._fixture(Path(tmp))
            data = json.loads(config.read_text(encoding="utf-8"))
            data["seeds"] = ["https://admin.localhost/"]
            config.write_text(json.dumps(data), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "seed is not authorized"):
                run_approved_engagement(config, mock=True)

    def test_default_mode_runs_deterministic_phases_without_claude(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            config = self._fixture(root)
            output = root / "deterministic-run"
            with patch("cbh.engagement.shutil.which", return_value=None), \
                 patch("engine.engine.Engine") as engine_cls:
                runner = engine_cls.return_value
                runner.eng.dir = str(output)
                runner.eng.summary.return_value = {"surface": 0, "tested": 0, "confirmed": 0}
                def finish(phases):
                    output.mkdir(parents=True, exist_ok=True)
                    (output / "report.md").write_text("# Deterministic report\\n", encoding="utf-8")
                    runner.phases = phases
                runner.run.side_effect = finish
                result = run_approved_engagement(config, base=root / "runs")

            self.assertTrue(result["ok"])
            self.assertEqual(result["mode"], "deterministic-no-ai")
            self.assertEqual(runner.phases, ["recon", "rank", "map", "report"])

    def test_symlinked_scope_file_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            config = self._fixture(root)
            linked = root / "linked-scope.md"
            linked.symlink_to(root / "scope.md")
            data = json.loads(config.read_text(encoding="utf-8"))
            data["scope_file"] = "linked-scope.md"
            config.write_text(json.dumps(data), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "symbolic link"):
                run_approved_engagement(config, mock=True)

    def test_symlinked_config_file_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            config = self._fixture(root)
            linked = root / "linked-approved.json"
            linked.symlink_to(config)
            with self.assertRaisesRegex(ValueError, "symbolic link"):
                run_approved_engagement(linked, mock=True)

    def test_live_ai_hunting_is_blocked_without_hardened_sandbox(self):
        with tempfile.TemporaryDirectory() as tmp:
            config = self._fixture(Path(tmp))
            with self.assertRaisesRegex(RuntimeError, "hardened sandbox"):
                run_approved_engagement(config, ai_hunt=True)

    def test_mock_full_pipeline_writes_report_without_network(self):
        with tempfile.TemporaryDirectory() as tmp:
            config = self._fixture(Path(tmp))
            result = run_approved_engagement(config, mock=True, base=Path(tmp) / "runs")
            self.assertTrue(result["ok"])
            report = Path(result["report"])
            self.assertTrue(report.is_file())
            self.assertIn("Engagement report", report.read_text(encoding="utf-8"))
            drafts = report.parent / "submission-drafts"
            self.assertTrue((drafts / "finding-01-h1.md").is_file())
            self.assertTrue((drafts / "finding-01-bugcrowd.md").is_file())
            self.assertTrue((drafts / "finding-01-intigriti.md").is_file())
            self.assertIn("Steps to reproduce", (drafts / "finding-01-h1.md").read_text(encoding="utf-8"))
            self.assertTrue(result["mock"])


if __name__ == "__main__":
    unittest.main()
