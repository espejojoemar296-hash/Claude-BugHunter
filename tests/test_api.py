import io
import json
import threading
import unittest
from datetime import datetime, timedelta, timezone
from http.server import ThreadingHTTPServer
from urllib.request import Request, urlopen
from urllib.error import HTTPError
from unittest.mock import patch

from cbh.api import make_handler


class LocalApiTests(unittest.TestCase):
    def setUp(self):
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), make_handler("test-secret"))
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.base = "http://127.0.0.1:" + str(self.server.server_port)

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)

    def request(self, path, token="test-secret"):
        req = Request(self.base + path, headers={"Authorization": "Bearer " + token})
        with urlopen(req, timeout=3) as response:
            return response.status, json.loads(response.read().decode("utf-8"))

    def post(self, path, payload, token="test-secret"):
        body = json.dumps(payload).encode("utf-8")
        req = Request(
            self.base + path, data=body, method="POST",
            headers={"Authorization": "Bearer " + token, "Content-Type": "application/json"},
        )
        with urlopen(req, timeout=3) as response:
            return response.status, json.loads(response.read().decode("utf-8"))

    def test_select_program_imports_scope_via_authenticated_route(self):
        expected = {
            "selected": True, "program": "Example", "platform": "hackerone",
            "handle": "example", "scope_file": "scope.md", "action": "created",
            "summary": {"in_rules": 2, "out_rules": 1, "review": 0, "other": 0},
            "preview": "# Scope — Example",
        }
        with patch("cbh.api._import_selected_program_scope", return_value=expected) as importer:
            status, payload = self.post("/program/select", {"platform": "hackerone", "handle": "example"})
        self.assertEqual(status, 200)
        self.assertEqual(payload, expected)
        importer.assert_called_once_with("hackerone", "example")

    def test_program_selection_import_is_visible_in_workspace_snapshot(self):
        import tempfile
        from pathlib import Path

        record = {
            "handle": "example",
            "name": "Example Program",
            "url": "https://hackerone.com/example",
            "targets": {
                "in_scope": [{
                    "asset_identifier": "app.example.com",
                    "asset_type": "URL",
                    "eligible_for_bounty": True,
                    "eligible_for_submission": True,
                    "max_severity": "high",
                }],
                "out_of_scope": [{
                    "asset_identifier": "legacy.example.com",
                    "asset_type": "URL",
                    "eligible_for_submission": False,
                }],
            },
        }
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            with patch("cbh.api.Path.cwd", return_value=root), patch(
                "cbh.scope_import.load_platform", return_value=([record], "fixture")
            ):
                status, payload = self.post(
                    "/program/select", {"platform": "hackerone", "handle": "example"}
                )
                self.assertEqual(status, 200, payload)
                self.assertTrue(payload["selected"])
                self.assertIn("app.example.com", payload["preview"])
                self.assertTrue((root / "scope.md").is_file())

                workspace_status, workspace = self.request("/workspace")
                self.assertEqual(workspace_status, 200)
                self.assertTrue(workspace["scope"]["exists"])
                self.assertIn("app.example.com", workspace["scope"]["preview"])
                self.assertIn("legacy.example.com", workspace["scope"]["preview"])
                self.assertEqual(
                    workspace["scope"]["preview"],
                    (root / "scope.md").read_text(encoding="utf-8"),
                )

    def test_authorization_policy_preview_fetches_and_strips_current_policy_html(self):
        from cbh.api import _authorization_policy_preview

        html = b"""<html><head><title>Policy</title><script>ignore_me()</script></head>
        <body><h1>Program Rules</h1><p>Only the listed production web application is eligible.</p>
        <p>Denial of service and social engineering are prohibited.</p></body></html>"""
        with patch("cbh.authorization._fetch_policy_page",
                   return_value=(html, "https://hackerone.com/programs/example")) as fetch:
            status, payload = self.post("/authorization/preview", {
                "policy_url": "https://hackerone.com/programs/example"
            })
        self.assertEqual(status, 200)
        self.assertTrue(payload["fetched"])
        self.assertIn("Program Rules", payload["policy_snapshot"])
        self.assertIn("Denial of service", payload["policy_snapshot"])
        self.assertNotIn("ignore_me", payload["policy_snapshot"])
        self.assertEqual(payload["policy_url"], "https://hackerone.com/programs/example")
        self.assertEqual(len(payload["sha256"]), 64)
        fetch.assert_called_once_with("https://hackerone.com/programs/example")

    def test_authorization_policy_preview_follows_same_platform_policy_link(self):
        from cbh.api import _authorization_policy_preview

        listing = b"""<html><body><h1>Example program</h1>
        <a href="/programs/example/policy">Program policy</a></body></html>"""
        policy = b"""<html><body><h1>Current policy</h1>
        <p>Only the explicitly listed production assets are eligible for testing.</p>
        <p>Denial of service, phishing, and social engineering are prohibited.</p></body></html>"""
        with patch("cbh.authorization._fetch_policy_page", side_effect=[
            (listing, "https://hackerone.com/programs/example"),
            (policy, "https://hackerone.com/programs/example/policy"),
        ]) as fetch:
            payload = _authorization_policy_preview("https://hackerone.com/programs/example")
        self.assertTrue(payload["fetched"])
        self.assertEqual(payload["policy_url"], "https://hackerone.com/programs/example/policy")
        self.assertIn("Only the explicitly listed", payload["policy_snapshot"])
        self.assertEqual(fetch.call_count, 2)

    def test_authorization_policy_preview_rejects_empty_or_invalid_requests(self):
        for payload in ({}, {"policy_url": ""}, {"policy_url": "http://example.com/policy"}):
            with self.subTest(payload=payload):
                with self.assertRaises(HTTPError) as caught:
                    self.post("/authorization/preview", payload)
                self.assertEqual(caught.exception.code, 400)

    def test_health_requires_token(self):
        self.assertEqual(self.request("/health")[1]["service"], "claude-bughunter")
        req = Request(self.base + "/health")
        with self.assertRaises(HTTPError) as caught:
            urlopen(req, timeout=3)
        self.assertEqual(caught.exception.code, 401)

    def test_unknown_route_is_not_found(self):
        req = Request(self.base + "/missing", headers={"Authorization": "Bearer test-secret"})
        with self.assertRaises(HTTPError) as caught:
            urlopen(req, timeout=3)
        self.assertEqual(caught.exception.code, 404)
        payload = json.loads(caught.exception.read().decode("utf-8"))
        self.assertEqual(payload["error"], "not_found")

    def test_finding_triage_route_runs_existing_seven_question_gate(self):
        from pathlib import Path
        import tempfile

        content = """# Test Finding
- Target: http://example.com (in scope)
- Severity: high (impact: critical data leak)
- Attacker: low-priv session
- Not duplicate: novel report
- Proof: GET /api/v1/data HTTP/1.1
- Evidence: leaked credential
"""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "findings").mkdir()
            (root / "findings" / "candidate.md").write_text(content, encoding="utf-8")
            with patch("cbh.api.Path.cwd", return_value=root):
                status, payload = self.post("/finding/triage", {"path": "findings/candidate.md"})
            self.assertEqual(status, 200)
            self.assertEqual(payload["verdict"], "PASS")
            self.assertEqual(payload["exit_code"], 0)
            self.assertIn("Q1", payload["output"])
            self.assertIn("VERDICT: PASS", payload["output"])

    def test_finding_triage_rejects_paths_outside_workspace(self):
        for path in ("../outside.md", "reports/report.md", "/tmp/finding.md", "findings/link.txt"):
            with self.subTest(path=path):
                with self.assertRaises(HTTPError) as caught:
                    self.post("/finding/triage", {"path": path})
                self.assertEqual(caught.exception.code, 400)

    def test_report_draft_route_creates_platform_specific_reviewable_markdown(self):
        import tempfile
        from pathlib import Path

        finding = """# Example authorization flaw
- Target: http://example.com (in scope)
- Severity: high (impact: critical data leak)
- Attacker: low-priv session
- Not duplicate: novel report
- Proof: GET /api/v1/data HTTP/1.1
- Evidence: leaked credential
"""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "findings").mkdir()
            (root / "findings" / "authorization.md").write_text(finding, encoding="utf-8")
            with patch("cbh.api.Path.cwd", return_value=root):
                status, payload = self.post("/reports/draft", {
                    "path": "findings/authorization.md", "platform": "bugcrowd",
                })
            self.assertEqual(status, 201, payload)
            self.assertEqual(payload["platform"], "bugcrowd")
            self.assertTrue(payload["path"].startswith("reports/authorization_bugcrowd_"))
            draft = root / payload["path"]
            self.assertTrue(draft.is_file())
            rendered = draft.read_text(encoding="utf-8")
            self.assertIn("Bug type (VRT)", rendered)
            self.assertIn("Human review and program-policy checks are required", payload["message"])

    def test_report_draft_route_blocks_findings_that_fail_triage(self):
        import tempfile
        from pathlib import Path

        finding = """# Unclear candidate
- Target: maybe.example.test
- Summary: Something might be wrong.
"""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "findings").mkdir()
            (root / "findings" / "weak.md").write_text(finding, encoding="utf-8")
            with patch("cbh.api.Path.cwd", return_value=root):
                with self.assertRaises(HTTPError) as caught:
                    self.post("/reports/draft", {
                        "path": "findings/weak.md", "platform": "hackerone",
                    })
            self.assertEqual(caught.exception.code, 409)
            payload = json.loads(caught.exception.read().decode("utf-8"))
            self.assertIn(payload["verdict"], ("DOWNGRADE", "KILL"))
            self.assertFalse((root / "reports").exists())
            self.assertIn("No report draft was created", payload["message"])

    def test_report_draft_route_rejects_unsafe_paths_and_platforms(self):
        for body in (
            {"path": "../outside.md", "platform": "hackerone"},
            {"path": "reports/old.md", "platform": "hackerone"},
            {"path": "/tmp/outside.md", "platform": "hackerone"},
            {"path": "findings/item.txt", "platform": "hackerone"},
            {"path": "findings/item.md", "platform": "unknown"},
        ):
            with self.subTest(body=body):
                with self.assertRaises(HTTPError) as caught:
                    self.post("/reports/draft", body)
                self.assertEqual(caught.exception.code, 400)

    def test_ledger_api_persists_and_returns_summary_and_recent_transactions(self):
        import tempfile
        from pathlib import Path

        with tempfile.TemporaryDirectory() as tmp:
            data = Path(tmp) / "state"
            with patch("cbh.automation.data_dir", return_value=data):
                status, created = self.post("/ledger", {
                    "kind": "income", "amount": 125.50, "currency": "PHP",
                    "note": "Accepted bounty", "program": "Example Program",
                })
                self.assertEqual(status, 201)
                self.assertTrue(created["created"])
                status, ledger = self.request("/ledger")
            self.assertEqual(status, 200)
            self.assertEqual(ledger["summary"], [{
                "currency": "PHP", "kind": "income", "total": 125.5, "entries": 1,
            }])
            self.assertEqual(len(ledger["transactions"]), 1)
            self.assertEqual(ledger["transactions"][0]["program"], "Example Program")
            self.assertEqual(ledger["transactions"][0]["note"], "Accepted bounty")

    def test_ledger_api_rejects_invalid_transactions(self):
        for body in (
            {"kind": "other", "amount": 5, "currency": "USD"},
            {"kind": "income", "amount": -1, "currency": "USD"},
            {"kind": "expense", "amount": 2, "currency": "US"},
        ):
            with self.subTest(body=body):
                with self.assertRaises(HTTPError) as caught:
                    self.post("/ledger", body)
                self.assertEqual(caught.exception.code, 400)

    def test_report_export_route_redacts_and_supports_html_json_and_markdown(self):
        import tempfile
        from pathlib import Path
        from urllib.parse import quote
        from unittest.mock import patch

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            reports = root / "reports"
            reports.mkdir()
            (reports / "draft.md").write_text(
                "# Draft\\napi_key=supersecretvalue\\ncontact user@example.com", encoding="utf-8"
            )
            with patch("cbh.api.Path.cwd", return_value=root):
                for fmt, expected_type in (
                    ("markdown", "text/markdown"),
                    ("html", "text/html"),
                    ("json", "application/json"),
                ):
                    request = Request(
                        self.base + "/reports/export?path=" + quote("reports/draft.md") + "&format=" + fmt,
                        headers={"Authorization": "Bearer test-secret"},
                    )
                    with urlopen(request, timeout=3) as response:
                        body = response.read()
                        self.assertEqual(response.status, 200)
                        self.assertIn(expected_type, response.headers.get("Content-Type", ""))
                        self.assertIn(b"[REDACTED]", body)
                        self.assertNotIn(b"supersecretvalue", body)
                        self.assertNotIn(b"user@example.com", body)
                        self.assertIn("attachment;", response.headers.get("Content-Disposition", ""))

    def test_report_export_route_supports_only_local_assessment_report_drafts(self):
        import tempfile
        from pathlib import Path
        from urllib.parse import quote
        from unittest.mock import patch

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            report_dir = root / ".bughunter-assessments" / "run-1"
            report_dir.mkdir(parents=True)
            report = report_dir / "report-draft.md"
            report.write_text("# Assessment draft\\napi_key=supersecretvalue", encoding="utf-8")
            other = report_dir / "notes.md"
            other.write_text("# Private notes", encoding="utf-8")
            with patch("cbh.api.Path.cwd", return_value=root):
                request = Request(
                    self.base + "/reports/export?path=" +
                    quote(".bughunter-assessments/run-1/report-draft.md") + "&format=markdown",
                    headers={"Authorization": "Bearer test-secret"},
                )
                with urlopen(request, timeout=3) as response:
                    body = response.read()
                    self.assertEqual(response.status, 200)
                    self.assertIn(b"[REDACTED]", body)
                    self.assertNotIn(b"supersecretvalue", body)
                bad_request = Request(
                    self.base + "/reports/export?path=" +
                    quote(".bughunter-assessments/run-1/notes.md") + "&format=markdown",
                    headers={"Authorization": "Bearer test-secret"},
                )
                with self.assertRaises(HTTPError) as caught:
                    urlopen(bad_request, timeout=3)
                self.assertEqual(caught.exception.code, 400)

    def test_report_export_route_reports_missing_optional_pdf_dependency(self):
        import tempfile
        from pathlib import Path
        from unittest.mock import patch

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "reports").mkdir()
            (root / "reports" / "draft.md").write_text("# Draft", encoding="utf-8")
            with patch("cbh.api.Path.cwd", return_value=root):
                with patch(
                    "cbh.reporting.export_report",
                    side_effect=RuntimeError("PDF export requires the optional dependency"),
                ):
                    request = Request(
                        self.base + "/reports/export?path=reports/draft.md&format=pdf",
                        headers={"Authorization": "Bearer test-secret"},
                    )
                    with self.assertRaises(HTTPError) as caught:
                        urlopen(request, timeout=3)
                    self.assertEqual(caught.exception.code, 400)
                    payload = json.loads(caught.exception.read().decode("utf-8"))
                    self.assertIn("optional dependency", payload["error"])

    def test_report_export_route_rejects_traversal_and_unknown_formats(self):
        from urllib.parse import quote

        for query in (
            "path=" + quote("../outside.md") + "&format=markdown",
            "path=" + quote("findings/private.md") + "&format=markdown",
            "path=" + quote("reports/draft.md") + "&format=exe",
        ):
            request = Request(
                self.base + "/reports/export?" + query,
                headers={"Authorization": "Bearer test-secret"},
            )
            with self.assertRaises(HTTPError) as caught:
                urlopen(request, timeout=3)
            self.assertEqual(caught.exception.code, 400)

    def test_opportunity_discovery_status_is_available(self):
        status, payload = self.request("/opportunities/status")
        self.assertEqual(status, 200)
        self.assertIn(payload["status"], ("idle", "running", "completed", "failed"))

    def test_opportunity_refresh_runs_in_background(self):
        import time
        from unittest.mock import patch

        body = b"{}"
        req = Request(
            self.base + "/opportunities/refresh", data=body, method="POST",
            headers={"Authorization": "Bearer test-secret", "Content-Type": "application/json"},
        )
        with patch("cbh.hunt.discover", return_value=([{"handle": "demo"}], [])), \
             patch("cbh.api.automation.record_opportunities", return_value=1):
            with urlopen(req, timeout=3) as response:
                self.assertEqual(response.status, 202)
            deadline = time.time() + 2
            payload = {}
            while time.time() < deadline:
                _, payload = self.request("/opportunities/status")
                if payload.get("status") in ("completed", "failed"):
                    break
                time.sleep(0.01)

        self.assertEqual(payload.get("status"), "completed")
        self.assertEqual(payload.get("checked"), 1)
        self.assertEqual(payload.get("added"), 1)


    def test_opportunities_include_published_scope_details(self):
        from types import SimpleNamespace
        from unittest.mock import patch

        rows = [{"platform": "hackerone", "handle": "demo", "name": "Demo"}]
        record = {"name": "Demo", "targets": {}}
        entry = SimpleNamespace(
            raw="app.example.test", asset_type="URL", status="rule",
            side="in", bounty=True, severity="high", instruction="",
            reason="", rules=[r"re:^app\.example\.test$"],
        )
        program = SimpleNamespace(entries=[entry], conduct=["No denial of service"])
        with patch("cbh.automation.list_opportunities", return_value=rows):
            # _opportunity_details reads the cache file mtime for freshness metadata.
            with patch("cbh.scope_import.load_platform", return_value=([record], __file__)):
                with patch("cbh.scope_import._record_handle", return_value="demo"):
                    with patch("cbh.scope_import.program_from_record", return_value=program):
                        from cbh.api import _opportunity_details
                        result = _opportunity_details(rows)

        self.assertEqual(result[0]["details"]["in_scope"][0]["asset"], "app.example.test")
        self.assertEqual(result[0]["details"]["out_of_scope"], [])
        self.assertEqual(result[0]["details"]["conduct"], ["No denial of service"])

    def test_local_assessment_api_completes_and_persists_findings_report_and_history(self):
        import tempfile
        import time
        from pathlib import Path
        from unittest.mock import patch

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "sample.py").write_text("value = eval(user_input)\\n", encoding="utf-8")
            with patch("cbh.assessment._JOB", {"status": "idle", "phase": "idle"}):
                with patch("cbh.assessment._THREAD", None):
                    with patch("cbh.assessment.Path.cwd", return_value=root):
                        status, started = self.post(
                            "/assessment/start",
                            {"mode": "local_only", "root": str(root), "program": "Example Program"},
                        )
                        self.assertEqual(status, 202, started)
                        self.assertTrue(started["started"])
                        self.assertEqual(started["assessment"]["network_testing"], "BLOCKED")

                        deadline = time.time() + 10
                        current = {}
                        while time.time() < deadline:
                            _, current = self.request("/assessment/status")
                            if current.get("status") not in ("queued", "running"):
                                break
                            time.sleep(0.02)

                        self.assertEqual(current.get("status"), "completed", current)
                        self.assertEqual(current["simulation"]["network_requests"], 0)
                        self.assertFalse(current["simulation"]["executed_target_code"])
                        self.assertTrue(any(
                            item.get("category") == "dynamic_code_execution"
                            for item in current.get("findings", [])
                        ))
                        report = Path(current["report"])
                        self.assertTrue(report.is_file())
                        self.assertIn("dynamic_code_execution", report.read_text(encoding="utf-8"))

                        history_status, history = self.request("/assessment/history")
                        self.assertEqual(history_status, 200)
                        self.assertEqual(len(history["assessments"]), 1)
                        self.assertEqual(history["assessments"][0]["id"], current["id"])
                        self.assertEqual(history["assessments"][0]["status"], "completed")

    def test_assessment_api_rejects_non_local_modes(self):
        from urllib.error import HTTPError

        with self.assertRaises(HTTPError) as caught:
            self.post("/assessment/start", {"mode": "live"})
        self.assertEqual(caught.exception.code, 400)
        payload = json.loads(caught.exception.read().decode("utf-8"))
        self.assertIn("live testing is blocked", payload["error"])

    def test_assessment_stop_rejects_negative_content_length(self):
        import socket
        from unittest.mock import patch

        with patch("cbh.api.assessment.stop") as stop:
            connection = socket.create_connection(
                ("127.0.0.1", self.server.server_port), timeout=3
            )
            connection.sendall(
                b"POST /assessment/stop HTTP/1.1\r\n"
                b"Host: localhost\r\n"
                b"Authorization: Bearer test-secret\r\n"
                b"Content-Length: -1\r\n"
                b"Connection: close\r\n\r\n"
            )
            connection.shutdown(socket.SHUT_WR)
            response = b""
            while True:
                chunk = connection.recv(4096)
                if not chunk:
                    break
                response += chunk
            connection.close()

        self.assertIn(b"400 Bad Request", response)
        stop.assert_not_called()

    def test_termux_boot_installer_is_idempotent_and_refuses_replacement(self):
        import tempfile
        from pathlib import Path
        from unittest.mock import patch
        from cbh.api import _install_termux_boot

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            with patch("cbh.api.Path.home", return_value=root):
                first = _install_termux_boot()
                destination = root / ".termux" / "boot" / "50-bughunter-api"
                self.assertTrue(destination.is_symlink())
                self.assertFalse(first["already_installed"])
                second = _install_termux_boot()
                self.assertTrue(second["already_installed"])
                destination.unlink()
                destination.write_text("user startup entry", encoding="utf-8")
                with self.assertRaisesRegex(ValueError, "refusing to replace"):
                    _install_termux_boot()

    def test_engagement_status_requires_token_and_is_available(self):
        status, payload = self.request("/engagement/status")
        self.assertEqual(status, 200)
        self.assertIn(payload["status"], ("idle", "running", "completed", "failed"))

    def test_engagement_run_rejects_path_traversal(self):
        body = json.dumps({"config": "../outside.json"}).encode("utf-8")
        req = Request(
            self.base + "/engagement/run", data=body, method="POST",
            headers={"Authorization": "Bearer test-secret", "Content-Type": "application/json"},
        )
        with self.assertRaises(HTTPError) as caught:
            urlopen(req, timeout=3)
        self.assertEqual(caught.exception.code, 400)

    def test_new_engagement_reports_are_saved_in_workspace_for_android(self):
        import tempfile
        import threading
        from pathlib import Path
        from unittest.mock import patch
        from cbh.api import _start_engagement

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            approved = root / "targets" / "approved"
            approved.mkdir(parents=True)
            (approved / "demo.json").write_text("{}", encoding="utf-8")
            completed = threading.Event()
            captured = {}

            def fake_run(config_path, *, base):
                captured["config"] = config_path
                captured["base"] = base
                completed.set()
                return {"ok": True, "report": str(base / "demo" / "report.md")}

            with patch("cbh.api.Path.cwd", return_value=root):
                with patch("cbh.engagement.run_approved_engagement", side_effect=fake_run):
                    self.assertTrue(_start_engagement("demo.json"))
                    self.assertTrue(completed.wait(3))

            self.assertEqual(captured["base"], root / "reports" / "engagements")
            self.assertTrue(captured["base"].is_dir())

    def test_workspace_includes_engagement_report_drafts(self):
        import tempfile
        from pathlib import Path
        from unittest.mock import patch
        from cbh.api import _workspace_snapshot

        with tempfile.TemporaryDirectory() as tmp:
            report = Path(tmp) / ".bughunter-engagements" / "acme" / "report.md"
            report.parent.mkdir(parents=True)
            report.write_text("# Draft", encoding="utf-8")
            with patch("cbh.api.Path.home", return_value=Path(tmp)):
                snapshot = _workspace_snapshot()
            self.assertTrue(any(item["path"] == str(report) for item in snapshot["reports"]))

    def test_workspace_shows_scope_for_each_approved_target(self):
        import tempfile
        from pathlib import Path
        from unittest.mock import patch
        from cbh.api import _workspace_snapshot

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            approved = root / "targets" / "approved"
            scopes = root / "scopes"
            approved.mkdir(parents=True)
            scopes.mkdir()
            scope = scopes / "acme.md"
            scope.write_text("# Acme scope\\n\\n## In scope\\n- app.example.com\\n", encoding="utf-8")
            (approved / "acme.json").write_text(json.dumps({
                "target": "app.example.com", "scope_file": "../../scopes/acme.md"
            }), encoding="utf-8")
            with patch("cbh.api.Path.cwd", return_value=root), patch("cbh.api.Path.home", return_value=root):
                snapshot = _workspace_snapshot()
            self.assertEqual(snapshot["approved_targets"][0]["scope_preview"], scope.read_text(encoding="utf-8"))

    def test_workspace_includes_external_audit_and_verification_summary(self):
        import tempfile
        from pathlib import Path
        from unittest.mock import patch
        from cbh.api import _workspace_snapshot

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "Claude-BugHunter"
            root.mkdir()
            audit = Path(tmp) / "audits" / "cli" / "source-scan-v4.0-report.json"
            audit.parent.mkdir(parents=True)
            audit.write_text(json.dumps({
                "scanner": "test scanner", "version": "4.0",
                "created_at": "2026-11-27T00:00:00Z",
                "files_scanned": 12, "finding_count": 3,
                "limitations": ["heuristic only"],
                "findings": [{
                    "file": "pkg/example.go", "line": 42, "category": "process_execution",
                    "risk_score": 71, "priority": "high", "confidence": "medium",
                    "function": "runCommand", "local_source_to_sink_trace": "input -> exec",
                }],
            }), encoding="utf-8")
            workspaces = Path(tmp) / "verification" / "cli-v1" / "finding_workspaces"
            workspaces.mkdir(parents=True)
            (workspaces / "finding-0001").mkdir()
            (workspaces / "finding-0001" / "finding.json").write_text(
                json.dumps({"verification_status": "NOT_TESTED"}), encoding="utf-8"
            )
            with patch("cbh.api.Path.cwd", return_value=root), patch("cbh.api.Path.home", return_value=root):
                snapshot = _workspace_snapshot()

        self.assertTrue(snapshot["audit_summary"]["available"])
        self.assertEqual(snapshot["audit_summary"]["finding_count"], 3)
        self.assertEqual(snapshot["audit_candidates"][0]["file"], "pkg/example.go")
        self.assertEqual(snapshot["audit_candidates"][0]["line"], 42)
        self.assertEqual(snapshot["audit_candidates"][0]["trace"], "input -> exec")
        self.assertEqual(snapshot["verification_status_counts"], {"NOT_TESTED": 1})

    def test_workspace_backup_round_trip_and_integrity_validation(self):
        import tempfile
        from pathlib import Path
        from unittest.mock import patch
        from cbh.api import _workspace_backup_bytes, _restore_workspace_backup

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "reports").mkdir()
            (root / "reports" / "draft.md").write_text(
                "Draft\\npassword=supersecretvalue", encoding="utf-8"
            )
            with patch("cbh.api.Path.cwd", return_value=root):
                backup = _workspace_backup_bytes()
                (root / "reports" / "draft.md").unlink()
                result = _restore_workspace_backup(backup)
                self.assertEqual(result["restored_count"], 1)
                restored = (root / "reports" / "draft.md").read_text(encoding="utf-8")
                self.assertIn("[REDACTED]", restored)
                self.assertNotIn("supersecretvalue", restored)
                again = _restore_workspace_backup(backup)
                self.assertEqual(again["restored_count"], 0)
                self.assertEqual(again["skipped_count"], 1)

    def test_workspace_backup_includes_engagement_report_drafts(self):
        import tempfile
        import zipfile
        from pathlib import Path
        from unittest.mock import patch
        from cbh.api import _workspace_backup_bytes

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            folder = root / ".bughunter-engagements" / "demo"
            folder.mkdir(parents=True)
            (folder / "report.md").write_text("# Engagement draft", encoding="utf-8")
            with patch("cbh.api.Path.cwd", return_value=root):
                payload = _workspace_backup_bytes()
            with zipfile.ZipFile(io.BytesIO(payload)) as archive:
                self.assertIn(".bughunter-engagements/demo/report.md", archive.namelist())

    def test_workspace_restore_rejects_path_traversal_and_corrupt_manifest(self):
        import io
        import zipfile
        from cbh.api import _restore_workspace_backup

        payload = io.BytesIO()
        with zipfile.ZipFile(payload, "w") as archive:
            archive.writestr("../outside.txt", b"nope")
            archive.writestr("BUGHUNTER_BACKUP_MANIFEST.json", b'{"files": []}')
        with self.assertRaises(ValueError):
            _restore_workspace_backup(payload.getvalue())

    def test_workspace_restore_bounds_manifest_decompression(self):
        import io
        import zipfile
        from cbh.api import _restore_workspace_backup

        payload = io.BytesIO()
        with zipfile.ZipFile(payload, "w", compression=zipfile.ZIP_DEFLATED) as archive:
            archive.writestr(
                "BUGHUNTER_BACKUP_MANIFEST.json",
                b" " * 2_000_001 + b'{"schema_version":1,"files":[]}',
            )
        self.assertLess(len(payload.getvalue()), 20_000_000)
        with self.assertRaisesRegex(ValueError, "manifest exceeds"):
            _restore_workspace_backup(payload.getvalue())

    def test_workspace_restore_preflights_all_parent_conflicts_before_writing(self):
        import hashlib
        import tempfile
        import zipfile
        from pathlib import Path
        from unittest.mock import patch
        from cbh.api import _restore_workspace_backup

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "findings").write_text("blocking file", encoding="utf-8")
            entries = [("reports/new.md", b"first"), ("findings/child.md", b"blocked")]
            manifest = {"schema_version": 1, "created_at": 1, "files": [
                {"path": name, "sha256": hashlib.sha256(data).hexdigest(),
                 "size": len(data), "redactions": 0}
                for name, data in entries
            ]}
            payload = io.BytesIO()
            with zipfile.ZipFile(payload, "w", compression=zipfile.ZIP_DEFLATED) as archive:
                for name, data in entries:
                    archive.writestr(name, data)
                archive.writestr("BUGHUNTER_BACKUP_MANIFEST.json",
                                 json.dumps(manifest).encode("utf-8"))
            with patch("cbh.api.Path.cwd", return_value=root):
                with self.assertRaisesRegex(ValueError, "parent is not a directory"):
                    _restore_workspace_backup(payload.getvalue())
            self.assertFalse((root / "reports" / "new.md").exists())

    def test_workspace_file_preview_is_bounded_redacted_and_rejects_traversal(self):
        import tempfile
        from pathlib import Path
        from unittest.mock import patch

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            reports = root / "reports"
            reports.mkdir()
            (reports / "draft.md").write_text(
                "Draft\\nAuthorization: Bearer abcdefghijklmnop\\nuser@example.test",
                encoding="utf-8",
            )
            body = json.dumps({"path": "reports/draft.md"}).encode("utf-8")
            req = Request(
                self.base + "/workspace/file", data=body, method="POST",
                headers={"Authorization": "Bearer test-secret", "Content-Type": "application/json"},
            )
            with patch("cbh.api.Path.cwd", return_value=root):
                with urlopen(req, timeout=3) as response:
                    payload = json.loads(response.read().decode("utf-8"))
                self.assertEqual(payload["path"], "reports/draft.md")
                self.assertIn("[REDACTED]", payload["content"])
                self.assertNotIn("abcdefghijklmnop", payload["content"])
                self.assertNotIn("user@example.test", payload["content"])
                bad = json.dumps({"path": "../outside.txt"}).encode("utf-8")
                bad_req = Request(
                    self.base + "/workspace/file", data=bad, method="POST",
                    headers={"Authorization": "Bearer test-secret", "Content-Type": "application/json"},
                )
                with self.assertRaises(HTTPError) as caught:
                    urlopen(bad_req, timeout=3)
                self.assertEqual(caught.exception.code, 400)

    def test_global_emergency_stop_endpoint_blocks_until_reset(self):
        import os
        import tempfile
        from pathlib import Path
        from unittest.mock import patch

        with tempfile.TemporaryDirectory() as tmp:
            marker = Path(tmp) / "config" / "stop.json"
            with patch.dict(os.environ, {"CBH_EMERGENCY_STOP_FILE": str(marker)}):
                body = json.dumps({"reason": "api test"}).encode("utf-8")
                req = Request(
                    self.base + "/emergency/stop", data=body, method="POST",
                    headers={"Authorization": "Bearer test-secret", "Content-Type": "application/json"},
                )
                with urlopen(req, timeout=3) as response:
                    self.assertEqual(response.status, 200)
                self.assertTrue(marker.is_file())
                _, state = self.request("/emergency/status")
                self.assertTrue(state["active"])
                reset = Request(
                    self.base + "/emergency/reset", data=b"{}", method="POST",
                    headers={"Authorization": "Bearer test-secret", "Content-Type": "application/json"},
                )
                with urlopen(reset, timeout=3) as response:
                    self.assertEqual(response.status, 200)
                _, state = self.request("/emergency/status")
                self.assertFalse(state["active"])

    def test_authorization_record_endpoint_creates_policy_evidence(self):
        import tempfile
        from datetime import datetime, timedelta, timezone
        from pathlib import Path
        from unittest.mock import patch

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "scope.md").write_text(
                "## In scope\\n- app.example.test\\n", encoding="utf-8"
            )
            body = json.dumps({
                "program_id": "demo",
                "program_url": "https://hackerone.com/programs/demo",
                "policy_url": "https://hackerone.com/programs/demo/policy",
                "policy_snapshot": "Synthetic API test policy.",
                "scope_file": "scope.md",
                "assets_in_scope": ["app.example.test"],
                "assets_out_of_scope": ["admin.example.test"],
                "expires_at": (datetime.now(timezone.utc) + timedelta(days=2)).isoformat(),
                "reviewed_by": "test",
                "authorization_confirmed": True,
            }).encode("utf-8")
            req = Request(
                self.base + "/authorization/record", data=body, method="POST",
                headers={"Authorization": "Bearer test-secret", "Content-Type": "application/json"},
            )
            with patch("cbh.api.Path.cwd", return_value=root), \
                 patch("cbh.authorization._fetch_policy_page",
                       return_value=(b"synthetic current policy page", "https://hackerone.com/programs/demo/policy")):
                with urlopen(req, timeout=3) as response:
                    self.assertEqual(response.status, 201)
                    payload = json.loads(response.read().decode("utf-8"))
                self.assertTrue((root / payload["authorization_file"]).is_file())
                self.assertTrue(payload["created"])

    def test_target_approval_requires_matching_reviewed_scope(self):
        import tempfile
        from pathlib import Path
        from unittest.mock import patch
        from cbh.api import _approve_target

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "repo"
            scopes = root / "scopes"
            scopes.mkdir(parents=True)
            (scopes / "demo.md").write_text(
                "\n".join([
                    "# Scope - Demo", "", "## In scope", "- app.example.test", "",
                    "## Out of scope", "- admin.example.test", "",
                ]),
                encoding="utf-8",
            )
            with patch("cbh.api.Path.cwd", return_value=root), \
                 patch("cbh.authorization._fetch_policy_page",
                       return_value=(b"synthetic current policy page", "https://hackerone.com/programs/demo/policy")):
                from cbh.authorization import create_evidence_record
                evidence = create_evidence_record(
                    program_id="demo", program_url="https://hackerone.com/programs/demo",
                    policy_url="https://hackerone.com/programs/demo/policy",
                    policy_snapshot="Synthetic test policy allowing app.example.test",
                    scope_file=scopes / "demo.md", assets_in_scope=["app.example.test"],
                    assets_out_of_scope=["admin.example.test"],
                    expires_at=(datetime.now(timezone.utc) + timedelta(days=2)).isoformat(),
                    reviewed_by="test", authorization_confirmed=True,
                    vault_dir=root / ".bughunter-authorization",
                )
                auth_file = ".bughunter-authorization/" + evidence["record_file"]
                result = _approve_target("app.example.test", "scopes/demo.md", auth_file)
                self.assertEqual(result["target"], "app.example.test")
                config_path = root / "targets" / "approved" / result["file"]
                config = json.loads(config_path.read_text(encoding="utf-8"))
                self.assertEqual(config["scope_file"], "../../scopes/demo.md")
                with self.assertRaisesRegex(ValueError, "target rejected by scope"):
                    _approve_target("admin.example.test", "scopes/demo.md", auth_file)
                with self.assertRaisesRegex(ValueError, "safe relative"):
                    _approve_target("evil.example.test", "../scope.md", auth_file)

    def test_api_token_file_is_private_and_symlinks_are_rejected(self):
        import os
        import stat
        import tempfile
        from pathlib import Path
        from unittest.mock import patch
        from cbh.api import load_or_create_token

        with tempfile.TemporaryDirectory() as tmp:
            token_file = Path(tmp) / "private" / "api-token"
            with patch.dict(os.environ, {"CBH_API_TOKEN_FILE": str(token_file), "CBH_API_TOKEN": ""}):
                token = load_or_create_token()
            self.assertGreaterEqual(len(token), 40)
            self.assertEqual(token_file.read_text(encoding="utf-8").strip(), token)
            self.assertEqual(stat.S_IMODE(token_file.stat().st_mode), 0o600)

            outside = Path(tmp) / "outside-token"
            outside.write_text("do-not-read", encoding="utf-8")
            link = Path(tmp) / "private" / "linked-token"
            link.symlink_to(outside)
            with patch.dict(os.environ, {"CBH_API_TOKEN_FILE": str(link), "CBH_API_TOKEN": ""}):
                with self.assertRaises(OSError):
                    load_or_create_token()

    def test_api_refuses_non_loopback_binding(self):
        from cbh.api import serve
        with self.assertRaises(ValueError):
            serve(host="0.0.0.0", port=8765)

    def test_workspace_snapshot_ignores_symlinked_scope_and_approved_targets(self):
        import tempfile
        from pathlib import Path
        from unittest.mock import patch
        from cbh.api import _workspace_snapshot

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "workspace"
            root.mkdir()
            outside = Path(tmp) / "outside"
            outside.mkdir()
            secret_scope = outside / "scope.md"
            secret_scope.write_text("private external scope", encoding="utf-8")
            (root / "scope.md").symlink_to(secret_scope)
            external_approved = outside / "approved"
            external_approved.mkdir()
            (external_approved / "secret.json").write_text(json.dumps({
                "target": "private.example", "scope_file": "scope.md",
            }), encoding="utf-8")
            (root / "targets").symlink_to(outside, target_is_directory=True)
            with patch("cbh.api.Path.cwd", return_value=root), patch("cbh.api.Path.home", return_value=root):
                snapshot = _workspace_snapshot()

        self.assertFalse(snapshot["scope"]["exists"])
        self.assertEqual(snapshot["scope"]["preview"], "[scope file is a symbolic link]")
        self.assertEqual(snapshot["approved_targets"], [])

    def test_workspace_snapshot_ignores_symlinked_approved_config_files(self):
        import tempfile
        from pathlib import Path
        from unittest.mock import patch
        from cbh.api import _workspace_snapshot

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            approved = root / "targets" / "approved"
            approved.mkdir(parents=True)
            external = root / "external.json"
            external.write_text(json.dumps({"target": "private.example"}), encoding="utf-8")
            (approved / "linked.json").symlink_to(external)
            with patch("cbh.api.Path.cwd", return_value=root), patch("cbh.api.Path.home", return_value=root):
                snapshot = _workspace_snapshot()

        self.assertEqual(snapshot["approved_targets"], [])


    def test_workspace_snapshot_lists_local_assessment_report_drafts(self):
        import tempfile
        from pathlib import Path
        from unittest.mock import patch
        from cbh.api import _workspace_snapshot

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            report_dir = root / ".bughunter-assessments" / "run-123"
            report_dir.mkdir(parents=True)
            (report_dir / "report-draft.md").write_text(
                "# Local assessment draft\\n", encoding="utf-8"
            )
            outside = root / "outside.md"
            outside.write_text("private", encoding="utf-8")
            linked_dir = root / ".bughunter-assessments" / "run-linked"
            linked_dir.mkdir()
            (linked_dir / "report-draft.md").symlink_to(outside)
            with patch("cbh.api.Path.cwd", return_value=root), patch("cbh.api.Path.home", return_value=root):
                snapshot = _workspace_snapshot()

        report_paths = [item["path"] for item in snapshot["reports"]]
        self.assertIn(".bughunter-assessments/run-123/report-draft.md", report_paths)
        self.assertNotIn(".bughunter-assessments/run-linked/report-draft.md", report_paths)


class TermuxBootInstallTests(unittest.TestCase):
    def test_boot_installer_is_idempotent_and_uses_repository_supervisor(self):
        import tempfile
        from pathlib import Path
        from unittest.mock import patch
        from cbh.api import _install_termux_boot

        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            with patch("cbh.api.Path.home", return_value=home):
                first = _install_termux_boot()
                second = _install_termux_boot()

            destination = home / ".termux" / "boot" / "50-bughunter-api"
            expected = Path(__file__).resolve().parents[1] / "scripts" / "termux-boot" / "50-bughunter-api"
            self.assertTrue(first["installed"])
            self.assertFalse(first["already_installed"])
            self.assertTrue(second["already_installed"])
            self.assertTrue(destination.is_symlink())
            self.assertEqual(destination.resolve(), expected.resolve())

    def test_boot_installer_refuses_to_overwrite_existing_entry(self):
        import tempfile
        from pathlib import Path
        from unittest.mock import patch
        from cbh.api import _install_termux_boot

        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            boot = home / ".termux" / "boot"
            boot.mkdir(parents=True)
            destination = boot / "50-bughunter-api"
            destination.write_text("# user-managed startup entry\\n", encoding="utf-8")

            with patch("cbh.api.Path.home", return_value=home):
                with self.assertRaisesRegex(ValueError, "already exists"):
                    _install_termux_boot()

            self.assertEqual(destination.read_text(encoding="utf-8"), "# user-managed startup entry\\n")

    def test_boot_installer_rejects_symlinked_boot_directory(self):
        import tempfile
        from pathlib import Path
        from unittest.mock import patch
        from cbh.api import _install_termux_boot

        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            outside = home / "outside"
            outside.mkdir()
            (home / ".termux").symlink_to(outside, target_is_directory=True)
            with patch("cbh.api.Path.home", return_value=home):
                with self.assertRaisesRegex(ValueError, "symbolic links"):
                    _install_termux_boot()


if __name__ == "__main__":
    unittest.main()
