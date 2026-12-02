import json
import tempfile
import unittest
from unittest.mock import patch
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cbh.authorization import (
    AuthorizationError, create_evidence_record, verify_authorization,
)


class AuthorizationVaultTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.scope = self.root / "scope.md"
        self.scope.write_text("# Scope\n\n## In Scope\n- example.com\n", encoding="utf-8")
        self.vault = self.root / ".bughunter-authorization"
        self.expiry = (datetime.now(timezone.utc) + timedelta(days=2)).isoformat()
        self.policy_url = "https://hackerone.com/programs/test-program/policy"
        self.policy_patcher = patch(
            "cbh.authorization._fetch_policy_page",
            return_value=(b"synthetic current policy page", self.policy_url),
        )
        self.policy_patcher.start()
        self.addCleanup(self.policy_patcher.stop)

    def tearDown(self):
        self.temp.cleanup()

    def record(self, **overrides):
        args = dict(
            program_id="test-program",
            program_url="https://hackerone.com/programs/test-program",
            policy_url="https://hackerone.com/programs/test-program/policy",
            policy_snapshot="Current policy: testing api.example.com is permitted.\n",
            scope_file=self.scope,
            assets_in_scope=["api.example.com"],
            assets_out_of_scope=["admin.api.example.com"],
            expires_at=self.expiry,
            reviewed_by="local-reviewer",
            authorization_confirmed=True,
            vault_dir=self.vault,
        )
        args.update(overrides)
        return create_evidence_record(**args)

    def test_valid_exact_asset_is_authorized(self):
        result = self.record()
        checked = verify_authorization(
            self.vault / result["record_file"], target="api.example.com",
            scope_file=self.scope,
        )
        self.assertTrue(checked["ok"])
        events = [json.loads(line) for line in (self.vault / "audit.jsonl").read_text().splitlines()]
        self.assertEqual([event["action"] for event in events],
                         ["authorization_record_created", "authorization_check"])
        self.assertEqual(events[-1]["outcome"], "authorized")
        self.assertTrue(all(event.get("event_hmac") for event in events))

    def test_missing_evidence_fails_closed(self):
        with self.assertRaises(AuthorizationError):
            verify_authorization(self.vault / "missing.json",
                                 target="api.example.com", scope_file=self.scope)

    def test_scope_file_change_invalidates_record(self):
        result = self.record()
        self.scope.write_text("# Scope\n\n## In Scope\n- example.com\n- other.test\n")
        with self.assertRaisesRegex(AuthorizationError, "scope file changed"):
            verify_authorization(self.vault / result["record_file"],
                                 target="api.example.com", scope_file=self.scope)

    def test_symlinked_vault_directory_is_rejected(self):
        result = self.record()
        real_vault = self.root / ".authorization-vault-real"
        self.vault.rename(real_vault)
        self.vault.symlink_to(real_vault, target_is_directory=True)
        with self.assertRaisesRegex(AuthorizationError, "vault directory"):
            verify_authorization(
                self.vault / result["record_file"],
                target="api.example.com", scope_file=self.scope,
            )

    def test_live_policy_page_change_invalidates_evidence(self):
        result = self.record()
        with patch(
            "cbh.authorization._fetch_policy_page",
            return_value=(b"changed current policy page", self.policy_url),
        ):
            with self.assertRaisesRegex(AuthorizationError, "policy page changed"):
                verify_authorization(
                    self.vault / result["record_file"],
                    target="api.example.com", scope_file=self.scope,
                )

    def test_policy_snapshot_tampering_is_detected(self):
        result = self.record()
        record_path = self.vault / result["record_file"]
        import json
        record = json.loads(record_path.read_text())
        snapshot = self.vault / record["policy_snapshot"]
        snapshot.write_text("changed policy")
        with self.assertRaisesRegex(AuthorizationError, "integrity check failed"):
            verify_authorization(record_path, target="api.example.com",
                                 scope_file=self.scope)

    def test_expired_evidence_fails_closed(self):
        result = self.record()
        with self.assertRaisesRegex(AuthorizationError, "expired"):
            verify_authorization(
                self.vault / result["record_file"], target="api.example.com",
                scope_file=self.scope,
                now=datetime.now(timezone.utc) + timedelta(days=3),
            )

    def test_unlisted_asset_is_denied(self):
        result = self.record()
        with self.assertRaisesRegex(AuthorizationError, "rejected target"):
            verify_authorization(self.vault / result["record_file"],
                                 target="other.example.com", scope_file=self.scope)

    def test_deny_rule_wins(self):
        result = self.record()
        with self.assertRaisesRegex(AuthorizationError, "rejected target"):
            verify_authorization(self.vault / result["record_file"],
                                 target="admin.api.example.com", scope_file=self.scope)

    def test_bare_asset_does_not_authorize_child_subdomains(self):
        result = self.record()
        with self.assertRaisesRegex(AuthorizationError, "no exact authorized asset"):
            verify_authorization(
                self.vault / result["record_file"],
                target="child.api.example.com",
                scope_file=self.scope,
            )

    def test_evidence_record_tampering_is_detected(self):
        result = self.record()
        record_path = self.vault / result["record_file"]
        import json
        record = json.loads(record_path.read_text())
        record["assets_in_scope"] = ["attacker.example"]
        record_path.write_text(json.dumps(record))
        with self.assertRaisesRegex(AuthorizationError, "integrity check failed"):
            verify_authorization(record_path, target="api.example.com",
                                 scope_file=self.scope)

    def test_evidence_record_tampering_is_detected(self):
        result = self.record()
        record_path = self.vault / result["record_file"]
        import json
        record = json.loads(record_path.read_text())
        record["assets_in_scope"] = ["attacker.example"]
        record_path.write_text(json.dumps(record))
        with self.assertRaisesRegex(AuthorizationError, "integrity check failed"):
            verify_authorization(record_path, target="api.example.com",
                                 scope_file=self.scope)

    def test_attestation_is_required(self):
        with self.assertRaisesRegex(AuthorizationError, "explicit confirmation"):
            self.record(authorization_confirmed=False)

    def test_timezone_is_required(self):
        with self.assertRaisesRegex(AuthorizationError, "timezone"):
            self.record(expires_at="2030-01-01T00:00:00")

    def test_successful_authorization_is_denied_when_audit_write_fails(self):
        result = self.record()
        with patch("cbh.authorization._append_audit", return_value=False):
            with self.assertRaisesRegex(AuthorizationError, "audit log is unavailable"):
                verify_authorization(
                    self.vault / result["record_file"], target="api.example.com",
                    scope_file=self.scope,
                )

    def test_evidence_record_is_removed_when_creation_audit_fails(self):
        with patch("cbh.authorization._append_audit", return_value=False):
            with self.assertRaisesRegex(AuthorizationError, "evidence creation was blocked"):
                self.record()
        self.assertEqual(list(self.vault.glob("*.json")), [])


class PolicyFetchTransportTests(unittest.TestCase):
    def test_policy_fetch_uses_pinned_transport_and_checks_each_redirect(self):
        from cbh.authorization import _fetch_policy_page
        policy_url = "https://hackerone.com/programs/test/policy"
        with patch("cbh.cli.http_get", side_effect=[
            (302, {"Location": "/programs/test/policy-current"}, ""),
            (200, {"Content-Type": "text/html; charset=utf-8"}, "<html>policy</html>"),
        ]) as transport:
            body, final_url = _fetch_policy_page(policy_url)
        self.assertEqual(body, b"<html>policy</html>")
        self.assertEqual(final_url, "https://hackerone.com/programs/test/policy-current")
        self.assertEqual(transport.call_count, 2)
        self.assertTrue(all(call.kwargs["follow_redirects"] is False
                            for call in transport.call_args_list))

    def test_policy_fetch_rejects_external_redirect_before_requesting_it(self):
        from cbh.authorization import _fetch_policy_page
        with patch("cbh.cli.http_get", return_value=(
            302, {"Location": "https://evil.example/collect"}, ""
        )) as transport:
            with self.assertRaisesRegex(AuthorizationError, "supported bounty platform"):
                _fetch_policy_page("https://hackerone.com/programs/test/policy")
        transport.assert_called_once()

    def test_policy_fetch_stops_when_emergency_stop_is_active(self):
        from cbh.authorization import _fetch_policy_page
        with patch("cbh.safety.emergency_stop_active", return_value=True):
            with patch("cbh.cli.http_get") as transport:
                with self.assertRaisesRegex(AuthorizationError, "emergency stop"):
                    _fetch_policy_page("https://hackerone.com/programs/test/policy")
        transport.assert_not_called()


if ( __name__ == "__main__" ):
    unittest.main()
