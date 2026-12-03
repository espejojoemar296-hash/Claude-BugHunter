import argparse
import io
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

from cbh import cli


class ReconDomainBoundaryTests(unittest.TestCase):
    def setUp(self):
        self.policy_patcher = patch(
            "cbh.authorization._fetch_policy_page",
            return_value=(b"synthetic current policy page", "https://hackerone.com/programs/fixture/policy"),
        )
        self.policy_patcher.start()
        self.addCleanup(self.policy_patcher.stop)

    def make_scope(self, folder, inside, outside=()):
        path = Path(folder) / "scope.md"
        lines = ["## In scope"]
        lines.extend(f"- {rule}" for rule in inside)
        if outside:
            lines.append("## Out of scope")
            lines.extend(f"- {rule}" for rule in outside)
        path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        return str(path)

    def make_authorization(self, scope_file, target):
        from cbh.authorization import create_evidence_record
        root = Path(scope_file).parent
        result = create_evidence_record(
            program_id="synthetic-recon-fixture",
            program_url="https://hackerone.com/programs/fixture",
            policy_url="https://hackerone.com/programs/fixture/policy",
            policy_snapshot="Synthetic policy used only by offline unit tests.",
            scope_file=scope_file, assets_in_scope=(["example.test", "api.example.test"] if target == "example.test" else [target]),
            expires_at=(datetime.now(timezone.utc) + timedelta(days=2)).isoformat(),
            reviewed_by="test", authorization_confirmed=True,
            vault_dir=root / ".bughunter-authorization",
        )
        return str(root / ".bughunter-authorization" / result["record_file"])

    def test_only_authorized_hosts_reach_dns_and_http(self):
        with tempfile.TemporaryDirectory() as scratch:
            scope_file = self.make_scope(
                scratch,
                ["example.test"],
                ["www.example.test"],
            )
            args = argparse.Namespace(
                target="Example.TEST.", out=str(Path(scratch) / "out"),
                scope_file=scope_file, authorization_file=self.make_authorization(scope_file, "example.test"), proxy=None, burp=False,
            )
            with patch.object(cli, "configure_proxy_from_args"), redirect_stdout(io.StringIO()):
                with patch.multiple(
                    cli,
                    recon_subdomains_via_crtsh=lambda _target: {
                        "www.example.test", "api.example.test",
                        "example.test.unrelated.test", "unrelated.test",
                    },
                    recon_subdomains_via_subfinder=lambda _target: {
                        "API.Example.Test.", "notexample.test",
                        "invalid name.example.test",
                    },
                ):
                    with patch.object(cli, "recon_resolve", return_value=["93.184.216.34"]) as resolve:
                        with patch.object(cli, "recon_http_probe", return_value=None) as probe:
                            self.assertEqual(cli.cmd_recon(args), 0)

            expected = {"example.test", "api.example.test"}
            self.assertEqual({c.args[0] for c in resolve.call_args_list}, expected)
            self.assertEqual({c.args[0] for c in probe.call_args_list}, expected)
            output = Path(args.out) / "example.test" / "subdomains.txt"
            self.assertEqual(set(output.read_text().splitlines()), expected)

    def test_exact_asset_rule_does_not_authorize_parent_or_siblings(self):
        with tempfile.TemporaryDirectory() as scratch:
            scope_file = self.make_scope(scratch, ["re:^api\\.example\\.test$"])
            args = argparse.Namespace(
                target="api.example.test", out=str(Path(scratch) / "out"),
                scope_file=scope_file, authorization_file=self.make_authorization(scope_file, "api.example.test"), proxy=None, burp=False,
            )
            with patch.object(cli, "configure_proxy_from_args"), redirect_stdout(io.StringIO()):
                with patch.object(
                    cli, "recon_subdomains_via_crtsh",
                    return_value={"api.example.test", "www.example.test"},
                ), patch.object(cli, "recon_subdomains_via_subfinder", return_value=set()):
                    with patch.object(cli, "recon_resolve", return_value=["93.184.216.35"]) as resolve:
                        with patch.object(cli, "recon_http_probe", return_value=None) as probe:
                            self.assertEqual(cli.cmd_recon(args), 0)

            self.assertEqual([c.args[0] for c in resolve.call_args_list], ["api.example.test"])
            self.assertEqual([c.args[0] for c in probe.call_args_list], ["api.example.test"])

    def test_missing_scope_stops_before_passive_lookup_and_output(self):
        with tempfile.TemporaryDirectory() as scratch:
            args = argparse.Namespace(
                target="example.test", out=str(Path(scratch) / "out"),
                scope_file=str(Path(scratch) / "missing.md"),
                proxy=None, burp=False,
            )
            with patch.object(cli, "recon_subdomains_via_crtsh") as lookup:
                with redirect_stderr(io.StringIO()):
                    self.assertEqual(cli.cmd_recon(args), 1)
            lookup.assert_not_called()
            self.assertFalse(Path(args.out).exists())

    def test_out_of_scope_root_stops_before_passive_lookup_and_output(self):
        with tempfile.TemporaryDirectory() as scratch:
            scope_file = self.make_scope(scratch, ["example.test"])
            args = argparse.Namespace(
                target="outside.test", out=str(Path(scratch) / "out"),
                scope_file=scope_file, proxy=None, burp=False,
            )
            with patch.object(cli, "configure_proxy_from_args"):
                with patch.object(cli, "recon_subdomains_via_crtsh") as crtsh:
                    with patch.object(cli, "recon_subdomains_via_subfinder") as subfinder:
                        with patch.object(cli, "recon_resolve") as resolve:
                            with patch.object(cli, "recon_http_probe") as probe:
                                with redirect_stderr(io.StringIO()):
                                    self.assertEqual(cli.cmd_recon(args), 1)

            crtsh.assert_not_called()
            subfinder.assert_not_called()
            resolve.assert_not_called()
            probe.assert_not_called()
            self.assertFalse(Path(args.out).exists())

    def test_url_and_path_targets_stop_before_passive_lookup(self):
        with tempfile.TemporaryDirectory() as scratch:
            scope_file = self.make_scope(scratch, ["example.test"])
            for target in ("https://example.test/", "example.test/path", "example.test:443"):
                with self.subTest(target=target):
                    args = argparse.Namespace(
                        target=target, out=str(Path(scratch) / "out"),
                        scope_file=scope_file, proxy=None, burp=False,
                    )
                    with patch.object(cli, "recon_subdomains_via_crtsh") as lookup:
                        with redirect_stderr(io.StringIO()):
                            self.assertEqual(cli.cmd_recon(args), 1)
                    lookup.assert_not_called()
                    self.assertFalse(Path(args.out).exists())


    def test_missing_authorization_stops_before_passive_lookup_and_output(self):
        with tempfile.TemporaryDirectory() as scratch:
            scope_file = self.make_scope(scratch, ["example.test"])
            args = argparse.Namespace(
                target="example.test", out=str(Path(scratch) / "out"),
                scope_file=scope_file, proxy=None, burp=False,
            )
            with patch("cbh.safety.emergency_stop_active", return_value=False):
                with patch.object(cli, "recon_subdomains_via_crtsh") as lookup:
                    with patch.object(cli, "recon_subdomains_via_subfinder") as subfinder:
                        with patch.object(cli, "recon_resolve") as resolve:
                            with patch.object(cli, "recon_http_probe") as probe:
                                with redirect_stderr(io.StringIO()):
                                    self.assertEqual(cli.cmd_recon(args), 1)

            lookup.assert_not_called()
            subfinder.assert_not_called()
            resolve.assert_not_called()
            probe.assert_not_called()
            self.assertFalse(Path(args.out).exists())

    def test_out_of_scope_root_is_rejected_before_policy_revalidation(self):
        with tempfile.TemporaryDirectory() as scratch:
            scope_file = self.make_scope(scratch, ["example.test"])
            args = argparse.Namespace(
                target="outside.test", out=str(Path(scratch) / "out"),
                scope_file=scope_file, authorization_file="unused.json",
                proxy=None, burp=False,
            )
            with patch("cbh.safety.emergency_stop_active", return_value=False):
                with patch("cbh.authorization.verify_authorization") as verify:
                    with redirect_stderr(io.StringIO()):
                        self.assertEqual(cli.cmd_recon(args), 1)
            verify.assert_not_called()
            self.assertFalse(Path(args.out).exists())

    def test_symlinked_scope_file_is_rejected(self):
        with tempfile.TemporaryDirectory() as scratch:
            real_scope = self.make_scope(scratch, ["example.test"])
            link = Path(scratch) / "linked-scope.md"
            link.symlink_to(real_scope)
            args = argparse.Namespace(
                target="example.test", out=str(Path(scratch) / "out"),
                scope_file=str(link), authorization_file="unused.json",
                proxy=None, burp=False,
            )
            with patch("cbh.safety.emergency_stop_active", return_value=False):
                with patch("cbh.authorization.verify_authorization") as verify:
                    with redirect_stderr(io.StringIO()):
                        self.assertEqual(cli.cmd_recon(args), 1)
            verify.assert_not_called()
            self.assertFalse(Path(args.out).exists())

    def test_emergency_stop_blocks_recon_before_passive_lookup(self):
        with tempfile.TemporaryDirectory() as scratch:
            scope_file = self.make_scope(scratch, ["example.test"])
            args = argparse.Namespace(
                target="example.test", out=str(Path(scratch) / "out"),
                scope_file=scope_file, proxy=None, burp=False,
            )
            with patch("cbh.safety.emergency_stop_active", return_value=True):
                with patch.object(cli, "recon_subdomains_via_crtsh") as lookup:
                    with redirect_stderr(io.StringIO()):
                        self.assertEqual(cli.cmd_recon(args), 1)

            lookup.assert_not_called()
            self.assertFalse(Path(args.out).exists())


    def test_dns_resolution_filter_rejects_private_and_local_addresses(self):
        from cbh.cli import _filter_public_addresses
        for address in ("127.0.0.1", "10.0.0.8", "172.16.0.1", "192.168.1.2",
                        "169.254.1.1", "::1", "fc00::1", "fe80::1"):
            with self.subTest(address=address):
                self.assertEqual(_filter_public_addresses([address]), [])

    def test_dns_resolution_filter_rejects_mixed_public_and_private_answers(self):
        from cbh.cli import _filter_public_addresses
        self.assertEqual(
            _filter_public_addresses(["93.184.216.34", "127.0.0.1"]), []
        )

    def test_dns_resolution_filter_keeps_only_all_public_answers(self):
        from cbh.cli import _filter_public_addresses
        self.assertEqual(
            _filter_public_addresses(["93.184.216.34", "93.184.216.34"]),
            ["93.184.216.34"],
        )
        self.assertEqual(_filter_public_addresses(["not-an-ip"]), [])


if __name__ == "__main__":
    unittest.main()
