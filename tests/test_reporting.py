import json
import unittest

from cbh.reporting import export_report, redact_sensitive_text


class ReportExportTests(unittest.TestCase):
    def test_redacts_secrets_and_email(self):
        value = "Authorization: Bearer abcdefghijklmnop\napi_key=supersecretvalue\ncontact user@example.com"
        redacted, count = redact_sensitive_text(value)
        self.assertGreaterEqual(count, 3)
        self.assertNotIn("abcdefghijklmnop", redacted)
        self.assertNotIn("supersecretvalue", redacted)
        self.assertNotIn("user@example.com", redacted)

    def test_html_escapes_untrusted_markup_and_disables_scripts(self):
        result = export_report("# Finding\n<script>alert(1)</script>", output_format="html")
        self.assertIn("&lt;script&gt;", result)
        self.assertNotIn("<script>", result)
        self.assertIn("default-src 'none'", result)
        self.assertIn("Human review is required", result)

    def test_json_is_draft_only_and_redacted(self):
        result = json.loads(export_report(
            "token: verysecretvalue", {"evidence": "contact user@example.com"},
            platform="h1", reporter="tester", output_format="json",
        ))
        self.assertTrue(result["requires_human_review"])
        self.assertFalse(result["automatic_submission"])
        self.assertEqual(result["submission_status"], "DRAFT")
        self.assertNotIn("verysecretvalue", result["draft_markdown"])
        self.assertNotIn("user@example.com", result["metadata"]["evidence"])

    def test_pdf_is_optional_and_generates_valid_header_when_installed(self):
        try:
            import reportlab  # noqa: F401
        except ImportError:
            with self.assertRaisesRegex(RuntimeError, "optional dependency"):
                export_report("# Report", output_format="pdf")
        else:
            result = export_report("# Report", output_format="pdf")
            self.assertTrue(result.startswith(b"%PDF-"))


if __name__ == "__main__":
    unittest.main()
