"""Safe multi-format export for human-reviewed vulnerability report drafts."""
from __future__ import annotations

import html
import io
import json
import re
from typing import Any


_PATTERNS = [
    (re.compile(r"(?i)(authorization\\s*:\\s*bearer\\s+)[A-Za-z0-9._~+/=:-]+"), r"\\1[REDACTED]"),
    (re.compile(r"(?i)((?:password|token|secret|api[_-]?key)\\s*[:=]\\s*['\"]?)[^'\\"\\s,;]{8,}"), r"\\1[REDACTED]"),
    (re.compile(r"AKIA[0-9A-Z]{16}"), "[REDACTED_AWS_KEY]"),
    (re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----.*?-----END (?:RSA |EC |OPENSSH )?PRIVATE KEY-----", re.S), "[REDACTED_PRIVATE_KEY]"),
    (re.compile(r"(?i)\\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\\.[A-Z]{2,}\\b"), "[REDACTED_EMAIL]"),
]


def redact_sensitive_text(value: str) -> tuple[str, int]:
    text = str(value or "")
    count = 0
    for pattern, replacement in _PATTERNS:
        text, changed = pattern.subn(replacement, text)
        count += changed
    return text, count


def _redact_value(value: Any) -> Any:
    if isinstance(value, str):
        return redact_sensitive_text(value)[0]
    if isinstance(value, list):
        return [_redact_value(item) for item in value]
    if isinstance(value, dict):
        return {str(key): _redact_value(item) for key, item in value.items()}
    if value is None or isinstance(value, (bool, int, float)):
        return value
    return redact_sensitive_text(str(value))[0]


def _render_html(markdown: str) -> str:
    escaped = html.escape(markdown, quote=True)
    return (
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">"
        "<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'\">"
        "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">"
        "<title>BugHunterAI Report Draft</title>"
        "<style>body{font-family:system-ui,sans-serif;margin:2rem;line-height:1.5}"
        "pre{white-space:pre-wrap;overflow-wrap:anywhere;background:#f5f5f5;padding:1rem;border-radius:.5rem}"
        "</style></head><body><h1>BugHunterAI — Report Draft</h1>"
        "<p>Draft only. Human review is required before submission.</p>"
        "<pre>" + escaped + "</pre></body></html>"
    )


def _render_pdf(markdown: str) -> bytes:
    try:
        from reportlab.lib.pagesizes import letter
        from reportlab.lib.styles import getSampleStyleSheet
        from reportlab.lib.units import inch
        from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer
        from xml.sax.saxutils import escape
    except ImportError as exc:
        raise RuntimeError("PDF export requires the optional dependency: pip install 'claude-bughunter[pdf]'") from exc

    buffer = io.BytesIO()
    styles = getSampleStyleSheet()
    doc = SimpleDocTemplate(
        buffer, pagesize=letter, rightMargin=0.65 * inch, leftMargin=0.65 * inch,
        topMargin=0.65 * inch, bottomMargin=0.65 * inch,
        title="BugHunterAI Report Draft",
    )
    story = [
        Paragraph("BugHunterAI — Report Draft", styles["Title"]),
        Paragraph("Draft only. Human review is required before submission.", styles["Italic"]),
        Spacer(1, 12),
    ]
    for line in markdown.splitlines():
        stripped = line.strip()
        if not stripped:
            story.append(Spacer(1, 5))
        elif stripped.startswith("### "):
            story.append(Paragraph(escape(stripped[4:]), styles["Heading3"]))
        elif stripped.startswith("## "):
            story.append(Paragraph(escape(stripped[3:]), styles["Heading2"]))
        elif stripped.startswith("# "):
            story.append(Paragraph(escape(stripped[2:]), styles["Heading1"]))
        elif stripped.startswith("- "):
            story.append(Paragraph("• " + escape(stripped[2:]), styles["BodyText"]))
        else:
            story.append(Paragraph(escape(stripped), styles["BodyText"]))
    doc.build(story)
    return buffer.getvalue()


def export_report(
    draft_markdown: str,
    metadata: dict | None = None,
    *,
    platform: str = "",
    reporter: str = "",
    output_format: str = "markdown",
) -> str | bytes:
    """Render a redacted draft as Markdown, safe HTML, JSON, or optional PDF."""
    redacted, redaction_count = redact_sensitive_text(draft_markdown)
    fmt = str(output_format or "markdown").lower()
    if fmt in ("md", "markdown"):
        return redacted
    if fmt == "html":
        return _render_html(redacted)
    if fmt == "json":
        payload = {
            "schema_version": 1,
            "platform": redact_sensitive_text(platform)[0],
            "reporter": redact_sensitive_text(reporter)[0],
            "metadata": _redact_value(metadata or {}),
            "draft_markdown": redacted,
            "redactions_applied": redaction_count,
            "submission_status": "DRAFT",
            "requires_human_review": True,
            "automatic_submission": False,
        }
        return json.dumps(payload, ensure_ascii=False, indent=2)
    if fmt == "pdf":
        return _render_pdf(redacted)
    raise ValueError("unsupported report format; choose markdown, html, json, or pdf")
