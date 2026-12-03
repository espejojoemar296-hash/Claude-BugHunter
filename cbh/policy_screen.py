"""Conservative, read-only screening of public bounty program policy pages.

This is deterministic text analysis, not an LLM and never an authorization decision.
"""
from __future__ import annotations

import re
from html.parser import HTMLParser
from urllib.parse import urlsplit

from cbh.authorization import _fetch_policy_page, _sha256

MAX_CANDIDATES = 12
MAX_TEXT = 120000

# Phrases are deliberately broad: a hit means a human should review the policy.
FLAGS = {
    "testing_restrictions": (
        "denial of service", "social engineering", "physical attack",
        "automated scanning", "rate limit", "brute force", "credential stuffing",
        "spam", "phishing", "destructive testing", "availability testing",
    ),
    "data_handling": (
        "personal data", "customer data", "sensitive data", "data exfiltration",
        "accessing user data", "privacy", "production data",
    ),
    "disclosure_rules": (
        "coordinated disclosure", "responsible disclosure", "public disclosure",
        "disclosure without", "embargo", "confidentiality",
    ),
    "eligibility_rules": (
        "not eligible", "out of scope", "excluded", "no bounty", "informational",
        "third-party", "third party", "self-xss", "self xss",
    ),
}


class _PolicyText(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.parts = []
        self.hidden = 0

    def handle_starttag(self, tag, attrs):
        if tag.lower() in {"script", "style", "noscript", "svg"}:
            self.hidden += 1
        elif tag.lower() in {"p", "br", "div", "li", "h1", "h2", "h3", "tr"}:
            self.parts.append("\n")

    def handle_endtag(self, tag):
        if tag.lower() in {"script", "style", "noscript", "svg"} and self.hidden:
            self.hidden -= 1
        elif tag.lower() in {"p", "div", "li", "h1", "h2", "h3", "tr"}:
            self.parts.append("\n")

    def handle_data(self, data):
        if not self.hidden and data.strip():
            self.parts.append(data.strip())


def screen_policy(url: str) -> dict:
    """Fetch one official platform page and produce review flags; fail closed."""
    result = {
        "policy_status": "unverified",
        "policy_checked_at": "",
        "policy_url": str(url or "")[:2048],
        "policy_sha256": "",
        "policy_flags": [],
        "policy_summary": "Policy could not be verified. Human review required; do not treat this as permission.",
    }
    try:
        parsed = urlsplit(url if isinstance(url, str) else "")
        if parsed.scheme.lower() != "https" or not parsed.hostname:
            raise ValueError("program URL is not HTTPS")
        raw, final_url = _fetch_policy_page(url)
        parser = _PolicyText()
        parser.feed(raw.decode("utf-8", errors="replace"))
        text = re.sub(r"\\s+", " ", " ".join(parser.parts)).strip()[:MAX_TEXT]
        if len(text) < 80:
            raise ValueError("policy page contained too little readable text")
        lowered = text.casefold()
        flags = []
        for category, phrases in FLAGS.items():
            matches = [phrase for phrase in phrases if phrase in lowered]
            if matches:
                flags.append({"category": category, "matches": matches[:8]})
        from datetime import datetime, timezone
        result.update({
            "policy_status": "fetched_for_review",
            "policy_checked_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "policy_url": final_url,
            "policy_sha256": _sha256(raw),
            "policy_flags": flags,
            "policy_summary": (
                "Policy fetched. " + (str(len(flags)) + " restriction/eligibility categories flagged for human review."
                if flags else "No configured keyword flags found; this does not mean the policy is unrestricted.")
                + " This is text screening, not AI, legal advice, or authorization."
            ),
        })
    except Exception as exc:
        result["policy_summary"] = (
            "Policy unverified (" + type(exc).__name__ + "). Human review required; "
            "no testing permission is inferred."
        )
    return result
