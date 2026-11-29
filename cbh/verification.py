"""Automatic offline verification for local assessment findings."""
from __future__ import annotations

from pathlib import Path
from cbh.ast_analysis import analyze_python

AST_CATEGORIES = {
    "tainted_dynamic_execution", "tainted_command_execution", "tainted_sql_query",
    "tainted_ssrf_request", "tainted_file_path", "unsafe_pickle_load",
    "unsafe_yaml_load", "tainted_template_render", "weak_jwt_verification",
}

_SYNTHETIC_SOURCE = """
from flask import request, render_template_string
import requests, subprocess, pickle, yaml, jwt

def synthetic_fixture(cursor):
    value = request.args.get("value")
    query = f"SELECT * FROM users WHERE name = '{value}'"
    cursor.execute(query)
    url = request.args.get("url")
    requests.get(url)
    command = "ping " + value
    subprocess.run(command, shell=True)
    path = request.args.get("path")
    open(path)
    eval(value)
    pickle.loads(value)
    yaml.load(value)
    render_template_string(value)
    jwt.decode(value, options={"verify_signature": False})
"""


def run_synthetic_fixture_suite() -> dict:
    found = {item["category"] for item in analyze_python(_SYNTHETIC_SOURCE)}
    missing = sorted(AST_CATEGORIES - found)
    return {
        "passed": not missing, "expected": sorted(AST_CATEGORIES),
        "found": sorted(found), "missing": missing,
        "execution": "AST parse only; no code executed", "network_requests": 0,
    }


def verify_local_findings(root, findings, stop_event=None) -> dict:
    base = Path(root).expanduser().resolve()
    suite = run_synthetic_fixture_suite()
    cache = {}
    counts = {}
    for item in findings:
        if stop_event is not None and stop_event.is_set():
            status, method, note = "STOPPED", "none", "Emergency stop requested during local verification."
        else:
            relative = Path(str(item.get("path") or ""))
            status, method, note = "UNVERIFIED", "source_location", "Finding could not be independently reproduced."
            try:
                if relative.is_absolute() or ".." in relative.parts:
                    raise ValueError("unsafe finding path")
                candidate = base / relative
                if candidate.is_symlink():
                    raise ValueError("finding path is a symbolic link")
                resolved = candidate.resolve()
                if base not in resolved.parents or not resolved.is_file():
                    raise ValueError("finding source file is missing or outside the assessment root")
                if resolved.stat().st_size > 1_500_000:
                    raise ValueError("source file exceeds local verification limit")
                if resolved.suffix.lower() != ".py":
                    raise ValueError("non-Python source requires manual verification")
                source = resolved.read_text(encoding="utf-8")
                lines = source.splitlines()
                line = int(item.get("line") or 0)
                if line < 1 or line > len(lines):
                    raise ValueError("finding line no longer exists")
                key = str(resolved)
                if key not in cache:
                    cache[key] = {(hit["category"], hit["line"]) for hit in analyze_python(source)}
                category = str(item.get("category") or "")
                if category in AST_CATEGORIES:
                    method = "python_ast_source_to_sink"
                    if not suite["passed"]:
                        status, note = "UNVERIFIED", "Synthetic detector fixture suite failed."
                    elif (category, line) in cache[key]:
                        status, note = "STATICALLY_REPRODUCED", "AST source-to-sink pattern reproduced; not proof of exploitability."
                    else:
                        status, note = "NOT_REPRODUCED", "Current source no longer reproduces this AST pattern."
                else:
                    status, method = "SOURCE_LINE_PRESENT", "source_location"
                    note = "Source file and line still exist; heuristic pattern is not independently confirmed."
            except (OSError, UnicodeError, ValueError, TypeError) as exc:
                note = str(exc)[:240]
        item["verification_status"] = status
        item["verification_method"] = method
        item["verification_note"] = note
        counts[status] = counts.get(status, 0) + 1
    return {
        "method": "offline_static_and_synthetic", "network_requests": 0,
        "target_code_executed": False, "synthetic_fixture_suite": suite, "counts": counts,
    }
