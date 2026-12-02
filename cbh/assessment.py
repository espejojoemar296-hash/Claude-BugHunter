"""Safe local-only one-tap assessment orchestration.

Performs bounded local inspection, deterministic static checks and offline
synthetic impact summaries. It never makes network requests or executes code.
"""
from __future__ import annotations
import hashlib, json, os, re, threading, time, uuid, zipfile
from pathlib import Path
from xml.etree import ElementTree

_LOCK = threading.RLock()
_STOP = threading.Event()
_JOB = {"status": "idle", "phase": "idle"}
_THREAD = None
_SKIP_DIRS = {".git", ".hg", ".svn", ".venv", "venv", "env", "__pycache__", "node_modules", ".gradle", "build", "dist", "target", ".bughunter-assessments", ".idea", ".pytest_cache"}
_TEXT_EXTS = {".py", ".kt", ".java", ".js", ".jsx", ".ts", ".tsx", ".go", ".rs", ".php", ".rb", ".cs", ".c", ".h", ".cpp", ".swift", ".sh", ".sql", ".yaml", ".yml", ".toml", ".ini", ".cfg", ".conf", ".json", ".xml", ".properties", ".gradle", ".md", ".txt", ".html", ".css"}
_DOC_EXTS = {".pdf", ".docx"}
_MAX_FILES, _MAX_FILE_BYTES, _MAX_TOTAL_BYTES = 5000, 1_500_000, 50_000_000
_MAX_SCAN_SECONDS = 180
_SECRET_PATTERNS = [
    ("private_key", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    ("token_assignment", re.compile(r"(?i)\b(?:api[_-]?key|access[_-]?token|client[_-]?secret|password)\b\s*[:=]\s*['\"]?([A-Za-z0-9_./+=-]{12,})")),
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
]
_RULES = [
    ("dynamic_code_execution", re.compile(r"\b(?:eval|exec)\s*\("), "Review untrusted input reaching dynamic code execution."),
    ("command_execution", re.compile(r"\b(?:subprocess\.(?:run|Popen|call)|os\.system|Runtime\.getRuntime\(\)\.exec)\s*\("), "Review command construction and argument handling."),
    ("sql_string_concatenation", re.compile(r"(?i)(?:execute|rawQuery)\s*\(\s*['\"].*(?:\+|%s|\.format\()"), "Review whether SQL is parameterized."),
    ("weak_tls_verification", re.compile(r"(?i)(?:verify\s*=\s*False|trustAllCerts|ALLOW_ALL_HOSTNAME_VERIFIER)"), "Review disabled TLS certificate or hostname verification."),
    ("debug_mode", re.compile(r"(?i)(?:debug\s*=\s*True|DEBUG\s*=\s*true)"), "Ensure debug mode is disabled in production."),
    ("unsafe_pickle_load", re.compile(r"\b(?:pickle|cPickle)\.(?:load|loads)\s*\("), "Never deserialize untrusted pickle data; use a safe data format."),
    ("unsafe_yaml_load", re.compile(r"\byaml\.load\s*\((?![^)\n]*\bLoader\s*=\s*(?:yaml\.)?SafeLoader)"), "Use yaml.safe_load or SafeLoader for untrusted YAML."),
    ("weak_jwt_verification", re.compile(r"""(?i)jwt\.decode\s*\([^\n]*["']?verify_signature["']?\s*(?:=|:)\s*False"""), "Require JWT signature verification and validate issuer, audience, expiry, and algorithm."),
    ("shell_true_command_execution", re.compile(r"(?i)subprocess\.(?:run|Popen|call)\s*\([^\n)]*\bshell\s*=\s*True"), "Avoid shell=True; use a fixed executable and validated argument array."),
]

def _atomic_json(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    os.replace(tmp, path)
    try: path.chmod(0o600)
    except OSError: pass

def _read_document(path):
    suffix = path.suffix.lower()
    if suffix == ".docx":
        # A small compressed DOCX can expand into a huge XML member. Bound the
        # decompressed member independently of the outer file-size limit.
        max_xml_bytes = 10_000_000
        with zipfile.ZipFile(path) as archive:
            info = archive.getinfo("word/document.xml")
            if info.file_size > max_xml_bytes:
                raise ValueError("DOCX document XML exceeds the extraction limit")
            with archive.open(info, "r") as stream:
                raw = stream.read(max_xml_bytes + 1)
            if len(raw) > max_xml_bytes:
                raise ValueError("DOCX document XML exceeds the extraction limit")
        root = ElementTree.fromstring(raw)
        return "\n".join(node.text or "" for node in root.iter() if node.tag.endswith("}t"))
    if suffix == ".pdf":
        try:
            from pypdf import PdfReader
            return "\n".join((page.extract_text() or "") for page in PdfReader(str(path)).pages[:100])
        except ImportError:
            return "[PDF skipped: install pypdf for local PDF text extraction]"
    return path.read_text(encoding="utf-8", errors="replace")

def _redact(value):
    value = re.sub(r"(?i)(authorization\s*:\s*bearer\s+)[A-Za-z0-9._~+/-]+", r"\1[REDACTED]", value)
    value = re.sub(r"(?i)(password|token|secret|api[_-]?key)(\s*[:=]\s*)['\"]?[^'\"\s,;]{8,}", r"\1\2[REDACTED]", value)
    return value[:1600]

def _key(item):
    raw = "|".join((item["path"], str(item["line"]), item["category"], item["snippet"]))
    return hashlib.sha256(raw.encode()).hexdigest()[:20]

def _triage(item):
    """Rank review effort only; scores never mean exploitability or confirmation."""
    category = item.get("category", "")
    scores = {
        "possible_private_key": 90,
        "possible_aws_access_key": 85,
        "possible_token_assignment": 80,
        "tainted_dynamic_execution": 95,
        "tainted_command_execution": 95,
        "tainted_sql_query": 90,
        "tainted_ssrf_request": 90,
        "unsafe_pickle_load": 90,
        "weak_jwt_verification": 85,
        "unsafe_yaml_load": 80,
        "tainted_template_render": 80,
        "tainted_file_path": 75,
        "shell_true_command_execution": 75,
        "command_execution": 75,
        "dynamic_code_execution": 70,
        "sql_string_concatenation": 65,
        "weak_tls_verification": 45,
        "debug_mode": 20,
    }
    score = scores.get(category, 10)
    item["risk_score"] = score
    item["priority"] = "P1_REVIEW" if score >= 80 else "P2_REVIEW" if score >= 60 else "P3_REVIEW"
    item.setdefault("confidence", "heuristic_only")
    item["triage_note"] = "Review priority only; this pattern is not proof of a vulnerability."
    return item

def _publish(state):
    global _JOB
    with _LOCK:
        _JOB = dict(state)

def _persist(root, state):
    _atomic_json(root / ".bughunter-assessments" / state["id"] / "state.json", state)

def _scan(root, aid):
    """Run a bounded local scan, checkpointing each completed file for safe resume."""
    if not isinstance(aid, str) or not aid or Path(aid).name != aid or aid in (".", ".."):
        raise ValueError("invalid assessment id")
    findings, scanned, skipped, total = [], 0, 0, 0
    deadline = time.monotonic() + _MAX_SCAN_SECONDS
    timed_out = False
    assessment_dir = root / ".bughunter-assessments" / aid
    if assessment_dir.is_symlink():
        raise ValueError("assessment directory must not be a symbolic link")
    assessment_dir.mkdir(parents=True, exist_ok=True)
    evidence = assessment_dir / "evidence"
    evidence.mkdir(parents=True, exist_ok=True)
    checkpoint = assessment_dir / "scan-checkpoint.json"
    processed = set()
    if checkpoint.is_symlink():
        raise ValueError("scan checkpoint must not be a symbolic link")
    if checkpoint.is_file():
        try:
            saved = json.loads(checkpoint.read_text(encoding="utf-8"))
            if isinstance(saved, dict) and saved.get("assessment_id") == aid:
                processed = set(x for x in saved.get("processed", []) if isinstance(x, str))
                findings = [x for x in saved.get("findings", []) if isinstance(x, dict)][:1000]
                scanned = max(0, int(saved.get("files_scanned", 0)))
                skipped = max(0, int(saved.get("files_skipped", 0)))
                total = max(0, int(saved.get("bytes_scanned", 0)))
        except (OSError, ValueError, TypeError):
            raise ValueError("scan checkpoint is unreadable; refusing an unsafe resume")

    def save_checkpoint():
        _atomic_json(checkpoint, {
            "assessment_id": aid,
            "processed": sorted(processed),
            "files_scanned": scanned,
            "files_skipped": skipped,
            "bytes_scanned": total,
            "findings": findings[:1000],
        })

    for current, dirs, files in os.walk(root):
        if _STOP.is_set(): break
        if time.monotonic() >= deadline:
            timed_out = True
            break
        dirs[:] = sorted(d for d in dirs if d not in _SKIP_DIRS and not d.startswith(".")
                         and not (Path(current) / d).is_symlink())
        for name in sorted(files):
            if _STOP.is_set(): break
            if time.monotonic() >= deadline:
                timed_out = True
                break
            path = Path(current) / name
            if path.is_symlink() or (path.suffix.lower() not in (_TEXT_EXTS | _DOC_EXTS)
                    and not path.name.lower().startswith(".env")
                    and path.name.lower() not in ("dockerfile", "makefile")):
                continue
            try:
                rel = path.relative_to(root).as_posix()
            except ValueError:
                continue
            if rel in processed:
                continue
            file_complete = True
            findings_before_file = len(findings)
            try:
                size = path.stat().st_size
                if size > _MAX_FILE_BYTES or total + size > _MAX_TOTAL_BYTES:
                    skipped += 1
                    processed.add(rel)
                    save_checkpoint()
                    continue
                text = _read_document(path)
                total += size
                scanned += 1
                for number, line in enumerate(text.splitlines(), 1):
                    if _STOP.is_set():
                        file_complete = False
                        break
                    if time.monotonic() >= deadline:
                        timed_out = True
                        file_complete = False
                        break
                    for category, pattern, guidance in _RULES:
                        if pattern.search(line):
                            item = {"path": rel, "line": number, "category": category,
                                    "severity": "review", "status": "CANDIDATE_NOT_CONFIRMED",
                                    "snippet": _redact(line.strip()), "guidance": guidance}
                            item["deduplication_key"] = _key(item)
                            findings.append(item)
                    for category, pattern in _SECRET_PATTERNS:
                        if pattern.search(line):
                            item = {"path": rel, "line": number,
                                    "category": "possible_" + category, "severity": "sensitive",
                                    "status": "REDACTED_CANDIDATE",
                                    "snippet": "[POTENTIAL SECRET REDACTED]",
                                    "guidance": "Confirm privately and rotate if exposed; never copy the value into a report."}
                            item["deduplication_key"] = _key(item)
                            findings.append(item)
                    if len(findings) >= 1000: break
                if _STOP.is_set():
                    file_complete = False
                if file_complete and path.suffix.lower() == ".py" and len(findings) < 1000:
                    from cbh.ast_analysis import analyze_python
                    for candidate in analyze_python(text):
                        item = {
                            "path": rel, "line": candidate["line"], "category": candidate["category"],
                            "severity": "review", "status": "CANDIDATE_NOT_CONFIRMED",
                            "snippet": _redact(candidate["snippet"]), "guidance": candidate["guidance"],
                            "trace": candidate["trace"], "confidence": candidate["confidence"],
                        }
                        item["deduplication_key"] = _key(item)
                        findings.append(item)
                        if len(findings) >= 1000: break
            except (OSError, UnicodeError, zipfile.BadZipFile, KeyError, ValueError, ElementTree.ParseError):
                skipped += 1
            if not file_complete:
                del findings[findings_before_file:]
                scanned = max(0, scanned - 1)
                total = max(0, total - size)
                save_checkpoint()
                break
            processed.add(rel)
            save_checkpoint()
            if timed_out or _STOP.is_set() or scanned >= _MAX_FILES or len(findings) >= 1000: break
        if timed_out or scanned >= _MAX_FILES or len(findings) >= 1000: break
    unique = {}
    for item in findings: unique.setdefault(item["deduplication_key"], item)
    findings = [_triage(item) for item in unique.values()]
    findings.sort(key=lambda item: (-item["risk_score"], item["path"], item["line"], item["category"]))
    _atomic_json(evidence / "findings.json", findings)
    save_checkpoint()
    return {"files_scanned": scanned, "files_skipped": skipped, "bytes_scanned": total,
            "time_limit_reached": timed_out, "findings": findings}

def _simulate(findings):
    cats = {x["category"] for x in findings}
    paths = []
    candidates = [
        ({"command_execution", "dynamic_code_execution", "tainted_dynamic_execution", "tainted_command_execution", "shell_true_command_execution"}, "Untrusted input to code or command execution", "Potential execution with application privileges if an attacker-controlled input path exists.", "Reasoning only; no code or payload executed."),
        ({"sql_string_concatenation", "tainted_sql_query"}, "Input to dynamically assembled SQL", "Potential query manipulation if input is attacker-controlled and not parameterized.", "Synthetic scenario only; no database connection or query executed."),
        ({"tainted_ssrf_request"}, "Untrusted input controls an outbound request", "Potential server-side request forgery if destination validation and redirect checks are insufficient.", "Static data-flow candidate only; no network request generated."),
        ({"tainted_file_path"}, "Untrusted input controls a file path", "Potential path traversal or unauthorized file access if canonical path containment is missing.", "Static data-flow candidate only; no file was opened."),
        ({"unsafe_pickle_load", "unsafe_yaml_load"}, "Untrusted data reaches unsafe deserialization", "Potential code execution or object construction if attacker-controlled serialized data is accepted.", "Static source review only; no deserialization performed."),
        ({"weak_tls_verification"}, "TLS peer verification disabled", "Potential interception exposure if used across a production trust boundary.", "Configuration review only; no network traffic generated."),
    ]
    for required, name, impact, validation in candidates:
        if cats & required: paths.append({"name": name, "possible_impact": impact, "validation": validation})
    return {"mode": "offline_synthetic", "network_requests": 0, "executed_target_code": False, "paths": paths}

def _worker(root, state):
    global _JOB
    try:
        state.update(status="running", phase="local_scan")
        _persist(root, state)
        _publish(state)
        result = _scan(root, state["id"])
        state.update(phase="safe_verification")
        _persist(root, state)
        _publish(state)
        from cbh.verification import verify_local_findings
        state["verification_summary"] = verify_local_findings(
            root, result["findings"], stop_event=_STOP
        )
        state["summary"] = {k: v for k, v in result.items() if k != "findings"}
        state["findings"] = result["findings"]
        _publish(state)
        if _STOP.is_set():
            state.update(status="stopped", phase="stopped", stop_reason="Emergency stop requested.")
            _persist(root, state)
            return
        state.update(phase="offline_simulation")
        _persist(root, state)
        _publish(state)
        state["simulation"] = _simulate(result["findings"])
        if _STOP.is_set():
            state.update(status="stopped", phase="stopped", stop_reason="Emergency stop requested.")
            _persist(root, state)
            return
        state.update(phase="report")
        _persist(root, state)
        _publish(state)
        report_dir = root / ".bughunter-assessments" / state["id"]
        priority_counts = {}
        for item in result["findings"]:
            priority_counts[item["priority"]] = priority_counts.get(item["priority"], 0) + 1
        lines = ["# BugHunterAI Local Assessment Draft", "", "> Draft only. Heuristic candidates are not confirmed vulnerabilities.", "> Priority scores rank manual review effort; they do not establish exploitability.", "> Local-only run: no target was contacted and no target code was executed.", "", "## Summary", "", "- Files scanned: " + str(result["files_scanned"]), "- Files skipped: " + str(result["files_skipped"]), "- Time limit reached: " + str(result.get("time_limit_reached", False)), "- Candidate findings: " + str(len(result["findings"])), "- Priority counts: " + json.dumps(priority_counts, sort_keys=True), "- Safe verification: " + json.dumps(state.get("verification_summary", {}), sort_keys=True), "- Network requests: 0", "", "## Findings", ""]
        if not result["findings"]: lines.append("No candidate patterns detected by enabled checks.")
        for item in result["findings"]:
            lines.extend(["### " + item["category"], "", "- Location: " + item["path"] + ":" + str(item["line"]), "- Review priority: " + item["priority"] + " (score " + str(item["risk_score"]) + ")", "- Confidence: " + item.get("confidence", "heuristic_only"), "- Status: " + item["status"], "- Safe verification: " + item.get("verification_status", "UNVERIFIED") + " — " + item.get("verification_note", "not run"), "- Evidence: " + item["snippet"], "- Data-flow trace: " + item.get("trace", "not available"), "- Review: " + item["guidance"], ""])
        lines.extend(["## Offline impact simulation", ""])
        if not state["simulation"]["paths"]: lines.append("No synthetic impact paths generated from these candidates.")
        for item in state["simulation"]["paths"]:
            lines.extend(["### " + item["name"], "", item["possible_impact"], "", item["validation"], ""])
        lines.extend(["## Authorization boundary", "", "No live-target testing was performed. A separate current-policy and exact-scope review is mandatory before any network activity."])
        report = report_dir / "report-draft.md"
        report.write_text("\n".join(lines) + "\n", encoding="utf-8")
        try: report.chmod(0o600)
        except OSError: pass
        state.update(status="completed", phase="completed", report=str(report), finished_at=int(time.time()))
        _persist(root, state)
    except Exception as exc:
        state.update(status="failed", phase="failed", error=(type(exc).__name__ + ": " + str(exc))[:400])
        try: _persist(root, state)
        except Exception: pass
    finally:
        with _LOCK: _JOB = dict(state)

def _safe_state_files(root):
    """Return assessment state files confined to real child directories."""
    base = root / ".bughunter-assessments"
    if base.is_symlink() or not base.is_dir():
        return []
    try:
        base_real = base.resolve(strict=True)
        children = list(base.iterdir())
    except OSError:
        return []
    paths = []
    for directory in children:
        try:
            if directory.is_symlink() or not directory.is_dir():
                continue
            real_directory = directory.resolve(strict=True)
            if real_directory.parent != base_real:
                continue
            path = directory / "state.json"
            if path.is_symlink() or not path.is_file():
                continue
            if path.resolve(strict=True).parent != real_directory:
                continue
            paths.append(path)
        except OSError:
            continue
    return sorted(paths, key=lambda item: item.stat().st_mtime, reverse=True)


def _latest_state(root):
    for path in _safe_state_files(root)[:100]:
        try:
            if path.is_symlink() or not path.is_file():
                continue
            data = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(data, dict) and data.get("id") == path.parent.name:
                return data
        except (OSError, ValueError):
            continue
    return None
def _mark_interrupted(root, state):
    if state.get("status") not in ("queued", "running"):
        return state
    recovered = dict(state)
    recovered.update(
        status="interrupted",
        previous_phase=state.get("phase", "local_scan"),
        phase="interrupted",
        interrupted_at=int(time.time()),
        stop_reason="The Termux/API process ended. Completed local scan files are checkpointed and can be resumed.",
    )
    _persist(root, recovered)
    return recovered


def start(root_path=None, program=None):
    global _JOB, _THREAD
    raw_root = Path(root_path or Path.cwd()).expanduser()
    # Do not follow a caller-supplied symlink when choosing the tree to inspect.
    # The API is loopback-only, but a confused/deceived client must not silently
    # redirect a local assessment into a different filesystem location.
    if raw_root.is_symlink():
        raise ValueError("assessment root must not be a symbolic link")
    root = raw_root.resolve()
    if not root.is_dir():
        raise ValueError("assessment root must be an existing local directory")
    with _LOCK:
        thread_alive = _THREAD is not None and _THREAD.is_alive()
        if _JOB.get("status") in ("running", "queued") and thread_alive:
            return False, dict(_JOB)
        if _JOB.get("status") in ("running", "queued") and not thread_alive:
            previous_root = Path(_JOB.get("root") or root).expanduser().resolve()
            _JOB = _mark_interrupted(previous_root, _JOB)
        previous = _latest_state(root)
        checkpoint_state = None
        if previous and previous.get("status") == "interrupted":
            checkpoint = root / ".bughunter-assessments" / str(previous.get("id", "")) / "scan-checkpoint.json"
            if (not checkpoint.is_symlink() and checkpoint.is_file()
                    and checkpoint.parent.parent.resolve() == (root / ".bughunter-assessments").resolve()):
                checkpoint_state = previous
        _STOP.clear()
        if checkpoint_state is not None:
            state = dict(checkpoint_state)
            state.update(
                status="queued",
                phase="local_scan",
                resumed_at=int(time.time()),
                resume_count=int(state.get("resume_count", 0)) + 1,
                stop_reason="",
                error="",
            )
        else:
            state = {"id": uuid.uuid4().hex, "status": "queued", "phase": "queued",
                     "created_at": int(time.time()), "root": str(root), "mode": "local_only",
                     "program_label": str(program or "")[:120], "policy_gate": "NOT_VERIFIED",
                     "network_testing": "BLOCKED", "report_submission": "MANUAL_ONLY",
                     "stop_reason": ""}
        _JOB = dict(state)
        _persist(root, state)
        _THREAD = threading.Thread(target=_worker, args=(root, state), name="cbh-assessment", daemon=True)
        _THREAD.start()
        return True, dict(state)


def status(root_path=None):
    global _JOB
    with _LOCK:
        thread_alive = _THREAD is not None and _THREAD.is_alive()
        if _JOB.get("status") in ("running", "queued") and thread_alive:
            return dict(_JOB)
        root = Path(root_path or _JOB.get("root") or Path.cwd()).expanduser().resolve()
        latest = _latest_state(root)
        if latest:
            if latest.get("status") in ("running", "queued"):
                latest = _mark_interrupted(root, latest)
            _JOB = dict(latest)
        return dict(_JOB)

def stop():
    global _JOB
    with _LOCK:
        if _JOB.get("status") not in ("running", "queued"): return False, dict(_JOB)
        _STOP.set()
        _JOB = {**_JOB, "stop_requested": True}
        return True, dict(_JOB)

def history(root_path=None, limit=20):
    root = Path(root_path or Path.cwd()).expanduser().resolve()
    output = []
    for path in _safe_state_files(root)[:max(1, min(int(limit), 100))]:
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            output.append({k: data.get(k) for k in ("id", "status", "phase", "created_at", "finished_at", "summary", "verification_summary", "report", "stop_reason", "error")})
        except (OSError, ValueError):
            pass
    return output
