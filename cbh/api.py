"""Loopback-only JSON API for the native BugHunter AI Android companion."""
from __future__ import annotations

import hmac
import json
import os
import sys
import re
import secrets
import stat
import subprocess
import threading
import tempfile
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse, parse_qs, urlsplit

from cbh import automation
from cbh import assessment
from cbh import workflow

_JOB_LOCK = threading.Lock()
_JOB = {"status": "idle"}
_DISCOVERY_LOCK = threading.Lock()
_DISCOVERY_JOB = {"status": "idle"}


def _start_discovery():
    global _DISCOVERY_JOB
    from cbh.safety import emergency_stop_active
    if emergency_stop_active():
        raise ValueError("global emergency stop is active; network discovery is blocked")
    with _DISCOVERY_LOCK:
        if _DISCOVERY_JOB.get("status") == "running":
            return False

        _DISCOVERY_JOB = {"status": "running"}

    def worker():
        global _DISCOVERY_JOB
        try:
            from cbh.hunt import discover
            results, warnings = discover(refresh=True, limit=1000)
            added = automation.record_opportunities(results)
            with _DISCOVERY_LOCK:
                _DISCOVERY_JOB = {
                    "status": "completed", "checked": len(results),
                    "added": added, "warnings": warnings[:20],
                }
        except Exception as exc:
            with _DISCOVERY_LOCK:
                _DISCOVERY_JOB = {"status": "failed", "error": str(exc)[:500]}

    thread = threading.Thread(target=worker, name="cbh-discovery", daemon=True)
    thread.start()
    return True


def _approve_target(target, scope_file, authorization_file, name=""):
    """Create an approved-target config only after the local scope engine accepts it."""
    if not isinstance(target, str) or not target.strip() or len(target) > 2048:
        raise ValueError("target must be a non-empty host or URL")
    if not isinstance(scope_file, str) or not scope_file.strip() or len(scope_file) > 512:
        raise ValueError("scope_file must be a repository-relative Markdown path")
    relative = Path(scope_file)
    if relative.is_absolute() or ".." in relative.parts or relative.suffix.lower() != ".md":
        raise ValueError("scope_file must be a safe relative .md path inside the repository")

    target_value = target.strip()
    parsed_target = urlsplit(target_value if "://" in target_value else "https://" + target_value)
    try:
        parsed_target.port
    except ValueError:
        raise ValueError("target URL has an invalid port")
    if (parsed_target.scheme.lower() not in ("http", "https") or not parsed_target.hostname
            or parsed_target.username or parsed_target.password):
        raise ValueError("target must be a valid HTTP(S) host or URL")

    root = Path.cwd().resolve()
    scope_candidate = root / relative
    if scope_candidate.is_symlink():
        raise ValueError("scope file must not be a symbolic link")
    scope_path = scope_candidate.resolve()
    if root not in scope_path.parents or not scope_path.is_file():
        raise ValueError("reviewed scope file was not found inside the repository")

    engine_dir = Path(__file__).resolve().parent.parent / "engine"
    import sys
    if str(engine_dir) not in sys.path:
        sys.path.insert(0, str(engine_dir))
    from scope import _scope_from_md

    scope = _scope_from_md(str(scope_path))
    reason = scope.reject_reason(target.strip())
    if reason:
        raise ValueError("target rejected by scope: " + reason)

    if not isinstance(authorization_file, str) or not authorization_file.strip() or len(authorization_file) > 512:
        raise ValueError("authorization_file is required; scope.md alone is not authorization")
    auth_relative = Path(authorization_file)
    if auth_relative.is_absolute() or ".." in auth_relative.parts:
        raise ValueError("authorization_file must be a safe repository-relative path")
    auth_path = root / auth_relative
    if auth_path.is_symlink() or not auth_path.is_file() or root not in auth_path.resolve().parents:
        raise ValueError("authorization evidence was not found inside the repository")
    from cbh.authorization import verify_authorization
    verify_authorization(auth_path, target=target.strip(), scope_file=scope_path)

    approved_root = root / "targets" / "approved"
    approved_root.mkdir(parents=True, exist_ok=True)
    if approved_root.is_symlink() or root not in approved_root.resolve().parents:
        raise ValueError("approved-target directory is not a safe repository path")
    slug = re.sub(r"[^a-z0-9]+", "-", target.lower()).strip("-")[:48] or "target"
    filename = slug + ".json"
    suffix = 2
    while (approved_root / filename).exists():
        filename = slug + "-" + str(suffix) + ".json"
        suffix += 1
    config = {
        "name": (str(name).strip()[:120] if isinstance(name, str) and name.strip() else target.strip()),
        "target": target.strip(),
        "scope_file": os.path.relpath(scope_path, approved_root),
        "authorization_file": os.path.relpath(auth_path.resolve(), approved_root),
    }
    path = approved_root / filename
    with path.open("x", encoding="utf-8") as stream:
        json.dump(config, stream, ensure_ascii=False, indent=2)
        stream.write("\n")
    try:
        path.chmod(0o600)
    except OSError:
        pass
    return {"file": filename, "target": config["target"], "scope_file": config["scope_file"]}


def _start_engagement(config_name):
    global _JOB
    if not isinstance(config_name, str) or not config_name or Path(config_name).name != config_name or not config_name.endswith(".json"):
        raise ValueError("config must be the filename of an approved .json file")
    approved_root = (Path.cwd() / "targets" / "approved").resolve()
    config_path = (approved_root / config_name).resolve()
    if config_path.parent != approved_root or not config_path.is_file():
        raise ValueError("approved target config was not found")
    with _JOB_LOCK:
        if _JOB.get("status") == "running":
            return False
        _JOB = {"status": "running", "config": config_name}

    def worker():
        global _JOB
        try:
            from cbh.engagement import run_approved_engagement
            # Keep new engagement reports inside the app-visible workspace so
            # the Android Workspace screen can preview and export them.
            workspace_root = Path.cwd().resolve()
            reports_root = workspace_root / "reports"
            if reports_root.is_symlink():
                raise ValueError("workspace reports directory must not be a symbolic link")
            reports_root.mkdir(parents=True, exist_ok=True)
            engagement_root = reports_root / "engagements"
            if engagement_root.is_symlink():
                raise ValueError("engagement reports directory must not be a symbolic link")
            engagement_root.mkdir(mode=0o700, exist_ok=True)
            if engagement_root.resolve().parent != reports_root.resolve():
                raise ValueError("engagement reports directory escaped the workspace")
            result = run_approved_engagement(config_path, base=engagement_root)
            with _JOB_LOCK:
                _JOB = {"status": "completed", "config": config_name, "result": result}
        except Exception as exc:
            with _JOB_LOCK:
                _JOB = {"status": "failed", "config": config_name, "error": str(exc)[:500]}

    thread = threading.Thread(target=worker, name="cbh-engagement", daemon=True)
    thread.start()
    return True


def token_path() -> Path:
    return Path(os.environ.get(
        "CBH_API_TOKEN_FILE",
        str(Path.home() / ".config/claude-bughunter/api-token"),
    )).expanduser()


def load_or_create_token() -> str:
    override = os.environ.get("CBH_API_TOKEN")
    if override:
        token = override.strip()
        if not token:
            raise ValueError("CBH_API_TOKEN must not be empty")
        return token
    path = token_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.parent.is_symlink():
        raise OSError("API token directory must not be a symbolic link")
    try:
        path.parent.chmod(0o700)
    except OSError:
        pass

    nofollow = getattr(os, "O_NOFOLLOW", 0)
    for _ in range(3):
        try:
            fd = os.open(path, os.O_RDONLY | nofollow)
        except FileNotFoundError:
            token = secrets.token_urlsafe(32)
            try:
                fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | nofollow, 0o600)
            except FileExistsError:
                continue
            with os.fdopen(fd, "w", encoding="utf-8") as stream:
                stream.write(token + "\n")
                stream.flush()
                os.fsync(stream.fileno())
            return token

        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode):
                raise OSError("API token path must be a regular file")
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "r", encoding="utf-8") as stream:
                fd = -1
                token = stream.read().strip()
            if not token:
                raise OSError("API token file is empty; remove it and restart the API")
            return token
        finally:
            if fd >= 0:
                os.close(fd)
    raise OSError("could not safely create or read the API token file")



def _install_termux_boot():
    """Install the fixed API supervisor as a Termux:Boot startup entry."""
    repo_root = Path(__file__).resolve().parent.parent
    source = repo_root / "scripts" / "termux-boot" / "50-bughunter-api"
    if source.is_symlink() or not source.is_file():
        raise ValueError("BugHunterAI Termux boot entry is missing or unsafe")
    termux_dir = Path.home() / ".termux"
    boot_dir = termux_dir / "boot"
    if termux_dir.is_symlink() or boot_dir.is_symlink():
        raise ValueError("Termux boot directories must not be symbolic links")
    boot_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    try:
        boot_dir.chmod(0o700)
        source.chmod(0o700)
    except OSError:
        pass
    destination = boot_dir / "50-bughunter-api"
    if destination.is_symlink():
        if destination.resolve() == source.resolve():
            return {"installed": True, "already_installed": True, "path": str(destination)}
        raise ValueError("an unexpected Termux boot entry already exists; refusing to replace it")
    if destination.exists():
        raise ValueError("a non-symlink Termux boot entry already exists; refusing to replace it")
    os.symlink(str(source), str(destination))
    return {"installed": True, "already_installed": False, "path": str(destination)}


def _import_selected_program_scope(platform, handle):
    """Import a selected public bounty program into the repository's scope.md."""
    from cbh import scope_import as si

    if not isinstance(platform, str) or not isinstance(handle, str):
        raise ValueError("platform and handle are required")
    platform = platform.strip().lower()
    handle = handle.strip()
    if not platform or not handle or len(platform) > 32 or len(handle) > 180:
        raise ValueError("invalid platform or program handle")

    parsed_platform, parsed_handle = si.parse_ref(platform + ":" + handle)
    data, source_path = si.load_platform(parsed_platform, refresh=True)
    record = si.find_program(parsed_platform, data, parsed_handle)
    program = si.program_from_record(parsed_platform, record)
    program.source = "bounty-targets-data"

    root = Path.cwd().resolve()
    scope_path = root / "scope.md"
    if scope_path.is_symlink():
        raise ValueError("scope.md is a symbolic link; refusing to overwrite it")
    if scope_path.exists() and not scope_path.is_file():
        raise ValueError("scope.md exists but is not a regular file")

    if scope_path.exists():
        existing = scope_path.read_text(encoding="utf-8")
        rendered = si.merge(existing, program)
        action = "updated"
    else:
        rendered = si.render(program)
        action = "created"

    fd, temporary = tempfile.mkstemp(prefix=".scope.md.", suffix=".tmp", dir=str(root))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            stream.write(rendered)
            stream.flush()
            os.fsync(stream.fileno())
        os.chmod(temporary, 0o600)
        os.replace(temporary, scope_path)
    finally:
        try:
            if os.path.exists(temporary):
                os.unlink(temporary)
        except OSError:
            pass

    summary = program.summary()
    return {
        "selected": True,
        "program": program.name or program.handle,
        "platform": parsed_platform,
        "handle": program.handle,
        "scope_file": "scope.md",
        "action": action,
        "source": str(source_path),
        "submission_state": record.get("submission_state"),
        "summary": summary,
        "preview": rendered[:5000],
        # Imported scope candidates are not authorization attestations.
        "assets_in_scope_candidates": [
            entry.raw for entry in program.entries
            if entry.side == "in" and entry.status == "rule"
        ],
        "assets_out_of_scope_candidates": [
            entry.raw for entry in program.entries
            if entry.side == "out" and entry.status == "rule"
        ],
    }


def _workspace_snapshot():
    root = Path.cwd().resolve()

    def files_in(folder):
        base = root / folder
        result = []
        if not base.is_dir():
            return result
        for path in sorted(base.rglob("*")):
            try:
                if not path.is_file() or path.is_symlink():
                    continue
                resolved = path.resolve()
                if root not in resolved.parents:
                    continue
                result.append({
                    "path": resolved.relative_to(root).as_posix(),
                    "name": path.name,
                    "size": path.stat().st_size,
                })
                if len(result) >= 100:
                    break
            except OSError:
                continue
        return result

    scope_path = root / "scope.md"
    scope_is_symlink = scope_path.is_symlink()
    scope_exists = scope_path.is_file() and not scope_is_symlink
    scope = {"exists": scope_exists, "path": "scope.md", "preview": ""}
    if scope_is_symlink:
        scope["preview"] = "[scope file is a symbolic link]"
    elif scope_exists:
        try:
            scope["preview"] = scope_path.read_text(encoding="utf-8")[:5000]
        except (OSError, UnicodeError):
            scope["preview"] = "[scope file could not be read]"

    approved = []
    approved_dir = root / "targets" / "approved"
    try:
        approved_real = approved_dir.resolve() if approved_dir.is_dir() and not approved_dir.is_symlink() else None
        approved_safe = approved_real is not None and root in approved_real.parents
    except OSError:
        approved_real, approved_safe = None, False
    if approved_safe:
        for path in sorted(approved_real.glob("*.json"))[:100]:
            try:
                if path.is_symlink() or not path.is_file() or path.resolve().parent != approved_real:
                    continue
                item = json.loads(path.read_text(encoding="utf-8"))
                if isinstance(item, dict):
                    scope_value = str(item.get("scope_file") or "")
                    scope_preview = ""
                    scope_path = None
                    if scope_value:
                        scope_candidate = path.parent / scope_value
                        if not scope_candidate.is_symlink():
                            scope_path = scope_candidate.resolve()
                        if scope_path and (root == scope_path or root in scope_path.parents):
                            try:
                                if scope_path.is_file():
                                    scope_preview = scope_path.read_text(encoding="utf-8")[:3000]
                            except (OSError, UnicodeError):
                                scope_preview = "[scope file could not be read]"
                    authorization_value = str(item.get("authorization_file") or "")
                    authorization_status = "missing"
                    if authorization_value and scope_path and root in scope_path.parents:
                        try:
                            authorization_candidate = path.parent / authorization_value
                            if authorization_candidate.is_symlink():
                                raise ValueError("authorization evidence is a symbolic link")
                            authorization_path = authorization_candidate.resolve()
                            if root not in authorization_path.parents or not authorization_path.is_file():
                                raise ValueError("authorization evidence is missing or outside the repository")
                            from cbh.authorization import verify_authorization
                            verify_authorization(
                                authorization_path, target=str(item.get("target") or ""),
                                scope_file=scope_path, audit=False, check_live_policy=False,
                            )
                            authorization_status = "evidence_valid"
                        except Exception as exc:
                            authorization_status = "blocked: " + str(exc)[:160]
                    approved.append({
                        "file": path.name,
                        "target": str(item.get("target") or ""),
                        "scope_file": scope_value,
                        "scope_preview": scope_preview,
                        "authorization_file": authorization_value,
                        "authorization_status": authorization_status,
                    })
            except (OSError, UnicodeError, json.JSONDecodeError):
                approved.append({"file": path.name, "target": "", "scope_file": ""})

    # Include local assessment report drafts in the same list used by the
    # Android Reports screen. Resolve and bound paths before exposing them.
    assessment_reports = []
    assessment_root = root / ".bughunter-assessments"
    if assessment_root.is_dir() and not assessment_root.is_symlink():
        for path in sorted(assessment_root.glob("*/report-draft.md"))[-100:]:
            try:
                if path.is_symlink() or path.parent.is_symlink() or not path.is_file():
                    continue
                resolved = path.resolve()
                if root not in resolved.parents or resolved.parent.parent != assessment_root.resolve():
                    continue
                assessment_reports.append({
                    "path": resolved.relative_to(root).as_posix(),
                    "name": path.name,
                    "size": path.stat().st_size,
                })
            except OSError:
                continue

    engagement_reports = []
    engagement_root = Path.home() / ".bughunter-engagements"
    if engagement_root.is_dir():
        engagement_files = list(engagement_root.glob("*/report.md")) + list(
            engagement_root.glob("*/submission-drafts/*.md")
        )
        for path in sorted(engagement_files)[-100:]:
            try:
                if path.is_file() and not path.is_symlink():
                    engagement_reports.append({"path": str(path), "name": path.name, "size": path.stat().st_size})
            except OSError:
                continue

    try:
        from cbh.telegram import load_config
        telegram_configured = bool(load_config())
    except Exception:
        telegram_configured = False

    # Read-only integration of the existing parent-level source audit.
    audit_path = root.parent / "audits" / "cli" / "source-scan-v4.0-report.json"
    audit_candidates = []
    audit_summary = {
        "available": False, "path": "audits/cli/source-scan-v4.0-report.json",
        "scanner": "", "version": "", "created_at": "",
        "files_scanned": 0, "finding_count": 0, "limitations": [],
    }
    try:
        if audit_path.is_file() and not audit_path.is_symlink():
            data = json.loads(audit_path.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                audit_summary.update({
                    "available": True,
                    "scanner": str(data.get("scanner") or "")[:160],
                    "version": str(data.get("version") or "")[:40],
                    "created_at": str(data.get("created_at") or "")[:80],
                    "files_scanned": max(0, int(data.get("files_scanned") or 0)),
                    "finding_count": max(0, int(data.get("finding_count") or 0)),
                    "limitations": [str(x)[:400] for x in data.get("limitations", [])[:12]]
                        if isinstance(data.get("limitations"), list) else [],
                })
                raw_findings = data.get("findings", [])
                if isinstance(raw_findings, list):
                    for finding in raw_findings[:100]:
                        if not isinstance(finding, dict):
                            continue
                        audit_candidates.append({
                            "file": str(finding.get("file") or "")[:300],
                            "line": max(0, int(finding.get("line") or 0)),
                            "category": str(finding.get("category") or "")[:100],
                            "risk_score": max(0, int(finding.get("risk_score") or 0)),
                            "priority": str(finding.get("priority") or "")[:40],
                            "confidence": str(finding.get("confidence") or "")[:40],
                            "function": str(finding.get("function") or "")[:160],
                            "trace": str(finding.get("local_source_to_sink_trace") or "")[:1200],
                            "review_guidance": str(finding.get("review_guidance") or "")[:1200],
                        })
    except (OSError, UnicodeError, json.JSONDecodeError, TypeError, ValueError):
        pass

    verification_counts = {}
    verification_root = root.parent / "verification" / "cli-v1" / "finding_workspaces"
    if verification_root.is_dir() and not verification_root.is_symlink():
        for finding_path in sorted(verification_root.glob("finding-*/finding.json"))[:5000]:
            try:
                if finding_path.is_symlink() or not finding_path.is_file():
                    continue
                item = json.loads(finding_path.read_text(encoding="utf-8"))
                if isinstance(item, dict):
                    state = str(item.get("verification_status") or "UNKNOWN")[:40]
                    verification_counts[state] = verification_counts.get(state, 0) + 1
            except (OSError, UnicodeError, json.JSONDecodeError):
                verification_counts["INVALID"] = verification_counts.get("INVALID", 0) + 1

    return {
        "findings": files_in("findings"),
        "audit_summary": audit_summary,
        "audit_candidates": audit_candidates,
        "verification_status_counts": verification_counts,
        "evidence": files_in("evidence"),
        "reports": files_in("reports") + files_in("drafts") + assessment_reports + engagement_reports,
        "scope": scope,
        "approved_targets": approved,
        "telegram_configured": telegram_configured,
    }



def _workspace_backup_bytes():
    """Create a bounded, redacted backup of user-authored workspace artifacts only."""
    import hashlib
    import io
    import zipfile

    root = Path.cwd().resolve()
    allowed = ("findings", "evidence", "reports", "drafts", ".bughunter-assessments", ".bughunter-engagements")
    output = io.BytesIO()
    manifest = {"schema_version": 1, "created_at": int(time.time()), "files": []}
    total = 0
    with zipfile.ZipFile(output, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for folder in allowed:
            base = root / folder
            if not base.is_dir() or base.is_symlink():
                continue
            for current, dirs, files in os.walk(base, followlinks=False):
                dirs[:] = [name for name in dirs if not (Path(current) / name).is_symlink()]
                for name in files:
                    path = Path(current) / name
                    if path.is_symlink() or not path.is_file():
                        continue
                    try:
                        raw_size = path.stat().st_size
                        if raw_size > 1_500_000 or total + raw_size > 20_000_000:
                            continue
                        text_value = path.read_text(encoding="utf-8")
                        from cbh.reporting import redact_sensitive_text
                        safe_text, redactions = redact_sensitive_text(text_value)
                        data = safe_text.encode("utf-8")
                        if total + len(data) > 20_000_000:
                            continue
                        relative = path.relative_to(root).as_posix()
                        archive.writestr(relative, data)
                        manifest["files"].append({
                            "path": relative,
                            "sha256": hashlib.sha256(data).hexdigest(),
                            "size": len(data),
                            "redactions": redactions,
                        })
                        total += len(data)
                        if len(manifest["files"]) >= 2000:
                            break
                    except (OSError, UnicodeError):
                        continue
                if len(manifest["files"]) >= 2000:
                    break
            if len(manifest["files"]) >= 2000:
                break
        archive.writestr("BUGHUNTER_BACKUP_MANIFEST.json",
                         json.dumps(manifest, ensure_ascii=False, indent=2).encode("utf-8"))
    return output.getvalue()


def _restore_workspace_backup(payload):
    """Validate a backup completely, then restore without overwriting existing files."""
    import hashlib
    import io
    import stat
    import zipfile

    if not isinstance(payload, (bytes, bytearray)) or not payload or len(payload) > 20_000_000:
        raise ValueError("backup archive must be between 1 byte and 20 MB")
    allowed = {"findings", "evidence", "reports", "drafts", ".bughunter-assessments", ".bughunter-engagements"}
    root = Path.cwd().resolve()
    staged = {}
    total = 0
    try:
        with zipfile.ZipFile(io.BytesIO(payload), "r") as archive:
            members = archive.infolist()
            if len(members) > 2001:
                raise ValueError("backup contains too many entries")
            manifest_members = [m for m in members if m.filename == "BUGHUNTER_BACKUP_MANIFEST.json"]
            if len(manifest_members) != 1:
                raise ValueError("backup must contain exactly one manifest")
            for member in members:
                name = member.filename
                mode = (member.external_attr >> 16) & 0xFFFF
                if stat.S_ISLNK(mode):
                    raise ValueError("symbolic links are not allowed in backups")
                if name == "BUGHUNTER_BACKUP_MANIFEST.json":
                    continue
                relative = Path(name)
                if (relative.is_absolute() or not relative.parts or ".." in relative.parts
                        or relative.parts[0] not in allowed or member.is_dir()):
                    raise ValueError("backup contains a disallowed path")
                if name in staged or member.file_size > 1_500_000:
                    raise ValueError("backup contains a duplicate or oversized file")
                total += member.file_size
                if total > 20_000_000:
                    raise ValueError("backup expands beyond the 20 MB limit")
                staged[name] = archive.read(member)
            manifest_member = manifest_members[0]
            if manifest_member.file_size > 2_000_000:
                raise ValueError("backup manifest exceeds the 2 MB limit")
            with archive.open(manifest_member, "r") as stream:
                manifest_raw = stream.read(2_000_001)
            if len(manifest_raw) > 2_000_000 or len(manifest_raw) != manifest_member.file_size:
                raise ValueError("backup manifest exceeds its declared size limit")
        manifest = json.loads(manifest_raw.decode("utf-8"))
        declared = manifest.get("files") if isinstance(manifest, dict) else None
        if not isinstance(declared, list) or len(declared) != len(staged):
            raise ValueError("backup manifest does not match its contents")
        for item in declared:
            if not isinstance(item, dict):
                raise ValueError("invalid backup manifest entry")
            name = item.get("path")
            data = staged.get(name)
            if data is None or item.get("size") != len(data):
                raise ValueError("backup file size or path does not match its manifest")
            if item.get("sha256") != hashlib.sha256(data).hexdigest():
                raise ValueError("backup integrity check failed")
        # Preflight every destination before writing any file, avoiding partial restores
        # caused by an already-present symbolic link in a later archive member.
        for name in staged:
            current = root
            parts = Path(name).parts
            for index, part in enumerate(parts):
                current = current / part
                if current.is_symlink():
                    raise ValueError("workspace contains a symbolic link at a restore path")
                if index < len(parts) - 1 and current.exists() and not current.is_dir():
                    raise ValueError("workspace restore parent is not a directory")
        restored, skipped = [], []
        for name, data in staged.items():
            relative = Path(name)
            destination = root / relative
            destination.parent.mkdir(parents=True, exist_ok=True)
            if destination.exists():
                skipped.append(name)
                continue
            flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
            try:
                fd = os.open(destination, flags, 0o600)
            except FileExistsError:
                skipped.append(name)
                continue
            with os.fdopen(fd, "wb") as stream:
                stream.write(data)
                stream.flush()
                os.fsync(stream.fileno())
            restored.append(name)
        return {"restored": restored, "skipped_existing": skipped,
                "restored_count": len(restored), "skipped_count": len(skipped)}
    except (zipfile.BadZipFile, KeyError, UnicodeError, json.JSONDecodeError) as exc:
        raise ValueError("backup archive is invalid or corrupted") from exc


def _read_workspace_file(relative_path):
    """Read a bounded, redacted artifact from explicitly allowed workspace folders."""
    if not isinstance(relative_path, str) or not relative_path or len(relative_path) > 512:
        raise ValueError("path must be a non-empty relative workspace path")
    relative = Path(relative_path)
    if relative.is_absolute() or ".." in relative.parts:
        raise ValueError("path must remain inside an allowed workspace folder")
    allowed = {"findings", "evidence", "reports", "drafts", ".bughunter-assessments"}
    if not relative.parts or relative.parts[0] not in allowed:
        raise ValueError("only findings, evidence, reports, drafts, and assessment artifacts can be opened")
    root = Path.cwd().resolve()
    candidate = root / relative
    current = root
    for part in relative.parts:
        current = current / part
        if current.is_symlink():
            raise ValueError("symbolic links are not allowed")
    resolved = candidate.resolve()
    if root not in resolved.parents or not resolved.is_file():
        raise ValueError("workspace file was not found")
    if resolved.stat().st_size > 256 * 1024:
        raise ValueError("file exceeds the 256 KiB preview limit")
    try:
        content = resolved.read_text(encoding="utf-8")
    except UnicodeError:
        raise ValueError("only UTF-8 text artifacts can be previewed")
    from cbh.reporting import redact_sensitive_text
    redacted, count = redact_sensitive_text(content)
    return {"path": relative.as_posix(), "content": redacted, "redactions": count,
            "size": resolved.stat().st_size}


def _export_workspace_report(relative_path, output_format):
    """Export a bounded local Markdown report as a redacted review-only artifact."""
    if not isinstance(relative_path, str) or not relative_path or len(relative_path) > 512:
        raise ValueError("path must be a non-empty relative report path")
    relative = Path(relative_path)
    if relative.is_absolute() or ".." in relative.parts or not relative.parts:
        raise ValueError("report path must remain inside reports/ or drafts/")
    is_assessment_draft = (
        len(relative.parts) == 3
        and relative.parts[0] == ".bughunter-assessments"
        and relative.parts[2] == "report-draft.md"
    )
    if (
        relative.suffix.lower() not in {".md", ".txt"}
        or (relative.parts[0] not in {"reports", "drafts"} and not is_assessment_draft)
    ):
        raise ValueError("only report drafts in reports/, drafts/, or local assessment report-draft.md files can be exported")
    root = Path.cwd().resolve()
    candidate = root / relative
    current = root
    for part in relative.parts:
        current = current / part
        if current.is_symlink():
            raise ValueError("symbolic links are not allowed")
    resolved = candidate.resolve()
    if root not in resolved.parents or not resolved.is_file():
        raise ValueError("report file was not found inside the workspace")
    if resolved.stat().st_size > 256 * 1024:
        raise ValueError("report exceeds the 256 KiB export limit")
    try:
        markdown = resolved.read_text(encoding="utf-8")
    except UnicodeError as exc:
        raise ValueError("report must be UTF-8 text") from exc
    from cbh.reporting import export_report
    rendered = export_report(markdown, output_format=output_format)
    if isinstance(rendered, str):
        rendered = rendered.encode("utf-8")
    content_types = {
        "markdown": "text/markdown; charset=utf-8",
        "md": "text/markdown; charset=utf-8",
        "html": "text/html; charset=utf-8",
        "json": "application/json; charset=utf-8",
        "pdf": "application/pdf",
    }
    fmt = str(output_format or "markdown").lower()
    extension = "md" if fmt in {"md", "markdown"} else fmt
    safe_stem = re.sub(r"[^A-Za-z0-9._-]+", "-", resolved.stem).strip(".-_")[:64] or "report"
    return bytes(rendered), content_types[fmt], safe_stem + "." + extension


def _opportunity_details(rows):
    """Attach published scope metadata from the local bounty-targets-data cache."""
    from cbh import scope_import as si

    wanted = {(str(row.get("platform") or ""), str(row.get("handle") or "")) for row in rows}
    by_platform = {}
    cache_by_platform = {}
    for platform, handle in wanted:
        if platform not in by_platform:
            cache_warnings = []
            try:
                records, cache_path = si.load_platform(
                    platform, refresh=False, log=cache_warnings.append
                )
                by_platform[platform] = {
                    str(si._record_handle(platform, rec) or ""): rec
                    for rec in records
                }
                age_seconds = max(0, int(time.time() - os.path.getmtime(cache_path)))
                cache_by_platform[platform] = {
                    "status": "stale_fallback" if cache_warnings else "available",
                    "age_seconds": age_seconds,
                    "warning": cache_warnings[0][:300] if cache_warnings else "",
                }
            except Exception:
                by_platform[platform] = {}
                cache_by_platform[platform] = {
                    "status": "unavailable", "age_seconds": None,
                    "warning": "scope cache unavailable; refresh failed",
                }

    result = []
    for row in rows:
        item = dict(row)
        try:
            item["policy_flags"] = json.loads(item.get("policy_flags") or "[]")
            if not isinstance(item["policy_flags"], list):
                item["policy_flags"] = []
        except (TypeError, ValueError):
            item["policy_flags"] = []
        platform, handle = str(item.get("platform") or ""), str(item.get("handle") or "")
        rec = by_platform.get(platform, {}).get(handle)
        details = {
            "in_scope": [], "out_of_scope": [], "needs_review": [],
            "other_assets": [], "conduct": [],
            "scope_source": "public program dataset; verify on the platform before testing",
            "scope_cache": cache_by_platform.get(platform, {
                "status": "unavailable", "age_seconds": None,
                "warning": "scope cache unavailable",
            }),
        }
        if details["scope_cache"]["status"] == "stale_fallback":
            details["scope_source"] = (
                "STALE PUBLIC DATASET CACHE — verify the current program policy on the platform; "
                "do not treat this as authorization"
            )
        if rec:
            try:
                program = si.program_from_record(platform, rec)
                for entry in program.entries[:500]:
                    asset = {
                        "asset": str(entry.raw)[:200],
                        "type": str(entry.asset_type)[:80],
                        "status": str(entry.status)[:40],
                        "bounty_eligible": entry.bounty,
                        "severity": str(entry.severity)[:80],
                        "instruction": str(entry.instruction)[:200],
                        "notes": str(entry.reason)[:200],
                        "rules": [str(rule)[:200] for rule in entry.rules[:20]],
                    }
                    if entry.side == "out":
                        details["out_of_scope"].append(asset)
                    elif entry.status == "rule":
                        details["in_scope"].append(asset)
                    elif entry.status == "other":
                        details["other_assets"].append(asset)
                    else:
                        details["needs_review"].append(asset)
                details["conduct"] = [str(x)[:300] for x in program.conduct[:50]]
            except Exception as exc:
                details["scope_source"] = "scope details unavailable: " + type(exc).__name__
        else:
            if details["scope_cache"]["status"] != "stale_fallback":
                details["scope_source"] = "scope data is not present in the local cache; refresh program data inside BugHunterAI. Do not test until current scope is available."
        item["details"] = details
        result.append(item)
    return result

def _authorization_policy_preview(policy_url):
    """Fetch the current program page and, when linked, its dedicated policy page."""
    from html.parser import HTMLParser
    from urllib.parse import urljoin, urlsplit
    from cbh.authorization import _fetch_policy_page, _sha256, ALLOWED_POLICY_DOMAINS

    if not isinstance(policy_url, str) or not policy_url.strip() or len(policy_url) > 2048:
        raise ValueError("policy_url must be a supported HTTPS program policy URL")

    class TextExtractor(HTMLParser):
        def __init__(self):
            super().__init__(convert_charrefs=True)
            self.parts = []
            self.links = []
            self.active_link = None
            self.hidden = 0

        def handle_starttag(self, tag, attrs):
            tag = tag.lower()
            attrs = dict(attrs)
            if tag in {"script", "style", "noscript", "svg"}:
                self.hidden += 1
            elif tag == "a" and attrs.get("href"):
                self.active_link = {"href": attrs["href"], "text": ""}
            elif tag in {"p", "br", "div", "li", "h1", "h2", "h3", "tr"}:
                self.parts.append("\n")

        def handle_endtag(self, tag):
            tag = tag.lower()
            if tag in {"script", "style", "noscript", "svg"} and self.hidden:
                self.hidden -= 1
            elif tag == "a" and self.active_link is not None:
                self.links.append(self.active_link)
                self.active_link = None
            elif tag in {"p", "div", "li", "h1", "h2", "h3", "tr"}:
                self.parts.append("\n")

        def handle_data(self, data):
            if not self.hidden and data.strip():
                value = data.strip()
                self.parts.append(value)
                if self.active_link is not None:
                    self.active_link["text"] += " " + value

        def text(self):
            value = " ".join(self.parts)
            value = re.sub(r"[ \t]+", " ", value)
            return re.sub(r" *\n *", "\n", value).strip()

    start_url = policy_url.strip()
    raw, final_url = _fetch_policy_page(start_url)
    extractor = TextExtractor()
    extractor.feed(raw.decode("utf-8", errors="replace"))

    # A program listing is not necessarily its policy page. Follow only links
    # explicitly labelled or routed as policy/rules/scope, and only on the
    # same approved platform host. Bound attempts to avoid crawling.
    source_host = (urlsplit(final_url).hostname or "").lower()
    candidates = []
    for link in extractor.links:
        label = (link["text"] + " " + link["href"]).lower()
        if not any(word in label for word in ("policy", "rules", "scope", "security")):
            continue
        candidate = urljoin(final_url, link["href"])
        parsed = urlsplit(candidate)
        host = (parsed.hostname or "").lower()
        if parsed.scheme != "https" or host != source_host:
            continue
        if not any(host == domain or host.endswith("." + domain) for domain in ALLOWED_POLICY_DOMAINS):
            continue
        if candidate not in candidates:
            candidates.append(candidate)
        if len(candidates) >= 12:
            break

    chosen_raw, chosen_url, chosen_text = raw, final_url, extractor.text()
    for candidate in candidates:
        try:
            candidate_raw, candidate_url = _fetch_policy_page(candidate)
            candidate_parser = TextExtractor()
            candidate_parser.feed(candidate_raw.decode("utf-8", errors="replace"))
            candidate_text = candidate_parser.text()
            if len(candidate_text) >= 80:
                chosen_raw, chosen_url, chosen_text = candidate_raw, candidate_url, candidate_text
                break
        except (ValueError, OSError, RuntimeError):
            continue

    if len(chosen_text) < 80:
        raise ValueError("program page did not expose readable policy text or a linked policy page; open the official policy in a browser and provide its exact URL")
    if len(chosen_text) > 120000:
        chosen_text = chosen_text[:120000] + "\n[Preview truncated at 120,000 characters]"
    return {
        "fetched": True,
        "policy_url": chosen_url,
        "policy_snapshot": chosen_text,
        "sha256": _sha256(chosen_raw),
        "bytes": len(chosen_raw),
        "message": "Current policy page fetched for review. Confirm current scope, exclusions, and rules yourself before recording authorization.",
    }

def make_handler(token: str):
    class Handler(BaseHTTPRequestHandler):
        server_version = "CBHLocalAPI/1"

        def _send(self, status: int, payload):
            body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)

        def _authorized(self) -> bool:
            supplied = self.headers.get("Authorization", "")
            if not hmac.compare_digest(supplied, "Bearer " + token):
                self._send(401, {"error": "unauthorized"})
                return False
            return True

        def do_GET(self):
            if not self._authorized():
                return
            route = urlparse(self.path).path
            if route == "/reports/export":
                try:
                    query = parse_qs(urlparse(self.path).query, keep_blank_values=True)
                    report_path = query.get("path", [""])[0]
                    output_format = query.get("format", ["markdown"])[0]
                    payload, content_type, filename = _export_workspace_report(report_path, output_format)
                    self.send_response(200)
                    self.send_header("Content-Type", content_type)
                    self.send_header("Content-Disposition", 'attachment; filename="' + filename + '"')
                    self.send_header("Content-Length", str(len(payload)))
                    self.send_header("Cache-Control", "no-store")
                    self.end_headers()
                    self.wfile.write(payload)
                except (ValueError, OSError, RuntimeError) as exc:
                    self._send(400, {"error": str(exc)[:240]})
                return
            if route == "/workspace/backup":
                try:
                    payload = _workspace_backup_bytes()
                    self.send_response(200)
                    self.send_header("Content-Type", "application/zip")
                    self.send_header("Content-Disposition", 'attachment; filename="BugHunterAI-backup.zip"')
                    self.send_header("Content-Length", str(len(payload)))
                    self.send_header("Cache-Control", "no-store")
                    self.end_headers()
                    self.wfile.write(payload)
                except (OSError, ValueError) as exc:
                    self._send(500, {"error": str(exc)[:240]})
                return
            if route == "/health":
                self._send(200, {"ok": True, "service": "claude-bughunter", "api": 1})
            elif route == "/emergency/status":
                from cbh.safety import emergency_stop_status
                self._send(200, emergency_stop_status())
            elif route == "/opportunities":
                query = parse_qs(urlparse(self.path).query)
                try:
                    limit = max(1, min(int(query.get("limit", ["50"])[0]), 200))
                except (TypeError, ValueError):
                    limit = 50
                rows = automation.list_opportunities(limit=limit)
                self._send(200, {"opportunities": _opportunity_details(rows)})
            elif route == "/opportunities/status":
                with _DISCOVERY_LOCK:
                    self._send(200, dict(_DISCOVERY_JOB))
            elif route == "/ledger":
                self._send(200, {
                    "summary": automation.ledger_summary(),
                    "transactions": automation.list_transactions(limit=100),
                })
            elif route == "/workspace":
                self._send(200, _workspace_snapshot())
            elif route == "/engagement/status":
                with _JOB_LOCK:
                    self._send(200, dict(_JOB))
            elif route == "/assessment/status":
                self._send(200, assessment.status())
            elif route == "/workflow/status":
                self._send(200, workflow.status())
            elif route == "/assessment/history":
                self._send(200, {"assessments": assessment.history()})
            else:
                self._send(404, {"error": "not_found"})

        def do_POST(self):
            if not self._authorized():
                return
            route = urlparse(self.path).path

            if route == "/system/boot/install":
                try:
                    length = int(self.headers.get("Content-Length", "0"))
                    if length < 0 or length > 1024:
                        raise ValueError("invalid request size")
                    if length:
                        self.rfile.read(length)
                    self._send(200, _install_termux_boot())
                except (ValueError, OSError) as exc:
                    self._send(400, {"error": str(exc)[:200]})
                return
            if route == "/program/select":
                try:
                    length = int(self.headers.get("Content-Length", "0"))
                    if length < 1 or length > 2048:
                        raise ValueError("invalid request size")
                    data = json.loads(self.rfile.read(length).decode("utf-8"))
                    if not isinstance(data, dict):
                        raise ValueError("JSON body must be an object")
                    result = _import_selected_program_scope(data.get("platform"), data.get("handle"))
                    self._send(200, result)
                except (ValueError, LookupError, RuntimeError, TypeError, UnicodeError, json.JSONDecodeError, OSError) as exc:
                    self._send(400, {"error": str(exc)[:300]})
                return
            if route == "/emergency/stop":
                try:
                    length = int(self.headers.get("Content-Length", "0"))
                    if length < 0 or length > 2048:
                        raise ValueError("invalid request size")
                    data = json.loads(self.rfile.read(length).decode("utf-8")) if length else {}
                    if not isinstance(data, dict):
                        raise ValueError("JSON body must be an object")
                    from cbh.safety import engage_emergency_stop
                    state = engage_emergency_stop(str(data.get("reason") or "operator requested emergency stop"))
                    self._send(200, {"stop_requested": True, **state})
                except (ValueError, TypeError, UnicodeError, json.JSONDecodeError, OSError) as exc:
                    self._send(400, {"error": str(exc)[:200]})
                return
            if route == "/emergency/reset":
                try:
                    length = int(self.headers.get("Content-Length", "0"))
                    if length < 0 or length > 1024:
                        raise ValueError("invalid request size")
                    if length:
                        self.rfile.read(length)
                    from cbh.safety import clear_emergency_stop
                    self._send(200, clear_emergency_stop())
                except (ValueError, OSError) as exc:
                    self._send(400, {"error": str(exc)[:200]})
                return
            if route == "/workspace/restore":
                try:
                    length = int(self.headers.get("Content-Length", "0"))
                    if length < 1 or length > 20_000_000:
                        raise ValueError("backup upload must be between 1 byte and 20 MB")
                    payload = self.rfile.read(length)
                    if len(payload) != length:
                        raise ValueError("backup upload was incomplete")
                    result = _restore_workspace_backup(payload)
                    self._send(200, result)
                except (ValueError, TypeError, OSError) as exc:
                    self._send(400, {"error": str(exc)[:240]})
                return
            if route == "/finding/triage":
                try:
                    length = int(self.headers.get("Content-Length", "0"))
                    if length < 1 or length > 2048:
                        raise ValueError("invalid request size")
                    data = json.loads(self.rfile.read(length).decode("utf-8"))
                    if not isinstance(data, dict):
                        raise ValueError("JSON body must be an object")
                    relative_path = data.get("path")
                    if not isinstance(relative_path, str) or not relative_path or len(relative_path) > 512:
                        raise ValueError("path must be a non-empty relative Markdown path")
                    relative = Path(relative_path)
                    if relative.is_absolute() or ".." in relative.parts or relative.suffix.lower() != ".md":
                        raise ValueError("triage accepts only safe relative Markdown files")
                    if not relative.parts or relative.parts[0] not in {"findings", ".bughunter-assessments"}:
                        raise ValueError("triage accepts Markdown files in findings/ or .bughunter-assessments/")
                    root = Path.cwd().resolve()
                    candidate = root / relative
                    current = root
                    for part in relative.parts:
                        current = current / part
                        if current.is_symlink():
                            raise ValueError("symbolic links are not allowed")
                    resolved = candidate.resolve()
                    if root not in resolved.parents or not resolved.is_file():
                        raise ValueError("finding file was not found inside the workspace")
                    if resolved.stat().st_size > 256 * 1024:
                        raise ValueError("finding exceeds the 256 KiB triage limit")
                    completed = subprocess.run(
                        [sys.executable, "-m", "cbh.cli", "triage", str(resolved)],
                        capture_output=True, text=True, timeout=15, check=False,
                    )
                    exit_code = completed.returncode
                    rendered = re.sub(r"\x1b\[[0-9;]*m", "", completed.stdout + completed.stderr)
                    verdict = "PASS" if exit_code == 0 else "DOWNGRADE" if exit_code == 1 else "KILL"
                    self._send(200, {
                        "path": relative.as_posix(), "exit_code": exit_code,
                        "verdict": verdict, "output": rendered[:12000],
                    })
                except (ValueError, TypeError, UnicodeError, json.JSONDecodeError, OSError) as exc:
                    self._send(400, {"error": str(exc)[:240]})
                return
            if route == "/reports/draft":
                try:
                    length = int(self.headers.get("Content-Length", "0"))
                    if length < 1 or length > 2048:
                        raise ValueError("invalid request size")
                    data = json.loads(self.rfile.read(length).decode("utf-8"))
                    if not isinstance(data, dict):
                        raise ValueError("JSON body must be an object")
                    relative_path = data.get("path")
                    platform = data.get("platform", "hackerone")
                    allowed_platforms = {"hackerone", "bugcrowd", "intigriti", "immunefi"}
                    if platform not in allowed_platforms:
                        raise ValueError("unsupported report platform")
                    if not isinstance(relative_path, str) or not relative_path or len(relative_path) > 512:
                        raise ValueError("path must be a non-empty relative Markdown path")
                    relative = Path(relative_path)
                    if relative.is_absolute() or ".." in relative.parts or relative.suffix.lower() != ".md":
                        raise ValueError("report drafting accepts only safe relative Markdown files")
                    if not relative.parts or relative.parts[0] not in {"findings", ".bughunter-assessments"}:
                        raise ValueError("report drafting accepts findings/ or .bughunter-assessments/ files")
                    root = Path.cwd().resolve()
                    candidate = root / relative
                    current = root
                    for part in relative.parts:
                        current = current / part
                        if current.is_symlink():
                            raise ValueError("symbolic links are not allowed")
                    resolved = candidate.resolve()
                    if root not in resolved.parents or not resolved.is_file():
                        raise ValueError("finding file was not found inside the workspace")
                    if resolved.stat().st_size > 256 * 1024:
                        raise ValueError("finding exceeds the 256 KiB report limit")
                    reports_dir = root / "reports"
                    if reports_dir.is_symlink():
                        raise ValueError("reports directory must not be a symbolic link")
                    safe_stem = re.sub(r"[^A-Za-z0-9_-]+", "_", resolved.stem).strip("_")[:48] or "finding"
                    filename = f"{safe_stem}_{platform}_{int(time.time())}.md"
                    output_relative = Path("reports") / filename
                    output_path = reports_dir / filename
                    if output_path.exists() or output_path.is_symlink():
                        raise ValueError("report destination already exists; retry in a moment")
                    triage = subprocess.run(
                        [sys.executable, "-m", "cbh.cli", "triage", str(resolved)],
                        cwd=str(root), capture_output=True, text=True,
                        timeout=15, check=False,
                    )
                    triage_output = re.sub(r"\x1b\[[0-9;]*m", "", triage.stdout + triage.stderr).strip()
                    if triage.returncode != 0:
                        verdict_match = re.search(r"VERDICT:\s*(PASS|DOWNGRADE|KILL)", triage_output)
                        verdict = verdict_match.group(1) if verdict_match else "UNKNOWN"
                        self._send(409, {
                            "error": "report drafting blocked by the 7-question triage gate",
                            "verdict": verdict, "triage_output": triage_output[:4000],
                            "message": "Address the triage findings and rerun triage. No report draft was created.",
                        })
                        return
                    reports_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
                    completed = subprocess.run(
                        [sys.executable, "-m", "cbh.cli", "report", str(resolved),
                         "--platform", platform, "--format", "markdown",
                         "--out", output_relative.as_posix()],
                        cwd=str(root), capture_output=True, text=True,
                        timeout=30, check=False,
                    )
                    if completed.returncode != 0 or not output_path.is_file() or output_path.is_symlink():
                        detail = re.sub(r"\x1b\[[0-9;]*m", "", completed.stdout + completed.stderr)
                        raise ValueError((detail.strip() or "report generation failed")[:220])
                    self._send(201, {
                        "path": output_relative.as_posix(), "platform": platform,
                        "size": output_path.stat().st_size,
                        "message": "Draft created. Human review and program-policy checks are required; nothing was submitted.",
                    })
                except subprocess.TimeoutExpired:
                    self._send(408, {"error": "report generation timed out"})
                except (ValueError, TypeError, UnicodeError, json.JSONDecodeError, OSError) as exc:
                    self._send(400, {"error": str(exc)[:240]})
                return
            if route == "/workspace/file":
                try:
                    length = int(self.headers.get("Content-Length", "0"))
                    if length < 1 or length > 2048:
                        raise ValueError("invalid request size")
                    data = json.loads(self.rfile.read(length).decode("utf-8"))
                    if not isinstance(data, dict):
                        raise ValueError("JSON body must be an object")
                    self._send(200, _read_workspace_file(data.get("path")))
                except (ValueError, TypeError, UnicodeError, json.JSONDecodeError, OSError) as exc:
                    self._send(400, {"error": str(exc)[:240]})
                return
            if route == "/workflow/start":
                try:
                    length = int(self.headers.get("Content-Length", "0"))
                    if length < 1 or length > 4096:
                        raise ValueError("invalid request size")
                    data = json.loads(self.rfile.read(length).decode("utf-8"))
                    if not isinstance(data, dict):
                        raise ValueError("JSON body must be an object")
                    started, state = workflow.start(data.get("root"), data.get("program"))
                    if not started:
                        self._send(409, {"error": "a complete workflow is already running", "workflow": state})
                    else:
                        self._send(202, {"started": True, "workflow": state})
                except (ValueError, TypeError, UnicodeError, json.JSONDecodeError, OSError) as exc:
                    self._send(400, {"error": str(exc)[:240]})
                return
            if route == "/workflow/stop":
                try:
                    length = int(self.headers.get("Content-Length", "0"))
                    if length < 0 or length > 1024:
                        raise ValueError("invalid request size")
                    if length:
                        self.rfile.read(length)
                    self._send(200, {"stop_requested": True, "workflow": workflow.stop()})
                except (ValueError, TypeError, OSError) as exc:
                    self._send(400, {"error": str(exc)[:200]})
                return
            if route == "/assessment/start":
                try:
                    length = int(self.headers.get("Content-Length", "0"))
                    if length < 1 or length > 4096:
                        raise ValueError("invalid request size")
                    data = json.loads(self.rfile.read(length).decode("utf-8"))
                    if not isinstance(data, dict):
                        raise ValueError("JSON body must be an object")
                    if data.get("mode", "local_only") != "local_only":
                        raise ValueError("only local_only assessments are enabled; live testing is blocked")
                    started, state = assessment.start(data.get("root"), data.get("program"))
                    if not started:
                        self._send(409, {"error": "an assessment is already running", "assessment": state})
                    else:
                        self._send(202, {"started": True, "assessment": state})
                except (ValueError, TypeError, UnicodeError, json.JSONDecodeError, OSError) as exc:
                    self._send(400, {"error": str(exc)[:240]})
                return
            if route == "/assessment/stop":
                try:
                    length = int(self.headers.get("Content-Length", "0"))
                    if length < 0 or length > 1024:
                        raise ValueError("invalid request size")
                    if length:
                        self.rfile.read(length)
                    stopped, state = assessment.stop()
                    self._send(200, {"stop_requested": stopped, "assessment": state})
                except (ValueError, TypeError) as exc:
                    self._send(400, {"error": str(exc)[:200]})
                return
            if route == "/opportunities/refresh":
                try:
                    length = int(self.headers.get("Content-Length", "0"))
                    if length < 0 or length > 1024:
                        raise ValueError("invalid request size")
                    if length:
                        self.rfile.read(length)
                    started = _start_discovery()
                    if not started:
                        self._send(409, {"error": "opportunity discovery is already running"})
                    else:
                        self._send(202, {"started": True})
                except (ValueError, TypeError) as exc:
                    self._send(400, {"error": str(exc)[:200]})
                return
            if route == "/authorization/preview":
                try:
                    length = int(self.headers.get("Content-Length", "0"))
                    if length < 1 or length > 4096:
                        raise ValueError("invalid request size")
                    data = json.loads(self.rfile.read(length).decode("utf-8"))
                    if not isinstance(data, dict):
                        raise ValueError("JSON body must be an object")
                    result = _authorization_policy_preview(data.get("policy_url"))
                    self._send(200, result)
                except (ValueError, TypeError, UnicodeError, json.JSONDecodeError, OSError, RuntimeError) as exc:
                    self._send(400, {"error": str(exc)[:240]})
                return
            if route == "/authorization/record":
                try:
                    length = int(self.headers.get("Content-Length", "0"))
                    if length < 1 or length > 3 * 1024 * 1024:
                        raise ValueError("invalid request size")
                    data = json.loads(self.rfile.read(length).decode("utf-8"))
                    if not isinstance(data, dict):
                        raise ValueError("JSON body must be an object")
                    from cbh.authorization import create_evidence_record
                    scope_value = data.get("scope_file")
                    if not isinstance(scope_value, str) or not scope_value.strip():
                        raise ValueError("scope_file is required")
                    scope_relative = Path(scope_value)
                    if scope_relative.is_absolute() or ".." in scope_relative.parts:
                        raise ValueError("scope_file must be repository-relative")
                    scope_candidate = Path.cwd() / scope_relative
                    if scope_candidate.is_symlink():
                        raise ValueError("scope_file must not be a symbolic link")
                    scope_path = scope_candidate.resolve()
                    if Path.cwd().resolve() not in scope_path.parents:
                        raise ValueError("scope_file must remain inside the repository")
                    result = create_evidence_record(
                        program_id=data.get("program_id"),
                        program_url=data.get("program_url"),
                        policy_url=data.get("policy_url"),
                        policy_snapshot=data.get("policy_snapshot"),
                        scope_file=scope_path,
                        assets_in_scope=data.get("assets_in_scope"),
                        assets_out_of_scope=data.get("assets_out_of_scope", []),
                        expires_at=data.get("expires_at"),
                        reviewed_by=data.get("reviewed_by"),
                        authorization_confirmed=data.get("authorization_confirmed"),
                        vault_dir=Path.cwd() / ".bughunter-authorization",
                    )
                    self._send(201, {"created": True, **result,
                                     "authorization_file": ".bughunter-authorization/" + result["record_file"]})
                except (ValueError, TypeError, UnicodeError, json.JSONDecodeError, OSError) as exc:
                    self._send(400, {"error": str(exc)[:240]})
                return
            if route == "/targets/approve":
                try:
                    length = int(self.headers.get("Content-Length", "0"))
                    if length < 1 or length > 8192:
                        raise ValueError("invalid request size")
                    data = json.loads(self.rfile.read(length).decode("utf-8"))
                    if not isinstance(data, dict):
                        raise ValueError("JSON body must be an object")
                    result = _approve_target(
                        data.get("target"), data.get("scope_file"),
                        data.get("authorization_file"), data.get("name", "")
                    )
                    self._send(201, {"created": True, **result})
                except (ValueError, TypeError, UnicodeError, json.JSONDecodeError, OSError) as exc:
                    self._send(400, {"error": str(exc)[:240]})
                return
            if route == "/engagement/run":
                try:
                    length = int(self.headers.get("Content-Length", "0"))
                    if length < 1 or length > 8192:
                        raise ValueError("invalid request size")
                    data = json.loads(self.rfile.read(length).decode("utf-8"))
                    if not isinstance(data, dict):
                        raise ValueError("JSON body must be an object")
                    started = _start_engagement(data.get("config"))
                    if not started:
                        self._send(409, {"error": "an engagement is already running"})
                    else:
                        self._send(202, {"started": True, "config": data.get("config")})
                except (ValueError, TypeError, UnicodeError, json.JSONDecodeError) as exc:
                    self._send(400, {"error": str(exc)[:200]})
                return
            if route != "/ledger":
                self._send(404, {"error": "not_found"})
                return
            try:
                length = int(self.headers.get("Content-Length", "0"))
                if length < 1 or length > 65536:
                    raise ValueError("invalid request size")
                data = json.loads(self.rfile.read(length).decode("utf-8"))
                if not isinstance(data, dict):
                    raise ValueError("JSON body must be an object")
                row_id = automation.add_transaction(
                    data.get("kind"), data.get("amount"),
                    data.get("currency", "USD"), data.get("note", ""),
                    data.get("program", ""),
                )
                self._send(201, {"id": row_id, "created": True})
            except (ValueError, TypeError, UnicodeError, json.JSONDecodeError) as exc:
                self._send(400, {"error": str(exc)[:200]})

        def log_message(self, fmt, *args):
            print("[cbh-api] " + (fmt % args), flush=True)

    return Handler


def serve(host="127.0.0.1", port=8765):
    if host not in ("127.0.0.1", "localhost"):
        raise ValueError("CBH API may only bind to loopback")
    token_file = token_path()
    token_existed = token_file.exists()
    token = load_or_create_token()
    server = ThreadingHTTPServer((host, int(port)), make_handler(token))
    print("BugHunter AI local API listening on " + host + ":" + str(port), flush=True)
    if sys.stdout.isatty():
        if not token_existed:
            print("Paste this one-time API token into the Android app:", flush=True)
            print(token, flush=True)
        else:
            print("The existing API token is retained; the Android app reconnects with its encrypted saved token.", flush=True)
    else:
        print("Background service started; API token was not written to the service log.", flush=True)
    print("Keep this Termux session running. Press Ctrl+C to stop.", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nCBH API stopped.", flush=True)
    finally:
        server.server_close()


if __name__ == "__main__":
    serve()
