"""Authorization evidence vault and fail-closed policy verification.

A scope match is necessary but never sufficient authorization. This module keeps
an immutable-by-convention policy snapshot, hashes it, binds the evidence to the
scope file and program, and checks expiry plus exact asset allow/deny rules.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import secrets
import stat
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import urljoin, urlsplit

VAULT_DIRNAME = ".bughunter-authorization"
MAX_POLICY_BYTES = 2 * 1024 * 1024
MAX_EVIDENCE_BYTES = 256 * 1024
MAX_FRESHNESS_DAYS = 7
ALLOWED_POLICY_DOMAINS = ("hackerone.com", "bugcrowd.com", "intigriti.com", "yeswehack.com")


class AuthorizationError(ValueError):
    """Raised when authorization evidence is absent, stale, or invalid."""


def _utc(value: str, field: str) -> datetime:
    if not isinstance(value, str) or not value.strip():
        raise AuthorizationError(field + " is missing")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise AuthorizationError(field + " is not a valid ISO-8601 timestamp") from exc
    if parsed.tzinfo is None:
        raise AuthorizationError(field + " must include a timezone")
    return parsed.astimezone(timezone.utc)



def _validate_policy_url(value: str):
    try:
        parsed = urlsplit(value if isinstance(value, str) else "")
        host = (parsed.hostname or "").lower().rstrip(".")
        port = parsed.port
    except ValueError as exc:
        raise AuthorizationError("policy URL is malformed") from exc
    if parsed.scheme.lower() != "https" or not host or parsed.username or parsed.password:
        raise AuthorizationError("policy URL must be a valid HTTPS URL")
    if port not in (None, 443):
        raise AuthorizationError("policy URL must use the standard HTTPS port")
    if not any(host == domain or host.endswith("." + domain) for domain in ALLOWED_POLICY_DOMAINS):
        raise AuthorizationError("policy URL must belong to a supported bounty platform")
    return parsed


def _fetch_policy_page(policy_url: str) -> tuple[bytes, str]:
    """Fetch current policy over verified HTTPS using the IP-pinned transport."""
    _validate_policy_url(policy_url)
    from cbh.safety import emergency_stop_active
    from cbh.cli import http_get
    if emergency_stop_active():
        raise AuthorizationError("global emergency stop blocks policy network revalidation")
    headers = {
        "User-Agent": "BugHunterAI-Policy-Revalidator/1.0",
        "Accept": "text/html,application/xhtml+xml,text/plain,application/json;q=0.9,*/*;q=0.1",
        "Cache-Control": "no-cache",
        "Pragma": "no-cache",
        "Accept-Encoding": "identity",
    }
    current = policy_url
    try:
        for hop in range(6):
            _validate_policy_url(current)
            status, response_headers, body = http_get(
                current, timeout=12, headers=headers, follow_redirects=False
            )
            lowered = {key.lower(): value for key, value in response_headers.items()}
            location = lowered.get("location")
            if 300 <= status < 400 and location:
                if hop >= 5:
                    raise AuthorizationError("policy page exceeded the redirect limit")
                current = urljoin(current, location)
                # Validate the next host BEFORE the transport is allowed to request it.
                _validate_policy_url(current)
                continue
            if status != 200:
                raise AuthorizationError("current policy page did not return HTTP 200")
            content_type = (lowered.get("content-type") or "").split(";", 1)[0].strip().lower()
            if content_type not in ("text/html", "application/xhtml+xml", "text/plain", "application/json"):
                raise AuthorizationError("current policy page returned an unsupported content type")
            body_bytes = body.encode("utf-8")
            if not body_bytes or len(body_bytes) > MAX_POLICY_BYTES:
                raise AuthorizationError("current policy page is empty or exceeds the size limit")
            return body_bytes, current
        raise AuthorizationError("policy page exceeded the redirect limit")
    except AuthorizationError:
        raise
    except Exception as exc:
        raise AuthorizationError(
            "current program policy could not be revalidated; network activity is blocked"
        ) from exc

def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _safe_child(root: Path, value: str) -> Path:
    if not isinstance(value, str) or not value.strip():
        raise AuthorizationError("evidence path is missing")
    relative = Path(value)
    if relative.is_absolute() or ".." in relative.parts:
        raise AuthorizationError("evidence path must stay inside the authorization vault")
    candidate = root / relative
    if candidate.is_symlink():
        raise AuthorizationError("authorization vault files must not be symbolic links")
    resolved = candidate.resolve()
    if root.resolve() not in resolved.parents:
        raise AuthorizationError("authorization vault path escaped its directory")
    return resolved


def _load_scope(scope_file: Path):
    engine_dir = Path(__file__).resolve().parent.parent / "engine"
    import sys
    if str(engine_dir) not in sys.path:
        sys.path.insert(0, str(engine_dir))
    from scope import _scope_from_md
    return _scope_from_md(str(scope_file))


def _vault_key(vault: Path, *, create: bool) -> bytes:
    key_path = vault / ".integrity-key"
    if key_path.is_symlink():
        raise AuthorizationError("authorization integrity key must not be a symbolic link")
    if key_path.exists():
        key = key_path.read_bytes()
        if len(key) != 32:
            raise AuthorizationError("authorization integrity key is invalid")
        return key
    if not create:
        raise AuthorizationError("authorization integrity key is missing")
    key = secrets.token_bytes(32)
    fd = os.open(str(key_path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as stream:
        stream.write(key)
    return key


def _record_mac(record: dict, key: bytes) -> str:
    unsigned = dict(record)
    unsigned.pop("record_hmac", None)
    canonical = json.dumps(unsigned, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return hmac.new(key, canonical, hashlib.sha256).hexdigest()


def _append_audit(vault: Path, action: str, *, record_id: str = "",
                  target: str = "", outcome: str = "", reason: str = "",
                  create_key: bool = False) -> bool:
    """Append one authenticated audit event; return False on every write failure."""
    fd = None
    try:
        if vault.is_symlink() or not vault.is_dir():
            return False
        key = _vault_key(vault, create=create_key)
        audit_path = vault / "audit.jsonl"
        if audit_path.is_symlink():
            return False
        event = {
            "timestamp": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "action": action,
            "record_id": record_id[:80],
            "target": target[:512],
            "outcome": outcome[:40],
            "reason": reason[:240],
        }
        canonical = json.dumps(event, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        event["event_hmac"] = hmac.new(key, canonical, hashlib.sha256).hexdigest()
        line = (json.dumps(event, ensure_ascii=False, separators=(",", ":")) + "\n").encode("utf-8")
        flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(str(audit_path), flags, 0o600)
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            return False
        os.fchmod(fd, 0o600)
        remaining = memoryview(line)
        while remaining:
            written = os.write(fd, remaining)
            if written <= 0:
                raise OSError("audit log write was incomplete")
            remaining = remaining[written:]
        os.fsync(fd)
        return True
    except (OSError, AuthorizationError):
        return False
    finally:
        if fd is not None:
            os.close(fd)

def create_evidence_record(
    *,
    program_id: str,
    program_url: str,
    policy_url: str,
    policy_snapshot: str,
    scope_file: str | Path,
    assets_in_scope: list[str],
    assets_out_of_scope: list[str] | None = None,
    expires_at: str,
    reviewed_by: str,
    authorization_confirmed: bool,
    vault_dir: str | Path | None = None,
) -> dict:
    """Create a local evidence record after an explicit human authorization attestation.

    policy_snapshot is the operator-reviewed text capture. The official policy
    URL is also fetched over verified HTTPS and its response hash is checked before
    every live authorization decision; this function never infers permission.
    """
    if authorization_confirmed is not True:
        raise AuthorizationError("explicit confirmation of current testing authorization is required")
    for field, value in (("program_id", program_id), ("reviewed_by", reviewed_by)):
        if not isinstance(value, str) or not value.strip() or len(value) > 200:
            raise AuthorizationError(field + " is required")
    for field, value in (("program_url", program_url), ("policy_url", policy_url)):
        parsed = urlsplit(value if isinstance(value, str) else "")
        if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password:
            raise AuthorizationError(field + " must be an HTTPS URL")
    if not isinstance(policy_snapshot, str) or not policy_snapshot.strip():
        raise AuthorizationError("policy snapshot is required")
    snapshot_bytes = policy_snapshot.encode("utf-8")
    if len(snapshot_bytes) > MAX_POLICY_BYTES:
        raise AuthorizationError("policy snapshot exceeds the size limit")
    policy_page_bytes, policy_page_url = _fetch_policy_page(policy_url)
    policy_page_sha256 = _sha256(policy_page_bytes)
    if not isinstance(assets_in_scope, list) or not assets_in_scope:
        raise AuthorizationError("at least one explicitly authorized asset is required")
    if any(not isinstance(x, str) or not x.strip() or len(x) > 512 for x in assets_in_scope):
        raise AuthorizationError("authorized asset entries must be non-empty strings")
    deny = assets_out_of_scope or []
    if not isinstance(deny, list) or any(not isinstance(x, str) or not x.strip() or len(x) > 512 for x in deny):
        raise AuthorizationError("out-of-scope asset entries must be non-empty strings")
    expiry = _utc(expires_at, "expires_at")
    now = datetime.now(timezone.utc)
    if expiry <= now:
        raise AuthorizationError("authorization expiry must be in the future")
    if expiry - now > timedelta(days=730):
        raise AuthorizationError("authorization expiry is unreasonably far in the future")

    raw_scope_path = Path(scope_file).expanduser()
    if raw_scope_path.is_symlink():
        raise AuthorizationError("a regular reviewed scope file is required")
    scope_path = raw_scope_path.resolve()
    if not scope_path.is_file():
        raise AuthorizationError("a regular reviewed scope file is required")
    scope_bytes = scope_path.read_bytes()
    if not scope_bytes or len(scope_bytes) > MAX_POLICY_BYTES:
        raise AuthorizationError("scope file is empty or exceeds the size limit")

    raw_vault = Path(vault_dir).expanduser() if vault_dir else scope_path.parent / VAULT_DIRNAME
    if raw_vault.is_symlink():
        raise AuthorizationError("authorization vault must not be a symbolic link")
    vault = raw_vault.resolve()
    vault.mkdir(parents=True, exist_ok=True)
    if vault.is_symlink():
        raise AuthorizationError("authorization vault must not be a symbolic link")
    try:
        vault.chmod(0o700)
    except OSError:
        pass
    snapshots = vault / "snapshots"
    if snapshots.is_symlink():
        raise AuthorizationError("snapshot directory must not be a symbolic link")
    snapshots.mkdir(exist_ok=True)
    snapshot_name = _sha256(snapshot_bytes) + ".policy.txt"
    snapshot_path = snapshots / snapshot_name
    if snapshot_path.exists():
        if snapshot_path.is_symlink() or _sha256(snapshot_path.read_bytes()) != snapshot_name[:-11]:
            raise AuthorizationError("existing policy snapshot failed integrity verification")
    else:
        with snapshot_path.open("xb") as stream:
            stream.write(snapshot_bytes)
        try:
            snapshot_path.chmod(0o600)
        except OSError:
            pass

    record_id = secrets.token_hex(12)
    captured = now.isoformat(timespec="seconds")
    record = {
        "schema_version": 2,
        "record_id": record_id,
        "program_id": program_id.strip(),
        "program_url": program_url,
        "policy_url": policy_url,
        "policy_page_url": policy_page_url,
        "policy_page_sha256": policy_page_sha256,
        "captured_at": captured,
        "expires_at": expiry.isoformat(timespec="seconds"),
        "reviewed_by": reviewed_by.strip(),
        "authorization_confirmed": True,
        "program_status": "active",
        "policy_snapshot": "snapshots/" + snapshot_name,
        "policy_sha256": _sha256(snapshot_bytes),
        "scope_file_sha256": _sha256(scope_bytes),
        "assets_in_scope": [x.strip() for x in assets_in_scope],
        "assets_out_of_scope": [x.strip() for x in deny],
    }
    record["record_hmac"] = _record_mac(record, _vault_key(vault, create=True))
    record_path = vault / (record_id + ".json")
    encoded = (json.dumps(record, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
    if len(encoded) > MAX_EVIDENCE_BYTES:
        raise AuthorizationError("authorization evidence exceeds the size limit")
    with record_path.open("xb") as stream:
        stream.write(encoded)
    try:
        record_path.chmod(0o600)
    except OSError:
        pass
    if not _append_audit(vault, "authorization_record_created", record_id=record_id,
                         outcome="created", create_key=False):
        try:
            record_path.unlink()
        except OSError:
            pass
        raise AuthorizationError("authorization audit log is unavailable; evidence creation was blocked")
    return {"record_file": record_path.name, "record_id": record_id,
            "policy_sha256": record["policy_sha256"], "captured_at": captured,
            "expires_at": record["expires_at"]}


def _verify_authorization(
    evidence_file: str | Path,
    *,
    target: str,
    scope_file: str | Path,
    now: datetime | None = None,
    max_age_days: int = MAX_FRESHNESS_DAYS,
    check_live_policy: bool = True,
) -> dict:
    """Return verified authorization details or raise AuthorizationError.

    Both the normal scope engine and the separate evidence asset list must allow
    the target. Out-of-scope rules always win. The snapshot and scope hashes must
    still match, and the program/policy evidence must be current.
    """
    path = Path(evidence_file).expanduser()
    if path.parent.is_symlink() or not path.parent.is_dir():
        raise AuthorizationError("authorization vault directory is missing or unsafe")
    if path.is_symlink() or not path.is_file():
        raise AuthorizationError("authorization evidence is missing or unsafe")
    if path.stat().st_size > MAX_EVIDENCE_BYTES:
        raise AuthorizationError("authorization evidence exceeds the size limit")
    try:
        record = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise AuthorizationError("authorization evidence is unreadable") from exc
    if not isinstance(record, dict) or record.get("schema_version") != 2:
        raise AuthorizationError("unsupported authorization evidence format")
    if record.get("authorization_confirmed") is not True:
        raise AuthorizationError("authorization has not been explicitly confirmed")
    key = _vault_key(path.parent.resolve(), create=False)
    expected_mac = _record_mac(record, key)
    if not hmac.compare_digest(expected_mac, str(record.get("record_hmac") or "")):
        raise AuthorizationError("authorization evidence integrity check failed")
    if record.get("program_status") != "active":
        raise AuthorizationError("program is not marked active")
    for key in ("program_id", "reviewed_by", "policy_url", "program_url"):
        if not isinstance(record.get(key), str) or not record[key].strip():
            raise AuthorizationError("authorization evidence is missing " + key)
    for key in ("policy_url", "program_url"):
        parsed = urlsplit(record[key])
        if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password:
            raise AuthorizationError(key + " is not a valid HTTPS URL")

    current = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
    captured = _utc(record.get("captured_at"), "captured_at")
    expiry = _utc(record.get("expires_at"), "expires_at")
    if captured > current:
        raise AuthorizationError("authorization evidence timestamp is in the future")
    if expiry <= current:
        raise AuthorizationError("authorization evidence has expired")
    if max_age_days < 1 or max_age_days > MAX_FRESHNESS_DAYS:
        raise AuthorizationError("maximum evidence age must be between 1 and 7 days")
    if (current - captured).total_seconds() > max_age_days * 86400:
        raise AuthorizationError("authorization evidence is stale; review the current program policy")

    scope_path = Path(scope_file).expanduser()
    if scope_path.is_symlink() or not scope_path.is_file():
        raise AuthorizationError("reviewed scope file is missing or unsafe")
    scope_bytes = scope_path.read_bytes()
    if not hmac.compare_digest(_sha256(scope_bytes), str(record.get("scope_file_sha256") or "")):
        raise AuthorizationError("scope file changed after authorization evidence was recorded")

    vault = path.parent.resolve()
    snapshot_path = _safe_child(vault, record.get("policy_snapshot"))
    if not snapshot_path.is_file():
        raise AuthorizationError("policy snapshot is missing")
    snapshot_bytes = snapshot_path.read_bytes()
    expected_hash = str(record.get("policy_sha256") or "")
    if not re.fullmatch(r"[a-f0-9]{64}", expected_hash) or not hmac.compare_digest(_sha256(snapshot_bytes), expected_hash):
        raise AuthorizationError("policy snapshot integrity check failed")

    page_hash = str(record.get("policy_page_sha256") or "")
    page_url = str(record.get("policy_page_url") or "")
    if not re.fullmatch(r"[a-f0-9]{64}", page_hash):
        raise AuthorizationError("live policy page verification metadata is missing or invalid")
    _validate_policy_url(page_url)
    if check_live_policy:
        live_page, live_url = _fetch_policy_page(page_url)
        if live_url != page_url or not hmac.compare_digest(_sha256(live_page), page_hash):
            raise AuthorizationError("program policy page changed since evidence capture; review and create a new record")

    allow = record.get("assets_in_scope")
    deny = record.get("assets_out_of_scope", [])
    if not isinstance(allow, list) or not allow or not isinstance(deny, list):
        raise AuthorizationError("asset-level authorization rules are missing or invalid")
    if any(not isinstance(x, str) or not x.strip() for x in allow + deny):
        raise AuthorizationError("asset-level authorization rules contain invalid entries")

    scope = _load_scope(scope_path)
    reason = scope.reject_reason(target)
    if reason:
        raise AuthorizationError("scope.md rejected target: " + reason)
    # Evidence assets are exact hosts unless the policy explicitly uses a
    # wildcard, regex, or CIDR. A bare host must not silently authorize children.
    from scope import _host_of, _match, _normalize_rule
    host = _host_of(target)
    if not host:
        raise AuthorizationError("authorization evidence rejected an invalid target host")

    def evidence_match(rule):
        normalized = _normalize_rule(rule)
        if normalized[:3].lower() == "re:" or normalized.startswith("*.") or "/" in normalized:
            return _match(normalized, host)
        try:
            candidate = normalized.encode("idna").decode("ascii").lower().rstrip(".")
        except UnicodeError:
            return False
        return host == candidate

    if any(evidence_match(rule) for rule in deny):
        raise AuthorizationError("authorization evidence rejected target: explicit out-of-scope asset")
    if not any(evidence_match(rule) for rule in allow):
        raise AuthorizationError("authorization evidence rejected target: no exact authorized asset match")

    return {"ok": True, "record_id": str(record.get("record_id") or ""),
            "program_id": record["program_id"], "policy_sha256": expected_hash,
            "captured_at": record["captured_at"], "expires_at": record["expires_at"],
            "target": target}

def verify_authorization(
    evidence_file: str | Path,
    *,
    target: str,
    scope_file: str | Path,
    now: datetime | None = None,
    max_age_days: int = MAX_FRESHNESS_DAYS,
    audit: bool = True,
    check_live_policy: bool = True,
) -> dict:
    """Verify evidence; optionally append a tamper-evident audit event."""
    path = Path(evidence_file).expanduser()
    vault = path.parent
    try:
        result = _verify_authorization(
            evidence_file, target=target, scope_file=scope_file,
            now=now, max_age_days=max_age_days,
            check_live_policy=check_live_policy,
        )
    except AuthorizationError as exc:
        if audit:
            _append_audit(vault, "authorization_check", target=target,
                          outcome="denied", reason=str(exc), create_key=False)
        raise
    if audit and not _append_audit(
        vault, "authorization_check", record_id=result.get("record_id", ""),
        target=target, outcome="authorized", create_key=False,
    ):
        raise AuthorizationError("authorization audit log is unavailable; network activity is blocked")
    return result
