"""Run the existing engagement engine from an explicitly approved CBH target."""
from __future__ import annotations

import json
import re
import shutil
import sys
import uuid
from pathlib import Path
from urllib.parse import urlsplit

REPO_ROOT = Path(__file__).resolve().parent.parent


def _engine_scope(scope_file: Path, config: dict):
    engine_dir = REPO_ROOT / "engine"
    if str(engine_dir) not in sys.path:
        sys.path.insert(0, str(engine_dir))
    from scope import _scope_from_md

    scope = _scope_from_md(str(scope_file))
    target = str(config.get("target") or "").strip()
    if not target:
        raise ValueError("approved target config must contain target")
    reason = scope.reject_reason(target)
    if reason:
        raise ValueError(f"target is not authorized by scope.md: {reason}")

    raw_seeds = config.get("seeds")
    if raw_seeds is None:
        raw_seeds = [target]
    if not isinstance(raw_seeds, list) or not raw_seeds:
        raise ValueError("seeds must be a non-empty JSON array")
    seeds = []
    for raw in raw_seeds:
        value = str(raw or "").strip()
        if not value:
            raise ValueError("seed entries must not be empty")
        if "://" not in value:
            value = "https://" + value
        parsed = urlsplit(value)
        if parsed.scheme not in ("http", "https") or not parsed.hostname or parsed.username or parsed.password:
            raise ValueError(f"invalid HTTP(S) seed: {raw!r}")
        reason = scope.reject_reason(value)
        if reason:
            raise ValueError(f"seed is not authorized by scope.md: {reason}")
        seeds.append(value)
    return scope, seeds


def run_approved_engagement(config_path, *, max_hunts=10, parallel=2,
                            model="claude-sonnet-4-6", mock=False,
                            expand=False, base=None, ai_hunt=False):
    """Run a scoped engagement.

    The default path is deterministic and needs no model subscription:
    recon -> rank -> map -> report. Pass ai_hunt=True to additionally run
    model-driven hunt and validation (requires authenticated Claude Code).
    mock=True runs the offline fixture pipeline and never contacts the target.
    """
    raw_config_path = Path(config_path).expanduser()
    if raw_config_path.is_symlink():
        raise ValueError("approved target config must not be a symbolic link")
    config_path = raw_config_path.resolve()
    if not config_path.is_file():
        raise ValueError(f"approved target config not found: {config_path}")
    if ai_hunt and not mock:
        raise RuntimeError(
            "live AI hunting and behavioral validation are disabled until a separately "
            "hardened sandbox with controlled networking and resource limits is available; "
            "no target requests were sent"
        )
    config = json.loads(config_path.read_text(encoding="utf-8"))
    if not isinstance(config, dict):
        raise ValueError("approved target config must be a JSON object")

    scope_value = config.get("scope_file")
    if not isinstance(scope_value, str) or not scope_value.strip():
        raise ValueError("approved target config must contain scope_file")
    raw_scope_file = config_path.parent / scope_value
    if raw_scope_file.is_symlink():
        raise ValueError("scope file must not be a symbolic link")
    scope_file = raw_scope_file.resolve()
    repository_root = config_path.parents[2]
    if repository_root not in scope_file.parents or not scope_file.is_file():
        raise ValueError("scope file must remain inside the repository")

    scope, seeds = _engine_scope(scope_file, config)
    if not mock:
        from cbh.safety import emergency_stop_active
        if emergency_stop_active():
            raise RuntimeError("global emergency stop is active; network engagement is blocked")
        authorization_value = config.get("authorization_file")
        if not isinstance(authorization_value, str) or not authorization_value.strip():
            raise ValueError("authorization_file is required; scope.md alone is not authorization")
        raw_authorization_path = config_path.parent / authorization_value
        if raw_authorization_path.is_symlink():
            raise ValueError("authorization evidence must not be a symbolic link")
        authorization_path = raw_authorization_path.resolve()
        if repository_root not in authorization_path.parents or not authorization_path.is_file():
            raise ValueError("authorization evidence must remain inside the repository")
        from cbh.authorization import verify_authorization
        for index, seed in enumerate(seeds):
            verify_authorization(
                authorization_path, target=seed, scope_file=scope_file,
                check_live_policy=(index == 0),
            )
        authorization_record = json.loads(authorization_path.read_text(encoding="utf-8"))
        # Narrow the engine's live scope to the separately authorized asset list.
        # Bare host entries become exact-host regex rules; only explicit wildcards,
        # regexes, and CIDRs retain broader matching semantics.
        import ipaddress
        authorized_rules = []
        for asset in authorization_record["assets_in_scope"]:
            rule = str(asset).strip()
            if rule.startswith(("re:", "*.")) or "/" in rule:
                authorized_rules.append(rule)
            else:
                parsed_asset = urlsplit(rule if "://" in rule else "https://" + rule)
                host = (parsed_asset.hostname or "").lower().rstrip(".")
                if not host:
                    raise ValueError("authorization evidence contains an invalid asset")
                authorized_rules.append("re:^" + re.escape(host) + "$")
    if ai_hunt and not mock and shutil.which("claude") is None:
        raise RuntimeError(
            "AI hunting was requested, but Claude Code is not installed. "
            "No target requests were sent."
        )

    safe_name = re.sub(r"[^A-Za-z0-9_.-]+", "-", str(config.get("name") or scope.name)).strip("-")
    safe_name = (safe_name or "engagement")[:48]
    run_id = uuid.uuid4().hex[:10]
    state_root = Path(base or (Path.home() / ".bughunter-engagements")).expanduser()
    generated_scope_dir = Path.home() / ".config" / "claude-bughunter" / "engagement-scopes"
    generated_scope_dir.mkdir(parents=True, exist_ok=True)
    generated_scope = generated_scope_dir / f"{safe_name}-{run_id}.json"
    generated_scope.write_text(json.dumps({
        "name": safe_name,
        "in_scope": authorized_rules if not mock else scope.in_scope,
        "out_of_scope": (scope.out_of_scope + authorization_record.get("assets_out_of_scope", []))
            if not mock else scope.out_of_scope,
        "seeds": seeds,
    }, indent=2) + "\n", encoding="utf-8")

    if str(REPO_ROOT / "engine") not in sys.path:
        sys.path.insert(0, str(REPO_ROOT / "engine"))
    from engine.engine import Engine, ALL_PHASES

    runner = Engine(
        str(generated_scope), str(state_root), model, max(1, min(int(max_hunts), 100)),
        40, 600, mock=mock, allow_intrusive=False,
        parallel=max(1, min(int(parallel), 4)), expand=expand,
        use_memory=False, use_metrics=False,
    )
    phases = ALL_PHASES if (mock or ai_hunt) else ["recon", "rank", "map", "report"]
    runner.run(phases)
    report_path = Path(runner.eng.dir) / "report.md"
    return {
        "ok": report_path.is_file(),
        "name": safe_name,
        "run_id": run_id,
        "engagement_dir": str(runner.eng.dir),
        "report": str(report_path) if report_path.is_file() else "",
        "summary": runner.eng.summary(),
        "mock": bool(mock),
        "ai_hunt": bool(ai_hunt and not mock),
        "mode": "offline-mock" if mock else ("ai-assisted" if ai_hunt else "deterministic-no-ai"),
    }
