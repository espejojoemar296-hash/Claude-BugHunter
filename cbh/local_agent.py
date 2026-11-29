"""Free, local-only task runner for BugHunterAI/Termux.

This agent deliberately has no network client, API key, account integration,
remote listener, or arbitrary command execution. Tasks are created locally
through this module's CLI and dispatched from a strict allowlist.
"""
from __future__ import annotations

import argparse
import datetime
import json
import os
import subprocess
import sys
import time
import uuid
from pathlib import Path
from typing import Optional

ACTIONS = ("health", "status", "self-test")
MAX_TASK_BYTES = 4096
MAX_RESULT_BYTES = 12000
DEFAULT_STATE = Path.home() / ".local" / "state" / "claude-bughunter" / "agent"
REPO_ROOT = Path(__file__).resolve().parent.parent


def _utc_now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")


def _check_directory(path: Path, create: bool = True) -> Path:
    path = path.expanduser().absolute()
    # Refuse symlinked path components; the queue contains executable intent.
    current = Path(path.anchor)
    for part in path.parts[1:]:
        current = current / part
        if current.is_symlink():
            raise ValueError("agent state path must not contain symbolic links")
    if create:
        path.mkdir(parents=True, exist_ok=True, mode=0o700)
    if path.is_symlink() or not path.is_dir():
        raise ValueError("agent state path is not a regular directory")
    try:
        path.chmod(0o700)
    except OSError:
        pass
    return path


def _write_json_exclusive(path: Path, payload: dict) -> None:
    raw = json.dumps(payload, ensure_ascii=False, sort_keys=True).encode("utf-8")
    if len(raw) > MAX_TASK_BYTES:
        raise ValueError("task payload exceeds size limit")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    fd = os.open(str(path), flags, 0o600)
    with os.fdopen(fd, "wb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())


def enqueue(action: str, state_dir: Optional[Path] = None) -> str:
    """Create one fixed-schema local task; no command or arguments are accepted."""
    if action not in ACTIONS:
        raise ValueError("unsupported action; allowed: " + ", ".join(ACTIONS))
    root = _check_directory(Path(state_dir) if state_dir else DEFAULT_STATE)
    pending = _check_directory(root / "pending")
    task_id = uuid.uuid4().hex
    payload = {
        "schema": 1,
        "id": task_id,
        "action": action,
        "created_at": _utc_now(),
    }
    _write_json_exclusive(pending / (task_id + ".json"), payload)
    return task_id


def _run_action(action: str, repo_root: Path) -> dict:
    if action == "health":
        return {
            "python": sys.version.split()[0],
            "platform": sys.platform,
            "repo_exists": repo_root.is_dir(),
            "agent": "local-only",
            "network_used": False,
        }
    if action == "status":
        if not repo_root.is_dir():
            raise RuntimeError("project directory is unavailable")
        try:
            proc = subprocess.run(
                ["git", "status", "--short", "--branch"],
                cwd=str(repo_root), stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                text=True, timeout=15, check=False,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise RuntimeError("fixed git status check failed: " + type(exc).__name__)
        return {"exit_code": proc.returncode, "git_status": proc.stdout[:6000]}
    if action == "self-test":
        if not repo_root.is_dir():
            raise RuntimeError("project directory is unavailable")
        try:
            proc = subprocess.run(
                [sys.executable, "-m", "unittest", "discover", "-s", "tests",
                 "-p", "test_local_agent.py"],
                cwd=str(repo_root), stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                text=True, timeout=120, check=False,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise RuntimeError("fixed local unit-test command failed: " + type(exc).__name__)
        if proc.returncode != 0:
            raise RuntimeError("local self-test failed: " + proc.stdout[-1200:])
        return {"exit_code": proc.returncode, "test_output": proc.stdout[-8000:]}
    raise ValueError("unsupported action")


def run_once(state_dir: Optional[Path] = None, repo_root: Optional[Path] = None) -> Optional[dict]:
    """Process at most one queued task. Returns None when the queue is empty."""
    root = _check_directory(Path(state_dir) if state_dir else DEFAULT_STATE)
    pending = _check_directory(root / "pending")
    working = _check_directory(root / "working")
    completed = _check_directory(root / "completed")
    failed = _check_directory(root / "failed")

    candidates = sorted(pending.glob("*.json"))
    if not candidates:
        return None
    source = candidates[0]
    if source.is_symlink() or not source.is_file():
        raise ValueError("queued task must be a regular file")
    claimed = working / source.name
    os.replace(str(source), str(claimed))
    result = {"id": source.stem, "started_at": _utc_now()}
    destination = failed
    try:
        raw = claimed.read_bytes()
        if len(raw) > MAX_TASK_BYTES:
            raise ValueError("task exceeds size limit")
        task = json.loads(raw.decode("utf-8"))
        if not isinstance(task, dict) or task.get("schema") != 1:
            raise ValueError("invalid task schema")
        if task.get("id") != source.stem or task.get("action") not in ACTIONS:
            raise ValueError("invalid task identity or action")
        # Stop marker is local and fail-closed. This agent does not run network tasks.
        from cbh.safety import emergency_stop_active
        if emergency_stop_active():
            raise RuntimeError("global emergency stop is active")
        result["action"] = task["action"]
        result["result"] = _run_action(task["action"], Path(repo_root or REPO_ROOT))
        result["status"] = "completed"
        destination = completed
    except Exception as exc:
        result["status"] = "failed"
        result["error"] = (str(exc) or type(exc).__name__)[:500]
    finally:
        result["finished_at"] = _utc_now()
        raw_result = json.dumps(result, ensure_ascii=False, indent=2).encode("utf-8")
        if len(raw_result) > MAX_RESULT_BYTES:
            raw_result = json.dumps({
                "id": source.stem, "status": "failed",
                "error": "result exceeded size limit", "finished_at": _utc_now(),
            }).encode("utf-8")
        result_path = destination / (source.stem + ".json")
        temporary = destination / (source.stem + ".tmp")
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        fd = os.open(str(temporary), flags, 0o600)
        with os.fdopen(fd, "wb") as stream:
            stream.write(raw_result)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(str(temporary), str(result_path))
        try:
            claimed.unlink()
        except FileNotFoundError:
            pass
    return result


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        prog="cbh-agent",
        description="Free local-only BugHunterAI task runner (no API, login, or relay).",
    )
    sub = parser.add_subparsers(dest="command", required=True)
    add = sub.add_parser("enqueue", help="queue one fixed local task")
    add.add_argument("action", choices=ACTIONS)
    sub.add_parser("run-once", help="process at most one queued task")
    loop = sub.add_parser("run", help="poll the local queue until interrupted")
    loop.add_argument("--interval", type=int, default=5, choices=range(2, 61))
    sub.add_parser("status", help="show local queue counts")
    args = parser.parse_args(argv)
    try:
        if args.command == "enqueue":
            print(json.dumps({"queued": enqueue(args.action)}))
        elif args.command == "run-once":
            print(json.dumps(run_once(), ensure_ascii=False, indent=2) or "queue empty")
        elif args.command == "run":
            print("Local agent running. Press Ctrl-C to stop; no network listener is opened.")
            while True:
                item = run_once()
                if item:
                    print(json.dumps(item, ensure_ascii=False))
                else:
                    time.sleep(args.interval)
        elif args.command == "status":
            root = _check_directory(DEFAULT_STATE)
            counts = {}
            for name in ("pending", "working", "completed", "failed"):
                folder = _check_directory(root / name)
                counts[name] = len(list(folder.glob("*.json")))
            print(json.dumps({"mode": "local-only", "queues": counts}, indent=2))
        return 0
    except KeyboardInterrupt:
        print("Local agent stopped.")
        return 130
    except Exception as exc:
        print("agent error: " + (str(exc) or type(exc).__name__), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
