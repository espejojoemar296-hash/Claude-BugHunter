"""Global fail-closed emergency stop for all network-capable assessment paths."""
from __future__ import annotations

import json
import os
from datetime import datetime, timezone
from pathlib import Path


def stop_path() -> Path:
    return Path(os.environ.get(
        "CBH_EMERGENCY_STOP_FILE",
        str(Path.home() / ".config" / "claude-bughunter" / "emergency-stop.json"),
    )).expanduser()


def emergency_stop_active() -> bool:
    path = stop_path()
    if path.parent.is_symlink():
        return True
    if not path.exists():
        return False
    try:
        if path.is_symlink() or not path.is_file():
            return True
        data = json.loads(path.read_text(encoding="utf-8"))
        return not isinstance(data, dict) or data.get("active") is not False
    except (OSError, UnicodeError, json.JSONDecodeError):
        # A corrupt/unreadable stop marker must never silently resume network work.
        return True


def engage_emergency_stop(reason: str = "operator requested emergency stop") -> dict:
    path = stop_path()
    if path.parent.is_symlink() or path.is_symlink():
        raise ValueError("emergency-stop path must not use symbolic links")
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        path.parent.chmod(0o700)
    except OSError:
        pass
    payload = {
        "active": True,
        "reason": str(reason or "operator requested emergency stop")[:240],
        "created_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
    }
    temporary = path.with_name(path.name + ".tmp")
    if temporary.is_symlink():
        raise ValueError("emergency-stop temporary path must not be a symbolic link")
    fd = os.open(str(temporary), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as stream:
        json.dump(payload, stream, ensure_ascii=False, indent=2)
        stream.write("\n")
        stream.flush()
        os.fsync(stream.fileno())
    os.replace(str(temporary), str(path))
    try:
        path.chmod(0o600)
    except OSError:
        pass
    return payload


def clear_emergency_stop() -> dict:
    path = stop_path()
    if path.parent.is_symlink() or path.is_symlink():
        raise ValueError("emergency-stop path must not use symbolic links")
    if path.exists():
        path.unlink()
    return {"active": False, "cleared_at": datetime.now(timezone.utc).isoformat(timespec="seconds")}


def emergency_stop_status() -> dict:
    path = stop_path()
    if emergency_stop_active():
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                return {"active": True, "reason": str(data.get("reason") or "emergency stop active"),
                        "created_at": str(data.get("created_at") or "")}
        except Exception:
            pass
        return {"active": True, "reason": "emergency stop marker is unreadable"}
    return {"active": False}
