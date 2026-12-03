"""One-button workflow and final legitimacy, potential, and legal-risk review."""
from __future__ import annotations
import json, threading, time, uuid
from pathlib import Path
from cbh import assessment

_LOCK = threading.RLock()
_STOP = threading.Event()
_THREAD = None
_JOB = {"status": "idle", "phase": "idle", "progress": 0}

def status():
    with _LOCK:
        return dict(_JOB)

def stop():
    _STOP.set()
    assessment.stop()
    with _LOCK:
        if _JOB.get("status") in ("queued", "running"):
            _JOB["stop_requested"] = True
        return dict(_JOB)

def _publish(**values):
    with _LOCK:
        _JOB.update(values)

def start(root_path=None, program=None):
    global _THREAD, _JOB
    raw = Path(root_path or Path.cwd()).expanduser()
    if raw.is_symlink() or not raw.resolve().is_dir():
        raise ValueError("workflow root must be a real local directory")
    root = raw.resolve()
    with _LOCK:
        if _THREAD is not None and _THREAD.is_alive():
            return False, dict(_JOB)
        _STOP.clear()
        _JOB = {"id": uuid.uuid4().hex, "status": "queued", "phase": "starting",
                "progress": 0, "started_at": int(time.time()), "program": str(program or "")[:120],
                "stages": [], "report": ""}
        state = dict(_JOB)
        _THREAD = threading.Thread(target=_run, args=(root, state), name="cbh-one-button", daemon=True)
        _THREAD.start()
        return True, state

def _run(root, job):
    stages = []
    try:
        _publish(status="running", phase="local_assessment", progress=5)
        started, state = assessment.start(str(root), job.get("program"))
        if not started and state.get("status") in ("running", "queued"):
            raise RuntimeError("A local assessment is already running.")
        deadline = time.monotonic() + 600
        while time.monotonic() < deadline:
            if _STOP.is_set():
                assessment.stop()
                _publish(status="stopped", phase="stopped", stop_reason="Stop requested.")
                return
            current = assessment.status(str(root))
            _publish(phase=str(current.get("phase", "local_assessment")), progress=15 if current.get("status") in ("queued", "running") else 55)
            if current.get("status") not in ("queued", "running"):
                break
            time.sleep(1)
        else:
            raise TimeoutError("Local assessment exceeded the 10-minute wait limit.")
        stages.append({"name":"local_assessment","status":current.get("status"),"report":current.get("report","")})
        if current.get("status") != "completed":
            raise RuntimeError("Local assessment did not complete: " + str(current.get("error") or current.get("stop_reason") or current.get("status")))
        if _STOP.is_set():
            _publish(status="stopped", phase="stopped", stages=stages, progress=55)
            return

        _publish(phase="authorization_review", progress=62)
        from cbh.safety import emergency_stop_active
        approved = root / "targets" / "approved"
        engagements, skipped = [], []
        if emergency_stop_active():
            skipped.append("Global emergency stop active; no network work started.")
        elif approved.is_dir() and not approved.is_symlink():
            from cbh.authorization import verify_authorization
            from cbh.engagement import run_approved_engagement
            for cfg_path in sorted(approved.glob("*.json"))[:10]:
                if _STOP.is_set(): break
                try:
                    if cfg_path.is_symlink() or not cfg_path.is_file():
                        raise ValueError("unsafe target configuration")
                    cfg = json.loads(cfg_path.read_text(encoding="utf-8"))
                    scope_value, auth_value = cfg.get("scope_file"), cfg.get("authorization_file")
                    if not isinstance(scope_value, str) or not isinstance(auth_value, str):
                        raise ValueError("authorization evidence missing")
                    scope_path, auth_path = cfg_path.parent / scope_value, cfg_path.parent / auth_value
                    if scope_path.is_symlink() or auth_path.is_symlink():
                        raise ValueError("scope or authorization evidence is a symbolic link")
                    scope_path, auth_path = scope_path.resolve(), auth_path.resolve()
                    if root not in scope_path.parents or root not in auth_path.parents:
                        raise ValueError("authorization files escaped workspace")
                    verify_authorization(auth_path, target=str(cfg.get("target") or ""), scope_file=scope_path, check_live_policy=True)
                    _publish(phase="authorized_reconnaissance", progress=70)
                    result = run_approved_engagement(cfg_path, base=root / "reports" / "engagements")
                    engagements.append({"target":str(cfg.get("target") or ""), "report":result.get("report",""), "status":"completed"})
                except Exception as exc:
                    skipped.append(cfg_path.name + ": " + str(exc)[:200])
        else:
            skipped.append("No approved target configuration; network reconnaissance safely skipped.")
        stages.append({"name":"authorized_reconnaissance","status":"completed" if engagements else "skipped","results":engagements,"reasons":skipped})
        _publish(phase="trust_and_legal_review", progress=88)

        findings = current.get("findings", []) if isinstance(current.get("findings"), list) else []
        verified = sum(1 for f in findings if str(f.get("status","")).lower() in ("confirmed","verified"))
        priority = sum(1 for f in findings if str(f.get("priority","")).upper() in ("P1","P2","P1_REVIEW","P2_REVIEW"))
        sensitive = [f for f in findings if any(k in str(f.get("category","")).lower() for k in ("secret","private_key","token"))]
        legitimacy = min(100, 35 + 25 + (20 if current.get("verification_summary") else 0) + (20 if engagements else 0))
        potential = min(100, priority * 15 + verified * 25 + min(len(findings),10) * 3)
        flags = []
        if not engagements: flags.append("No live target authorization passed current checks; target reconnaissance was skipped.")
        if sensitive: flags.append("Possible secrets or credentials detected. Do not use, access, disclose, or test them.")
        if skipped: flags.extend(skipped[:5])
        if not flags: flags.append("No automated authorization blocker detected; this is not legal clearance.")
        legal_level = "HIGH_REVIEW" if sensitive or any("blocked" in x.lower() or "missing" in x.lower() for x in skipped) else ("REVIEW_REQUIRED" if not engagements or skipped else "NO_AUTOMATED_FLAG")
        trust = {"score":legitimacy,"label":"PROCESS_AND_EVIDENCE_INDICATOR","verified_findings":verified,"candidate_findings":len(findings),"note":"Not proof of authenticity, scope eligibility, acceptance, or payout."}
        potential_result = {"score":potential,"label":"HEURISTIC_TRIAGE_ESTIMATE","high_priority_candidates":priority,"note":"Not proof of exploitability or impact."}
        legal = {"level":legal_level,"flags":flags,"note":"Automated issue spotting only, not legal advice or a legal determination."}
        out = root / "reports" / "workflow"
        if out.is_symlink(): raise ValueError("workflow report directory must not be a symbolic link")
        out.mkdir(parents=True, exist_ok=True)
        report = out / (job["id"] + "-final-review.md")
        lines = ["# BugHunterAI Final Run and Risk Review", "",
          "> Automated triage only. Not legal advice, legal clearance, confirmed vulnerability proof, or a bounty promise.", "",
          "## Scores", "", "- Legitimacy / evidence-process indicator: " + str(legitimacy) + "/100",
          "- Potential / triage estimate: " + str(potential) + "/100", "- Legal and policy risk: " + legal_level, "",
          "## Legitimacy", "Score reflects local assessment completion, verification metadata, and current authorization checks. It does not prove a finding is genuine, novel, or bounty-eligible.", "",
          "## Potential", "Heuristic priority and verification labels estimate review value only. Human validation of context, reproducibility, impact, and program rules remains necessary.", "",
          "## Legal and policy flags"]
        lines += ["- " + x for x in flags]
        lines += ["", "## Run details", "- Candidate findings: " + str(len(findings)), "- Verified labels: " + str(verified),
          "- Authorized reconnaissance jobs completed: " + str(len(engagements)),
          "- Target testing skipped/blocked: " + ("; ".join(skipped) if skipped else "None recorded"),
          "- Local assessment makes no target requests.", "", "## Before submission",
          "1. Re-check current program policy and exact asset authorization.",
          "2. Do not access other users' data, bypass controls, disrupt services, or use detected credentials.",
          "3. Keep evidence minimal and validate findings safely.",
          "4. Submit manually; platform acceptance and payout are not guaranteed.", "",
          "## Machine-readable review", "", json.dumps({"stages":stages,"legitimacy":trust,"potential":potential_result,"legal_risk":legal},indent=2,ensure_ascii=False)]
        report.write_text("\n".join(lines) + "\n", encoding="utf-8")
        try: report.chmod(0o600)
        except OSError: pass
        stages.append({"name":"final_review","status":"completed","report":str(report)})
        _publish(status="completed",phase="completed",progress=100,finished_at=int(time.time()),stages=stages,report=str(report),trust=trust,potential=potential_result,legal_risk=legal,summary={"candidate_findings":len(findings),"verified_findings":verified,"engagements":len(engagements),"skipped":skipped})
    except Exception as exc:
        _publish(status="failed",phase="failed",error=(type(exc).__name__ + ": " + str(exc))[:400],finished_at=int(time.time()),stages=stages)
