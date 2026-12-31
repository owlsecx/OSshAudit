

from __future__ import annotations
from .deps import Any, Dict, List, Optional, Tuple, os, socket, sys
from .authorized_keys import audit_authorized_keys
from .banner_probe import probe_banner
from .client_config import audit_client_configs
from .config import CONFIG, is_root
from .constants import __version__
from .finding_model import CATEGORIES, SEVERITIES, _SEV_PENALTY, finding
from .host_keys import inventory_host_keys
from .listeners import check_listening
from .sshd_eval import audit_sshd
from .ui import C, progress_bar, stamp

# ═══════════════════════════════════════════════════════════════
# AUDIT ORCHESTRATION & SCORING
# ═══════════════════════════════════════════════════════════════

MODULES: Dict[str, str] = {
    "sshd":      "sshd_config hardening",
    "hostkeys":  "Host key inventory",
    "authkeys":  "Authorized keys audit",
    "client":    "Client configuration",
    "listen":    "Listening SSH sockets",
    "banner":    "Live banner probe",
}

def new_report() -> Dict[str, Any]:
    return {
        "tool": "OSshAudit", "version": __version__, "generated": stamp(),
        "generated_utc": stamp(utc=True), "host": socket.gethostname(),
        "user": os.environ.get("USER", ""), "root": is_root(),
        "modules": {}, "findings": [], "score": {},
    }

def add_module(report: Dict[str, Any], name: str, data: Dict[str, Any]) -> None:
    report["modules"][name] = data
    for f in data.get("findings", []):
        f2 = dict(f)
        f2["module"] = name
        report["findings"].append(f2)
    report["score"] = compute_score(report["findings"])

def run_audit(modules: List[str], sshd_path: Optional[str] = None,
              banner_host: Optional[str] = None, port: Optional[int] = None,
              client_paths: Optional[List[str]] = None,
              extra_keys: Optional[List[str]] = None,
              quiet: bool = False) -> Dict[str, Any]:
    """Run the selected modules and return a combined report. Never raises."""
    rep = new_report()
    steps: List[Tuple[str, Any]] = []
    if "sshd" in modules:
        steps.append(("sshd", lambda: audit_sshd(sshd_path)))
    if "hostkeys" in modules:
        steps.append(("hostkeys", lambda: inventory_host_keys(None, sshd_path)))
    if "authkeys" in modules:
        steps.append(("authkeys", lambda: audit_authorized_keys(None, sshd_path, extra_keys)))
    if "client" in modules:
        steps.append(("client", lambda: audit_client_configs(client_paths)))
    if "listen" in modules:
        steps.append(("listen", lambda: check_listening(sshd_path)))
    if "banner" in modules and banner_host:
        p = port or int(CONFIG.get("default_port", 22))
        steps.append(("banner", lambda: probe_banner(banner_host, p)))
    for i, (name, fn) in enumerate(steps, 1):
        if not quiet:
            sys.stdout.write("\r" + progress_bar(i - 1, len(steps), label=MODULES[name] + " " * 10))
            sys.stdout.flush()
        try:
            data = fn()
        except Exception as e:  # last-resort guard: a module must never kill the run
            data = {"findings": [finding("access", f"{name}-error", "info",
                                         f"Module {name} failed: {e.__class__.__name__}", str(e))],
                    "error": str(e)}
        add_module(rep, name, data)
    if not quiet and steps:
        sys.stdout.write("\r" + progress_bar(1, 1, label="done" + " " * 30) + "\n")
    rep["score"] = compute_score(rep["findings"])
    return rep

def compute_score(findings: List[Dict[str, str]]) -> Dict[str, Any]:
    """Weighted per-category score (0-100) → overall score and grade."""
    per: Dict[str, Dict[str, Any]] = {}
    for cat, (name, w) in CATEGORIES.items():
        fs = [f for f in findings if f["category"] == cat]
        if not fs or all(f["severity"] == "info" for f in fs):
            continue  # nothing actually assessed in this category
        pen = sum(_SEV_PENALTY.get(f["severity"], 0) for f in fs)
        sc = max(0, 100 - pen)
        per[cat] = {"name": name, "weight": w, "score": sc,
                    "counts": {s: sum(1 for f in fs if f["severity"] == s) for s in SEVERITIES}}
    tw = sum(v["weight"] for v in per.values())
    overall = round(sum(v["score"] * v["weight"] for v in per.values()) / tw, 1) if tw else 0.0
    counts = {s: sum(1 for f in findings if f["severity"] == s) for s in SEVERITIES}
    grade = score_to_grade(overall)
    if counts["critical"] and grade in ("A", "B", "C"):
        grade = "D"
    if counts["high"] >= 4 and grade in ("A", "B"):
        grade = "C"
    return {"overall": overall, "grade": grade, "categories": per, "counts": counts,
            "assessed": bool(per)}

def score_to_grade(s: float) -> str:
    for th, g in ((90, "A"), (80, "B"), (65, "C"), (50, "D"), (35, "E")):
        if s >= th:
            return g
    return "F"

_GRADE_COLOR = {"A": C.GREEN, "B": C.GREEN, "C": C.YELLOW, "D": C.ORANGE, "E": C.RED, "F": C.RED + C.BOLD}
