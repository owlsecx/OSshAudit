

from __future__ import annotations
from .deps import Dict, List, Tuple
from .ui import C, color

# ═══════════════════════════════════════════════════════════════
# FINDING MODEL
# ═══════════════════════════════════════════════════════════════

SEVERITIES: List[str] = ["critical", "high", "medium", "low", "info", "pass"]

_SEV_PENALTY: Dict[str, int] = {
    "critical": 40, "high": 20, "medium": 10, "low": 4, "info": 0, "pass": 0,
}

_SEV_COLOR: Dict[str, str] = {
    "critical": C.RED + C.BOLD, "high": C.RED, "medium": C.ORANGE,
    "low": C.YELLOW, "info": C.BLUE, "pass": C.GREEN,
}

_SEV_ICON: Dict[str, str] = {
    "critical": "[✘✘]", "high": "[✘]", "medium": "[!]",
    "low": "[~]", "info": "[i]", "pass": "[✔]",
}

# Category key → (display name, weight in overall score)
CATEGORIES: Dict[str, Tuple[str, int]] = {
    "auth":       ("Authentication",           24),
    "crypto":     ("Cryptography",             18),
    "access":     ("Access Control",           10),
    "forwarding": ("Forwarding / Tunnels",      8),
    "session":    ("Session & Timeouts",        6),
    "logging":    ("Logging & Banner",          4),
    "hostkeys":   ("Host Keys",                10),
    "authkeys":   ("Authorized Keys",          10),
    "client":     ("Client Configuration",      4),
    "exposure":   ("Network Exposure",          6),
}

def finding(category: str, check: str, severity: str, title: str,
            detail: str = "", fix: str = "", evidence: str = "") -> Dict[str, str]:
    if severity not in _SEV_PENALTY:
        severity = "info"
    if category not in CATEGORIES:
        category = "access"
    return {
        "category": category, "check": check, "severity": severity,
        "title": title, "detail": detail, "fix": fix, "evidence": evidence,
    }

def sev_label(sev: str) -> str:
    return color(f"{_SEV_ICON.get(sev, '[?]')} {sev.upper():<8}", _SEV_COLOR.get(sev, C.WHITE))

def sev_rank(sev: str) -> int:
    try:
        return SEVERITIES.index(sev)
    except ValueError:
        return len(SEVERITIES)
