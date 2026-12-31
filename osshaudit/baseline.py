

from __future__ import annotations
from .deps import Any, Dict, Optional, Path, json, os, socket
from .config import _BASELINE_DIR
from .constants import __version__
from .export import _safe_name
from .ui import C, color, err, section

# ═══════════════════════════════════════════════════════════════
# MODULE 7 — BASELINE SNAPSHOT & DIFF
# ═══════════════════════════════════════════════════════════════

def snapshot(report: Dict[str, Any]) -> Dict[str, Any]:
    mods = report.get("modules", {})
    return {
        "tool": "OSshAudit", "version": __version__, "kind": "baseline",
        "host": report.get("host"), "generated": report.get("generated"),
        "score": report.get("score", {}).get("overall"),
        "grade": report.get("score", {}).get("grade"),
        "findings": [{"module": f.get("module", ""), "check": f["check"], "severity": f["severity"],
                      "title": f["title"], "evidence": f.get("evidence", "")}
                     for f in report.get("findings", [])],
        "sshd_values": mods.get("sshd", {}).get("parsed", {}).get("values", {}),
        "hostkeys": {os.path.basename(k["private"]): k["fp"]
                     for k in mods.get("hostkeys", {}).get("keys", [])},
        "authkeys": sorted(f"{k['user']}|{k['fp']}|{k.get('comment', '')}"
                           for k in mods.get("authkeys", {}).get("keys", []) if k.get("valid")),
        "listeners": sorted(f"{s['addr']}:{s['port']}" for s in mods.get("listen", {}).get("ssh", [])),
        "banner": mods.get("banner", {}).get("banner", ""),
    }

def default_baseline_path() -> Path:
    return _BASELINE_DIR / f"baseline-{_safe_name(socket.gethostname())}.json"

def save_baseline(report: Dict[str, Any], path: Optional[str] = None) -> Optional[Path]:
    p = Path(path).expanduser() if path else default_baseline_path()
    try:
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(json.dumps(snapshot(report), indent=2), encoding="utf-8")
        return p
    except OSError as e:
        err(f"Cannot write baseline: {e}")
        return None

def load_baseline(path: str) -> Optional[Dict[str, Any]]:
    try:
        data = json.loads(Path(path).expanduser().read_text(encoding="utf-8"))
    except FileNotFoundError:
        err(f"Baseline not found: {path}"); return None
    except (OSError, ValueError) as e:
        err(f"Cannot read baseline: {e}"); return None
    if not isinstance(data, dict):
        err("Invalid baseline file."); return None
    if data.get("kind") != "baseline" and "modules" in data:
        data = snapshot(data)   # accept a full JSON report as baseline
    return data

def diff_baseline(base: Dict[str, Any], report: Dict[str, Any]) -> Dict[str, Any]:
    cur = snapshot(report)
    def fkey(f: Dict[str, str]) -> str:
        return f"{f['module']}|{f['check']}|{f['title']}"
    bf = {fkey(f): f for f in base.get("findings", []) if f["severity"] != "pass"}
    cf_ = {fkey(f): f for f in cur["findings"] if f["severity"] != "pass"}
    d: Dict[str, Any] = {
        "base_time": base.get("generated"), "cur_time": cur["generated"],
        "score": (base.get("score"), cur["score"]), "grade": (base.get("grade"), cur["grade"]),
        "new": [cf_[k] for k in cf_ if k not in bf],
        "resolved": [bf[k] for k in bf if k not in cf_],
        "sshd_changed": [], "hostkeys_changed": [], "authkeys_added": [], "authkeys_removed": [],
        "listeners_added": [], "listeners_removed": [], "banner": None,
    }
    bv, cv = base.get("sshd_values", {}), cur["sshd_values"]
    for k in sorted(set(bv) | set(cv)):
        if bv.get(k) != cv.get(k):
            d["sshd_changed"].append((k, bv.get(k), cv.get(k)))
    bh, ch = base.get("hostkeys", {}), cur["hostkeys"]
    for k in sorted(set(bh) | set(ch)):
        if bh.get(k) != ch.get(k):
            d["hostkeys_changed"].append((k, bh.get(k), ch.get(k)))
    ba, ca = set(base.get("authkeys", [])), set(cur["authkeys"])
    d["authkeys_added"], d["authkeys_removed"] = sorted(ca - ba), sorted(ba - ca)
    bl, cl = set(base.get("listeners", [])), set(cur["listeners"])
    d["listeners_added"], d["listeners_removed"] = sorted(cl - bl), sorted(bl - cl)
    if base.get("banner", "") != cur["banner"] and (base.get("banner") or cur["banner"]):
        d["banner"] = (base.get("banner"), cur["banner"])
    d["regression"] = bool(d["new"] or d["authkeys_added"] or d["listeners_added"] or
                           (d["score"][0] is not None and d["score"][1] is not None and
                            d["score"][1] < d["score"][0]))
    return d

def diff_to_text(d: Dict[str, Any]) -> str:
    L = [f"Baseline {d['base_time']}  →  current {d['cur_time']}",
         f"Score {d['score'][0]} → {d['score'][1]}   Grade {d['grade'][0]} → {d['grade'][1]}"]
    for title, items, fmt in (
            ("New findings", d["new"], lambda f: f"+ [{f['severity'].upper()}] {f['title']}"),
            ("Resolved findings", d["resolved"], lambda f: f"- [{f['severity'].upper()}] {f['title']}"),
            ("sshd_config changes", d["sshd_changed"], lambda t: f"~ {t[0]}: {t[1]} → {t[2]}"),
            ("Host key changes", d["hostkeys_changed"], lambda t: f"~ {t[0]}: {t[1]} → {t[2]}"),
            ("Authorized keys added", d["authkeys_added"], lambda s: f"+ {s}"),
            ("Authorized keys removed", d["authkeys_removed"], lambda s: f"- {s}"),
            ("Listeners added", d["listeners_added"], lambda s: f"+ {s}"),
            ("Listeners removed", d["listeners_removed"], lambda s: f"- {s}")):
        if items:
            L.append(f"\n{title} ({len(items)}):")
            L += ["  " + fmt(i) for i in items]
    if d["banner"]:
        L.append(f"\nBanner changed: {d['banner'][0]} → {d['banner'][1]}")
    L.append("\nRESULT: " + ("REGRESSION detected" if d["regression"] else "no regression"))
    return "\n".join(L) + "\n"

def render_diff(d: Dict[str, Any]) -> None:
    section("Baseline comparison")
    for ln in diff_to_text(d).splitlines():
        if ln.startswith("  +"):
            print("  " + color(ln, C.RED if "REG" not in ln else C.RED))
        elif ln.startswith("  -"):
            print("  " + color(ln, C.GREEN))
        elif ln.startswith("  ~"):
            print("  " + color(ln, C.YELLOW))
        elif ln.startswith("RESULT"):
            print("  " + color(ln, (C.RED if d["regression"] else C.GREEN) + C.BOLD))
        else:
            print("  " + color(ln, C.WHITE))
