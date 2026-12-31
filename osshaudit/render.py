

from __future__ import annotations
from .accepted import accepted_text
from .deps import Any, Dict, List, os
from .audit import _GRADE_COLOR, compute_score
from .constants import __version__
from .finding_model import SEVERITIES, _SEV_COLOR, sev_label, sev_rank
from .ui import C, color, hint, info, ok, print_header, section, table, warn, wrap_print

# ═══════════════════════════════════════════════════════════════
# RESULT RENDERING
# ═══════════════════════════════════════════════════════════════

def score_bar(score: float, width: int = 20) -> str:
    filled = int(round(width * max(0.0, min(100.0, score)) / 100))
    clr = C.GREEN if score >= 80 else (C.YELLOW if score >= 60 else C.RED)
    return color("█" * filled, clr) + color("░" * (width - filled), C.DIM)

def render_findings(findings: List[Dict[str, str]], show_pass: bool = True,
                    verbose: bool = True, title: str = "Findings") -> None:
    fs = sorted(findings, key=lambda f: (sev_rank(f["severity"]), f["category"]))
    if not show_pass:
        fs = [f for f in fs if f["severity"] != "pass"]
    section(f"{title} ({len(fs)})")
    if not fs:
        ok("No findings.")
        return
    for f in fs:
        print(f"  {sev_label(f['severity'])} {color(f['title'], C.WHITE)}")
        if verbose and f["severity"] != "pass":
            if f.get("detail"):
                wrap_print(f["detail"], indent=16)
            if f.get("fix"):
                wrap_print("Fix: " + f["fix"], indent=16, clr=C.GREEN)
        if verbose and f.get("evidence"):
            wrap_print("↳ " + f["evidence"], indent=16, clr=C.DIM)

def render_score(report: Dict[str, Any]) -> None:
    sc = report.get("score") or compute_score(report.get("findings", []))
    section("Hardening Score")
    if not sc.get("assessed"):
        info("Nothing assessed.")
        return
    g = sc["grade"]
    ov = float(sc["overall"])
    print(f"  │ Overall  {score_bar(ov, 30)}  "
          f"{color(f'{ov:5.1f}/100', C.BOLD)}   "
          f"Grade {color(f' {g} ', _GRADE_COLOR.get(g, C.WHITE) + C.BOLD)}")
    print("  │")
    for cat, v in sc["categories"].items():
        c = v["counts"]
        cnt = " ".join(color(f"{c[s]}{s[0].upper()}", _SEV_COLOR[s]) for s in SEVERITIES[:4] if c[s])
        print(f"  │ {v['name']:<24} {score_bar(v['score'])} {v['score']:>3}  {cnt}")
    c = sc["counts"]
    print("  │")
    print("  └ " + "  ".join(color(f"{s}: {c[s]}", _SEV_COLOR[s]) for s in SEVERITIES))

def render_sshd_summary(mod: Dict[str, Any]) -> None:
    p = mod.get("parsed", {})
    section("sshd_config sources")
    for f in p.get("files", []):
        st_ = color("✔", C.GREEN) if f.get("ok") else color("✘", C.RED)
        extra = f"{f.get('lines', 0)} lines {f.get('mode', '')}" if f.get("ok") else f.get("error", "")
        print(f"  │ {st_} {f['path']}  {color(extra, C.DIM)}")
    if p.get("matches"):
        print(f"  │ {color(str(len(p['matches'])) + ' Match block(s):', C.YELLOW)} " +
              ", ".join(m["criteria"] for m in p["matches"])[:120])
    vals = p.get("values", {})
    if vals:
        section("Effective explicit directives")
        rows = [[k, v[:60]] for k, v in sorted(vals.items())]
        table(["Directive", "Value"], rows, max_col=62)

def render_hostkeys(mod: Dict[str, Any]) -> None:
    section(f"Host keys in {mod.get('dir', '')}")
    keys = mod.get("keys", [])
    if not keys:
        info("No host keys found.")
        return
    rows = []
    for k in keys:
        stc = {"strong": C.GREEN, "ok": C.CYAN, "weak": C.ORANGE, "broken": C.RED}.get(k["strength"], C.DIM)
        rows.append([os.path.basename(k["private"]), k["family"], str(k["bits"] or "?"),
                     color(k["strength"], stc), k["priv_mode"] or "-", k["fp"][:50] or "-"])
    table(["File", "Type", "Bits", "Strength", "Mode", "Fingerprint"], rows, max_col=52)

def render_authkeys(mod: Dict[str, Any]) -> None:
    section("Authorized keys")
    keys = [k for k in mod.get("keys", []) if k.get("valid")]
    if not keys:
        info("No keys found." + ("" if mod.get("root") else " (not root — other users skipped)"))
        return
    rows = []
    for k in keys:
        stc = {"strong": C.GREEN, "ok": C.CYAN, "weak": C.ORANGE, "broken": C.RED}.get(k["strength"], C.DIM)
        opts = ",".join(o for o, _ in k.get("options", [])) or "-"
        rows.append([k["user"], k["family"], str(k["bits"] or "?"), color(k["strength"], stc),
                     (k["comment"] or "-")[:28], opts[:28], k["fp"][7:27] + "…"])
    table(["User", "Type", "Bits", "Strength", "Comment", "Options", "SHA256"], rows, max_col=30)

def render_client(mod: Dict[str, Any]) -> None:
    section("Client configuration files")
    for f in mod.get("files", []):
        st_ = color("✔", C.GREEN) if f["ok"] else color("–", C.DIM)
        print(f"  │ {st_} {f['path']}  " + color(f"{f['blocks']} block(s)" if f["ok"] else f["error"], C.DIM))
    ids = mod.get("identities", [])
    if ids:
        section("Your private keys (~/.ssh)")
        rows = [[os.path.basename(i["file"]), i["format"], i["mode"],
                 {True: color("yes", C.GREEN), False: color("NO", C.ORANGE)}.get(i["encrypted"], "?")]
                for i in ids]
        table(["File", "Format", "Mode", "Passphrase"], rows)

def render_listen(mod: Dict[str, Any]) -> None:
    section(f"Listening TCP sockets (source: {mod.get('source', '?')})")
    ssh = mod.get("ssh", [])
    if not ssh:
        info(f"No SSH listener among {len(mod.get('sockets', []))} listening socket(s).")
        return
    rows = [[s["family"], s["addr"], str(s["port"]), s["process"] or "?"] for s in ssh]
    table(["Family", "Address", "Port", "Process"], rows)

def render_banner(mod: Dict[str, Any]) -> None:
    section(f"Banner probe {mod.get('host')}:{mod.get('port')}")
    if not mod.get("open"):
        warn(f"Not reachable: {mod.get('error')}")
        return
    print(f"  │ IP        : {color(mod.get('ip', ''), C.CYAN)}   RTT {mod.get('rtt_ms')} ms")
    print(f"  │ Banner    : {color(mod.get('banner') or '(none)', C.WHITE + C.BOLD)}")
    if mod.get("software"):
        print(f"  │ Protocol  : {mod['proto']}   Software: {mod['software']}   Comment: {mod['comment'] or '-'}")

_RENDERERS = {
    "sshd": render_sshd_summary, "hostkeys": render_hostkeys, "authkeys": render_authkeys,
    "client": render_client, "listen": render_listen, "banner": render_banner,
}

def render_report(report: Dict[str, Any], verbose: bool = True, show_pass: bool = True) -> None:
    print_header(f"OSshAudit Report — {report.get('host')}  ({report.get('generated')})")
    if not report.get("root"):
        hint("Not running as root — some files may be unreadable; results may be partial.")
    for name, mod in report["modules"].items():
        try:
            _RENDERERS.get(name, lambda m: None)(mod)
        except Exception as e:
            warn(f"Could not render {name}: {e}")
    render_findings(report["findings"], show_pass=show_pass, verbose=verbose)
    render_score(report)
    print(accepted_text(report), end="")

def top_actions(report: Dict[str, Any], n: int = 5) -> List[Dict[str, str]]:
    fs = [f for f in report["findings"] if f["severity"] in ("critical", "high", "medium") and f.get("fix")]
    fs.sort(key=lambda f: sev_rank(f["severity"]))
    return fs[:n]

def summary_text(report: Dict[str, Any]) -> str:
    sc = report.get("score", {})
    c = sc.get("counts", {})
    lines = [f"OSshAudit v{__version__} — {report.get('host')} — {report.get('generated')}",
             f"Score {sc.get('overall', 0)}/100  Grade {sc.get('grade', '?')}  "
             f"(critical {c.get('critical', 0)}, high {c.get('high', 0)}, "
             f"medium {c.get('medium', 0)}, low {c.get('low', 0)})",
             "Modules: " + ", ".join(report.get("modules", {}).keys())]
    if not sc.get("assessed"):
        lines[1] = "Score n/a — nothing could be assessed (files unreadable / target unreachable)"
    for name, mod in report.get("modules", {}).items():
        if mod.get("error"):
            lines.append(f"Note: {name}: {mod['error']}")
        elif name == "sshd" and not mod.get("loaded", True):
            lines.append(f"Note: sshd_config not readable ({mod.get('path')})")
    acts = top_actions(report)
    if acts:
        lines.append("Top actions:")
        for f in acts:
            lines.append(f"  [{f['severity'].upper()}] {f['title']} → {f['fix']}")
    return "\n".join(lines)
