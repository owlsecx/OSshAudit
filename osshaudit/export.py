

from __future__ import annotations
from .deps import Any, Dict, List, Path, csv, datetime, io, json, os, re, subprocess, sys, textwrap
from .config import CONFIG, _APP_DIR
from .constants import __author__, __version__, __website__
from .finding_model import sev_rank
from .render import summary_text
from .sshd_eval import remediation_snippet
from .ui import C, color, err, info, ok, warn

# ═══════════════════════════════════════════════════════════════
# SAVE / EXPORT
# ═══════════════════════════════════════════════════════════════

def report_to_txt(report: Dict[str, Any]) -> str:
    out = io.StringIO()
    sc = report.get("score", {})
    w = out.write
    w("=" * 72 + "\n")
    w(f"  OSshAudit v{__version__} — SSH Configuration & Exposure Audit\n")
    w(f"  {__website__}  |  author {__author__}\n")
    w("=" * 72 + "\n")
    w(f"Host      : {report.get('host')}\n")
    w(f"Generated : {report.get('generated')} (local)  /  {report.get('generated_utc')} UTC\n")
    w(f"Root      : {'yes' if report.get('root') else 'no (partial results possible)'}\n")
    w(f"Modules   : {', '.join(report.get('modules', {}).keys())}\n")
    w(f"Score     : {sc.get('overall', 0)}/100   Grade: {sc.get('grade', '?')}\n\n")
    for cat, v in sc.get("categories", {}).items():
        w(f"  {v['name']:<24} {v['score']:>3}/100\n")
    mods = report.get("modules", {})
    if "hostkeys" in mods and mods["hostkeys"].get("keys"):
        w("\n--- Host keys " + "-" * 58 + "\n")
        for k in mods["hostkeys"]["keys"]:
            w(f"  {os.path.basename(k['private']):<32} {k['family']:<8} {k['bits'] or '?':>5}  "
              f"{k['strength']:<7} {k['fp']}\n")
    if "authkeys" in mods and mods["authkeys"].get("keys"):
        w("\n--- Authorized keys " + "-" * 52 + "\n")
        for k in mods["authkeys"]["keys"]:
            if k.get("valid"):
                w(f"  {k['user']:<12} {k['family']:<8} {k['bits'] or '?':>5}  {k['strength']:<7} "
                  f"{(k['comment'] or '-')[:30]:<30} {k['fp']}\n")
    if "banner" in mods:
        b = mods["banner"]
        w("\n--- Banner probe " + "-" * 55 + "\n")
        w(f"  {b.get('host')}:{b.get('port')}  {b.get('banner') or b.get('error') or '-'}\n")
    if "listen" in mods:
        w("\n--- SSH listeners " + "-" * 54 + "\n")
        for s in mods["listen"].get("ssh", []):
            w(f"  {s['addr']}:{s['port']}  {s['process']}\n")
    w("\n--- Findings " + "-" * 59 + "\n")
    for f in sorted(report.get("findings", []), key=lambda f: sev_rank(f["severity"])):
        w(f"[{f['severity'].upper():<8}] ({f.get('module', '')}/{f['category']}) {f['title']}\n")
        if f.get("detail") and f["severity"] != "pass":
            for ln in textwrap.wrap(f["detail"], 66):
                w(f"            {ln}\n")
        if f.get("fix") and f["severity"] != "pass":
            w(f"            Fix: {f['fix']}\n")
        if f.get("evidence"):
            w(f"            Evidence: {f['evidence']}\n")
    if "sshd" in mods:
        w("\n--- Suggested sshd drop-in " + "-" * 45 + "\n")
        w(remediation_snippet([f for f in report["findings"] if f.get("module") == "sshd"]))
    return out.getvalue()

def report_to_md(report: Dict[str, Any]) -> str:
    sc = report.get("score", {})
    L = [f"# OSshAudit Report — `{report.get('host')}`", "",
         f"*OSshAudit v{__version__} · {__website__} · {report.get('generated')}*", "",
         f"**Score:** {sc.get('overall', 0)}/100 &nbsp; **Grade:** {sc.get('grade', '?')} "
         f"&nbsp; **Root:** {'yes' if report.get('root') else 'no'}", "",
         "## Category scores", "", "| Category | Score | Crit | High | Med | Low |",
         "|---|---:|---:|---:|---:|---:|"]
    for v in sc.get("categories", {}).values():
        c = v["counts"]
        L.append(f"| {v['name']} | {v['score']} | {c['critical']} | {c['high']} | {c['medium']} | {c['low']} |")
    mods = report.get("modules", {})
    if mods.get("hostkeys", {}).get("keys"):
        L += ["", "## Host keys", "", "| File | Type | Bits | Strength | Fingerprint |", "|---|---|---:|---|---|"]
        for k in mods["hostkeys"]["keys"]:
            L.append(f"| `{os.path.basename(k['private'])}` | {k['family']} | {k['bits'] or '?'} | "
                     f"{k['strength']} | `{k['fp']}` |")
    if mods.get("authkeys", {}).get("keys"):
        L += ["", "## Authorized keys", "", "| User | Type | Bits | Comment | Options |", "|---|---|---:|---|---|"]
        for k in mods["authkeys"]["keys"]:
            if k.get("valid"):
                opts = ",".join(o for o, _ in k.get("options", [])) or "-"
                L.append(f"| {k['user']} | {k['family']} | {k['bits'] or '?'} | "
                         f"{_md(k['comment'] or '-')} | {_md(opts)} |")
    if "banner" in mods:
        b = mods["banner"]
        L += ["", "## Banner probe", "", f"`{b.get('host')}:{b.get('port')}` → "
              f"`{b.get('banner') or b.get('error') or '-'}`"]
    L += ["", "## Findings", ""]
    for f in sorted(report.get("findings", []), key=lambda f: sev_rank(f["severity"])):
        if f["severity"] == "pass":
            continue
        L.append(f"- **{f['severity'].upper()}** — {_md(f['title'])}")
        if f.get("detail"):
            L.append(f"  - {_md(f['detail'])}")
        if f.get("fix"):
            L.append(f"  - *Fix:* {_md(f['fix'])}")
        if f.get("evidence"):
            L.append(f"  - *Evidence:* `{f['evidence'].replace('`', '')}`")
    passes = [f for f in report.get("findings", []) if f["severity"] == "pass"]
    if passes:
        L += ["", "## Passed checks", ""] + [f"- ✔ {_md(f['title'])}" for f in passes]
    if "sshd" in mods:
        L += ["", "## Suggested sshd drop-in", "", "```",
              remediation_snippet([f for f in report["findings"] if f.get("module") == "sshd"]).rstrip(),
              "```"]
    return "\n".join(L) + "\n"

def _md(s: str) -> str:
    return str(s).replace("|", "\\|").replace("\n", " ")

def report_to_csv(report: Dict[str, Any]) -> str:
    buf = io.StringIO()
    wr = csv.writer(buf)
    wr.writerow(["host", "generated", "module", "category", "check", "severity",
                 "title", "detail", "fix", "evidence"])
    for f in sorted(report.get("findings", []), key=lambda f: sev_rank(f["severity"])):
        wr.writerow([report.get("host"), report.get("generated"), f.get("module", ""),
                     f["category"], f["check"], f["severity"], f["title"], f["detail"],
                     f["fix"], f["evidence"]])
    return buf.getvalue()

def report_to_json(report: Dict[str, Any]) -> str:
    return json.dumps(report, indent=2, default=str, ensure_ascii=False)

_FORMATS = {"txt": (report_to_txt, ".txt"), "md": (report_to_md, ".md"),
            "json": (report_to_json, ".json"), "csv": (report_to_csv, ".csv")}

def _safe_name(s: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]", "_", s or "report")[:60]

def offer_save(result: str, default_name: str, ask_first: bool = True) -> None:
    """Ask user where to save the result with full path control."""
    print()
    try:
        if ask_first:
            save_r = input(color("  [»] Save to file? [y/N]: ", C.YELLOW)).strip().lower()
            if save_r != "y":
                return
        print()
        print(color("  ┌─ Save Location", C.YELLOW + C.BOLD))
        _sd   = CONFIG.get("save_dir", str(_APP_DIR))
        _cwd  = str(Path.cwd())
        _home = str(Path.home())
        print(f"  {color('[1]', C.GREEN)} {color('Default directory', C.WHITE)}  "
              + color(f"({_sd})", C.DIM))
        print(f"  {color('[2]', C.GREEN)} {color('Current directory', C.WHITE)}  "
              + color(f"({_cwd})", C.DIM))
        print(f"  {color('[3]', C.GREEN)} {color('Home directory', C.WHITE)}     "
              + color(f"({_home})", C.DIM))
        print(f"  {color('[4]', C.GREEN)} {color('Custom path', C.WHITE)}        "
              + color("(enter full path)", C.DIM))
        print()
        loc_ch = input(color("  [»] Choose location [1]: ", C.CYAN)).strip() or "1"
        if loc_ch == "1":
            base_dir = Path(_sd).expanduser()
        elif loc_ch == "2":
            base_dir = Path.cwd()
        elif loc_ch == "3":
            base_dir = Path.home()
        elif loc_ch == "4":
            custom = input(color("  [»] Full save path (file or directory): ", C.CYAN)).strip().strip("'\"")
            if not custom:
                err("No path entered."); return
            custom_p = Path(custom).expanduser()
            if custom_p.suffix and not custom_p.is_dir():
                _write_file(custom_p, result)
                return
            base_dir = custom_p
        else:
            warn("Invalid choice — using default directory.")
            base_dir = Path(_sd).expanduser()
        fname_r = input(color(f"  [»] Filename [{default_name}]: ", C.CYAN)).strip()
        fname   = fname_r if fname_r else default_name
        target  = base_dir / fname
        if target.exists():
            ow = input(color(f"  [!] File exists: {target}. Overwrite? [y/N]: ", C.ORANGE)).strip().lower()
            if ow != "y":
                info("Save cancelled.")
                return
        _write_file(target, result)
    except EOFError:
        print()

def _write_file(target: Path, result: str) -> bool:
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(str(result), encoding="utf-8")
        ok(f"Saved → {color(str(target.resolve()), C.CYAN)}")
        info(f"Size: {target.stat().st_size:,} bytes")
        return True
    except PermissionError:
        err(f"Permission denied: {target}")
    except OSError as e:
        err(f"OS error saving file: {e}")
    return False

def offer_export(reports: List[Dict[str, Any]], label: str = "") -> None:
    """Format picker → save chooser."""
    if not reports:
        return
    print()
    if input(color("  [»] Export report? [y/N]: ", C.YELLOW)).strip().lower() != "y":
        return
    print()
    print(f"  {color('[1]', C.GREEN)}  TXT")
    print(f"  {color('[2]', C.GREEN)}  CSV")
    print(f"  {color('[3]', C.GREEN)}  JSON")
    fmt = input(color("  [»] Format [1]: ", C.CYAN)).strip() or "1"
    ts = datetime.now().strftime("%Y%m%d-%H%M%S")
    base = f"oheaders-{label or _safe_name(reports[0].get('final_url') or reports[0]['url'])}-{ts}"
    if fmt == "2":
        data, ext = report_to_csv(reports), ".csv"
    elif fmt == "3":
        data, ext = report_to_json(reports), ".json"
    else:
        data, ext = report_to_txt(reports), ".txt"
    offer_save(data, base + ext, ask_first=False)

def offer_clipboard(result: str) -> None:
    if not CONFIG.get("clipboard", True):
        return
    cp = input(color("  [»] Copy to clipboard? [y/N]: ", C.YELLOW)).strip().lower()
    if cp != "y":
        return
    text = result
    try:
        if sys.platform == "darwin":
            subprocess.run("pbcopy", input=text.encode(), check=True,
                           capture_output=True, timeout=5)
        elif sys.platform.startswith("linux"):
            try:
                subprocess.run(
                    ["xclip", "-selection", "clipboard"],
                    input=text.encode(), check=True, capture_output=True, timeout=5
                )
            except (FileNotFoundError, subprocess.CalledProcessError, subprocess.TimeoutExpired):
                try:
                    subprocess.run(
                        ["xsel", "--clipboard", "--input"],
                        input=text.encode(), check=True, capture_output=True, timeout=5
                    )
                except (FileNotFoundError, subprocess.CalledProcessError, subprocess.TimeoutExpired):
                    subprocess.run(
                        ["wl-copy"],
                        input=text.encode(), check=True, capture_output=True, timeout=5
                    )
        elif sys.platform == "win32":
            subprocess.run("clip", input=text.encode("utf-16-le"),
                           check=True, shell=True, capture_output=True, timeout=5)
        ok("Copied to clipboard.")
    except subprocess.TimeoutExpired:
        err("Clipboard timed out.")
    except Exception as e:
        err(f"Clipboard unavailable: {e}")


def offer_export(report: Dict[str, Any], label: str = "") -> None:
    """Format picker → save chooser → clipboard summary."""
    if not report or not report.get("findings"):
        return
    print()
    try:
        if input(color("  [»] Export report? [y/N]: ", C.YELLOW)).strip().lower() == "y":
            print()
            print(f"  {color('[1]', C.GREEN)}  TXT")
            print(f"  {color('[2]', C.GREEN)}  Markdown")
            print(f"  {color('[3]', C.GREEN)}  JSON")
            print(f"  {color('[4]', C.GREEN)}  CSV")
            fmt = input(color("  [»] Format [1]: ", C.CYAN)).strip() or "1"
            key = {"1": "txt", "2": "md", "3": "json", "4": "csv"}.get(fmt, "txt")
            fn, ext = _FORMATS[key]
            ts = datetime.now().strftime("%Y%m%d-%H%M%S")
            base = f"osshaudit-{label or _safe_name(report.get('host', ''))}-{ts}"
            offer_save(fn(report), base + ext, ask_first=False)
        offer_clipboard(summary_text(report))
    except EOFError:
        print()
