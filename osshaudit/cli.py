

from __future__ import annotations
from .recognise import why_unknown
from .presence import denied_notes
from .compare import show_diff
from .compare import read_report
from .compare import compare_reports
from .accepted import apply_accepted
from .accepted import load_accepted
from .presence import path_exists
from .deps import List, Optional, Path, argparse, json, sys
from .audit import run_audit
from .baseline import diff_baseline, diff_to_text, load_baseline, save_baseline
from .config import CONFIG
from .constants import __version__, __website__
from .export import _FORMATS
from .render import render_report, summary_text
from .sshd_eval import remediation_snippet
from . import ui

# ═══════════════════════════════════════════════════════════════
# CLI MODE
# ═══════════════════════════════════════════════════════════════

_EPILOG = """examples:
  OSshAudit --all                              full local audit (sshd, keys, client, listen)
  OSshAudit --config /etc/ssh/sshd_config      sshd_config hardening only
  OSshAudit --config ./sshd_config --fix       + hardened drop-in snippet
  sudo OSshAudit --keys --auth-keys            host keys + all users' authorized_keys
  OSshAudit --client --listen                  client config + listening sockets
  OSshAudit --banner 10.0.0.5 --port 2222      banner probe (no authentication)
  OSshAudit --all --format md -o report.md     export Markdown
  OSshAudit --all --json                       JSON to stdout
  OSshAudit --all --save-baseline
  OSshAudit --all --diff base.json --fail-on-regression
"""

def _emit(text: str, out: Optional[str]) -> int:
    if out:
        try:
            p = Path(out).expanduser()
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text, encoding="utf-8")
            print(f"[+] written {p} ({p.stat().st_size} bytes)", file=sys.stderr)
        except OSError as e:
            print(f"[ERROR] cannot write {out}: {e}", file=sys.stderr)
            return 1
    else:
        print(text)
    return 0

def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        prog="OSshAudit",
        description=f"OSshAudit v{__version__} — SSH configuration & exposure auditor "
                    f"({__website__}). Read-only; never attempts authentication.",
        epilog=_EPILOG, formatter_class=argparse.RawDescriptionHelpFormatter)
    g = ap.add_argument_group("modules")
    g.add_argument("--config", "-c", metavar="PATH", nargs="?", const="",
                   help="audit sshd_config (default /etc/ssh/sshd_config)")
    g.add_argument("--keys", "-k", action="store_true", help="host key inventory")
    g.add_argument("--ssh-dir", metavar="DIR", help="host key directory (default /etc/ssh)")
    g.add_argument("--auth-keys", "-a", action="store_true", help="authorized_keys audit")
    g.add_argument("--auth-file", metavar="FILE", action="append",
                   help="extra authorized_keys file to audit (repeatable)")
    g.add_argument("--client", action="store_true", help="ssh client config audit")
    g.add_argument("--client-config", metavar="FILE", action="append",
                   help="client config file(s) to audit instead of defaults")
    g.add_argument("--listen", "-l", action="store_true", help="listening SSH sockets")
    g.add_argument("--banner", "-b", metavar="HOST", help="probe SSH banner of HOST")
    g.add_argument("--port", "-p", type=int, default=None, help="port for --banner (default 22)")
    g.add_argument("--all", action="store_true", help="all local modules")
    o = ap.add_argument_group("output")
    o.add_argument("--json", action="store_true", help="JSON output (same as --format json)")
    o.add_argument("--format", "-f", choices=list(_FORMATS), default=None, help="output format")
    o.add_argument("-o", "--output", metavar="FILE", help="write report to FILE")
    o.add_argument("--fix", action="store_true", help="print a hardened sshd drop-in snippet")
    o.add_argument("--summary", action="store_true", help="print a short summary only")
    o.add_argument("--no-pass", action="store_true", help="hide passed checks")
    o.add_argument("--no-color", action="store_true", help="disable ANSI colours")
    o.add_argument("--timeout", type=float, default=None, help="network timeout (0.5–15s)")
    b = ap.add_argument_group("baseline")
    b.add_argument("--save-baseline", nargs="?", const="", metavar="FILE",
                   help="save baseline snapshot (default ~/OSshAudit/baselines)")
    b.add_argument("--diff", metavar="FILE", help="compare against baseline FILE")
    b.add_argument("--fail-on-regression", action="store_true", help="exit 2 if --diff regresses or --compare has a new finding")
    b.add_argument("--min-grade", choices=list("ABCDEF"), help="exit 2 if grade below")
    b.add_argument("--accept", metavar="FILE", help="JSON list of accepted findings (see the README)")
    b.add_argument("--compare", nargs=2, metavar=("OLD.json", "NEW.json"), help="compare two saved reports")
    ap.add_argument("--version", "-V", action="version",
                    version=f"OSshAudit {__version__} — Professional Edition ({__website__})")
    return ap

def cli_main(argv: Optional[List[str]] = None) -> int:
    ap = build_parser()
    args = ap.parse_args(argv)
    if args.no_color:
        ui._NO_COLOR = True
    if args.timeout is not None:
        CONFIG["timeout"] = max(0.5, min(15.0, float(args.timeout)))
    if args.ssh_dir:
        CONFIG["ssh_dir"] = args.ssh_dir
    if args.port is not None and not 0 < args.port < 65536:
        print("[ERROR] --port must be 1–65535", file=sys.stderr)
        return 1
    fmt = "json" if args.json else (args.format or "")
    if args.compare:
        ext = Path(args.output or "").suffix.lower().lstrip(".")
        try:
            diff = compare_reports(*(read_report(p) for p in args.compare))
        except (OSError, ValueError) as e:
            print(f"[ERROR] {e}", file=sys.stderr)
            return 1
        return show_diff(diff, fmt or (ext if ext in _FORMATS else "txt"), args.output, "low" if args.fail_on_regression else "none", _emit)
    mods: List[str] = []
    if args.all:
        mods = ["sshd", "hostkeys", "authkeys", "client", "listen"]
    if args.config is not None and "sshd" not in mods:
        mods.append("sshd")
    if args.keys and "hostkeys" not in mods:
        mods.append("hostkeys")
    if (args.auth_keys or args.auth_file) and "authkeys" not in mods:
        mods.append("authkeys")
    if (args.client or args.client_config) and "client" not in mods:
        mods.append("client")
    if args.listen and "listen" not in mods:
        mods.append("listen")
    if args.banner:
        mods.append("banner")
    if not mods:
        if args.port is not None:
            mods = ["banner"]
            args.banner = "127.0.0.1"
        else:
            ap.print_help()
            return 0
    sshd_path = args.config or None
    if sshd_path and not path_exists(Path(sshd_path).expanduser()):
        print(f"[ERROR] sshd_config not found: {sshd_path}", file=sys.stderr)
        return 1
    if sshd_path and why_unknown(Path(sshd_path).expanduser()):
        print(f"[ERROR] not graded: {sshd_path} ({why_unknown(Path(sshd_path).expanduser())})", file=sys.stderr)
        return 1
    accepted = []
    if args.accept or CONFIG.get("accept_file"):
        try:
            accepted = load_accepted(args.accept or CONFIG["accept_file"])
        except (OSError, ValueError) as e:
            print(f"[ERROR] {e}", file=sys.stderr)
            return 1
    quiet = bool(fmt) or args.summary or not sys.stdout.isatty()
    rep = run_audit(mods, sshd_path=sshd_path, banner_host=args.banner, port=args.port,
                    client_paths=args.client_config, extra_keys=args.auth_file, quiet=quiet)
    if accepted:
        rep = apply_accepted(rep, accepted)
    for note in denied_notes():
        print(f"[!] {note}", file=sys.stderr)
    rc = 0
    if fmt:
        rc = _emit(_FORMATS[fmt][0](rep), args.output)
    elif args.summary:
        rc = _emit(summary_text(rep), args.output)
    else:
        render_report(rep, verbose=True, show_pass=not args.no_pass)
        if args.output:
            ext = Path(args.output).suffix.lower().lstrip(".")
            fn = _FORMATS.get({"markdown": "md"}.get(ext, ext), _FORMATS["txt"])[0]
            rc = _emit(fn(rep), args.output)
    if args.fix and "sshd" in mods:
        snip = remediation_snippet([f for f in rep["findings"] if f.get("module") == "sshd"])
        print(snip, file=sys.stderr if fmt and not args.output else sys.stdout)
    if args.save_baseline is not None:
        p = save_baseline(rep, args.save_baseline or None)
        if p:
            print(f"[+] baseline saved {p}", file=sys.stderr)
    if args.diff:
        base = load_baseline(args.diff)
        if base is None:
            return 1
        d = diff_baseline(base, rep)
        if fmt == "json":
            print(json.dumps(d, indent=2, default=str), file=sys.stderr)
        else:
            print(diff_to_text(d), file=sys.stderr)
        if args.fail_on_regression and d["regression"]:
            rc = 2
    if args.min_grade:
        order = "ABCDEF"
        g = rep["score"].get("grade", "F")
        if order.index(g) > order.index(args.min_grade):
            print(f"[FAIL] grade {g} below required {args.min_grade}", file=sys.stderr)
            rc = 2
    return rc
