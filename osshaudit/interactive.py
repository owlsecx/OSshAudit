

from __future__ import annotations
from .compare import DIFF_FORMATS, compare_reports, read_report, render_comparison
from .accepted import accepted_text
from .presence import denied_notes
from .accepted import load_accepted
from .accepted import apply_accepted
from .presence import path_is_file
from .deps import Any, Dict, List, Path, datetime
from .audit import add_module, new_report, run_audit
from .banner_probe import _VERSION_RISKS, probe_banner
from .baseline import default_baseline_path, diff_baseline, diff_to_text, load_baseline, render_diff, save_baseline
from .config import CONFIG, _BASELINE_DIR, _CONFIG_FILE, _DEFAULT_CONFIG, is_root, save_config
from .constants import __author__, __version__, __website__
from .export import offer_export, offer_save
from .finding_model import CATEGORIES, sev_label
from .knowledge import CIPHERS, HOSTKEY_ALGS, KEX, MACS
from .render import render_authkeys, render_banner, render_client, render_findings, render_hostkeys, render_listen, render_report, render_score, render_sshd_summary, summary_text, top_actions
from .sshd_eval import remediation_snippet
from .ui import C, ask, color, confirm, err, hint, info, menu_choice, ok, print_header, section, table, warn, wrap_print

# ═══════════════════════════════════════════════════════════════
# INTERACTIVE MODULES
# ═══════════════════════════════════════════════════════════════

_LAST: Dict[str, Any] = {"report": None}

def _remember(rep: Dict[str, Any]) -> None:
    _LAST["report"] = rep

def _root_hint() -> None:
    if not is_root():
        hint("Tip: run with sudo for complete results (other users' keys, host private keys).")

def _without_accepted(rep: Dict[str, Any]) -> Dict[str, Any]:
    """Leave out what the list of the settings accepts, and say what could not be read."""
    if CONFIG.get("accept_file"):
        try:
            rep = apply_accepted(rep, load_accepted(CONFIG["accept_file"]))
        except (OSError, ValueError) as e:
            err("Accepted list not used: " + str(e))
    for note in denied_notes():
        warn(note)
    return rep


def module_full() -> None:
    print_header("Full Local SSH Audit")
    _root_hint()
    host = ""
    if confirm("Also probe a live SSH banner?", False):
        host = ask("Host", "127.0.0.1")
    port = _ask_port() if host else None
    mods = ["sshd", "hostkeys", "authkeys", "client", "listen"] + (["banner"] if host else [])
    rep = _without_accepted(run_audit(mods, banner_host=host or None, port=port))
    _remember(rep)
    render_report(rep, verbose=True)
    _actions(rep)
    print(accepted_text(rep), end="")
    offer_export(rep, "full")

def _actions(rep: Dict[str, Any]) -> None:
    acts = top_actions(rep)
    if acts:
        section("Top priority actions")
        for i, f in enumerate(acts, 1):
            print(f"  {color(str(i) + '.', C.CYAN)} {sev_label(f['severity'])} {f['title']}")
            wrap_print("→ " + f["fix"], indent=8, clr=C.GREEN)

def _ask_port() -> int:
    v = ask("Port", str(CONFIG.get("default_port", 22)))
    try:
        p = int(v)
        if 0 < p < 65536:
            return p
    except ValueError:
        pass
    warn("Invalid port — using 22.")
    return 22

def module_sshd() -> None:
    print_header("sshd_config Hardening Audit")
    path = ask("sshd_config path", CONFIG["sshd_config"])
    rep = _without_accepted(run_audit(["sshd"], sshd_path=path))
    _remember(rep)
    mod = rep["modules"]["sshd"]
    if not mod.get("loaded"):
        err(f"Could not read {path}: {'; '.join(mod.get('errors', [])) or 'unknown error'}")
        hint("Use sudo, or point to a copy of the file.")
        return
    render_sshd_summary(mod)
    render_findings(rep["findings"], show_pass=confirm("Show passed checks too?", True))
    render_score(rep)
    _actions(rep)
    if confirm("Show suggested hardening drop-in?", True):
        snip = remediation_snippet(rep["findings"])
        section("Suggested /etc/ssh/sshd_config.d/00-osshaudit-hardening.conf")
        for ln in snip.splitlines():
            print("  │ " + color(ln, C.GREEN if not ln.startswith("#") else C.DIM))
        offer_save(snip, "00-osshaudit-hardening.conf")
    print(accepted_text(rep), end="")
    offer_export(rep, "sshd")

def module_hostkeys() -> None:
    print_header("Host Key Inventory")
    _root_hint()
    rep = _without_accepted(run_audit(["hostkeys"]))
    _remember(rep)
    render_hostkeys(rep["modules"]["hostkeys"])
    render_findings(rep["findings"])
    render_score(rep)
    print(accepted_text(rep), end="")
    offer_export(rep, "hostkeys")

def module_authkeys() -> None:
    print_header("Authorized Keys Audit")
    _root_hint()
    extra = ask("Extra authorized_keys file to include (blank = none)", "")
    extra_l = [extra] if extra else None
    if extra and not path_is_file(Path(extra).expanduser()):
        warn(f"{extra} not found — ignoring.")
        extra_l = None
    rep = _without_accepted(run_audit(["authkeys"], extra_keys=extra_l))
    _remember(rep)
    render_authkeys(rep["modules"]["authkeys"])
    render_findings(rep["findings"])
    render_score(rep)
    print(accepted_text(rep), end="")
    offer_export(rep, "authkeys")

def module_client() -> None:
    print_header("SSH Client Configuration Audit")
    paths = [CONFIG["ssh_config"], str(Path.home() / ".ssh" / "config")]
    extra = ask("Additional client config file (blank = none)", "")
    if extra:
        paths.append(extra)
    rep = _without_accepted(run_audit(["client"], client_paths=paths))
    _remember(rep)
    render_client(rep["modules"]["client"])
    render_findings(rep["findings"])
    render_score(rep)
    print(accepted_text(rep), end="")
    offer_export(rep, "client")

def module_banner() -> None:
    print_header("Live SSH Banner Probe")
    hint("Reads the server identification string only — no key exchange, no login attempts.")
    hint("Probe only hosts you own or are authorised to assess.")
    host = ask("Host", "127.0.0.1")
    if not host:
        err("No host given."); return
    ports_s = ask("Port(s), comma separated", str(CONFIG.get("default_port", 22)))
    ports: List[int] = []
    for t in ports_s.split(","):
        t = t.strip()
        if t.isdigit() and 0 < int(t) < 65536:
            ports.append(int(t))
    if not ports:
        err("No valid port."); return
    rep = new_report()
    for p in ports[:16]:
        info(f"Connecting to {host}:{p} (timeout {CONFIG['timeout']}s) ...")
        res = probe_banner(host, p)
        add_module(rep, "banner" if len(ports) == 1 else f"banner:{p}", res)
        render_banner(res)
    _remember(rep)
    render_findings(rep["findings"])
    print(accepted_text(rep), end="")
    offer_export(rep, "banner")

def module_listen() -> None:
    print_header("Listening SSH Sockets")
    rep = _without_accepted(run_audit(["listen"]))
    _remember(rep)
    mod = rep["modules"]["listen"]
    render_listen(mod)
    if confirm("Show all listening TCP sockets?", False):
        rows = [[s["family"], s["addr"], str(s["port"]), s["process"] or "?"]
                for s in sorted(mod.get("sockets", []), key=lambda x: x["port"])]
        table(["Family", "Address", "Port", "Process"], rows)
    render_findings(rep["findings"])
    if mod.get("ssh") and confirm("Probe banner of local SSH listener(s)?", True):
        for s in mod["ssh"][:4]:
            addr = "127.0.0.1" if s["addr"] in ("0.0.0.0", "*") else ("::1" if s["addr"] == "::" else s["addr"])
            res = probe_banner(addr, s["port"])
            render_banner(res)
            render_findings(res["findings"], title="Banner findings")
    print(accepted_text(rep), end="")
    offer_export(rep, "listen")

def module_baseline() -> None:
    print_header("Baseline / Diff")
    opts = {"1": "Create baseline from a fresh local audit",
            "2": "Compare fresh audit against a baseline",
            "3": "Create baseline from last report",
            "4": "List saved baselines",
            "B": "Back"}
    ch = menu_choice(opts)
    if ch in (None, "B"):
        return
    if ch == "4":
        try:
            files = sorted(_BASELINE_DIR.glob("*.json"))
        except OSError:
            files = []
        if not files:
            info(f"No baselines in {_BASELINE_DIR}")
        for f in files:
            print(f"  │ {f}  " + color(datetime.fromtimestamp(f.stat().st_mtime).strftime("%Y-%m-%d %H:%M"), C.DIM))
        return
    if ch == "3":
        rep = _LAST.get("report")
        if not rep:
            warn("No report in this session yet."); return
    else:
        rep = _without_accepted(run_audit(["sshd", "hostkeys", "authkeys", "client", "listen"]))
        _remember(rep)
    if ch in ("1", "3"):
        path = ask("Baseline path", str(default_baseline_path()))
        p = save_baseline(rep, path)
        if p:
            ok(f"Baseline saved → {p}")
        return
    path = ask("Baseline path", str(default_baseline_path()))
    base = load_baseline(path)
    if not base:
        return
    d = diff_baseline(base, rep)
    render_diff(d)
    offer_save(diff_to_text(d), f"osshaudit-diff-{datetime.now():%Y%m%d-%H%M%S}.txt")

def module_export_last() -> None:
    print_header("Export Last Report")
    rep = _LAST.get("report")
    if not rep:
        warn("No report yet — run an audit first.")
        return
    info(f"Last report: {rep.get('generated')}  modules: {', '.join(rep['modules'])}")
    print()
    for ln in summary_text(rep).splitlines():
        print("  │ " + ln)
    offer_export(rep)

def module_compare() -> None:
    print_header("Compare two reports")
    info("Two JSON reports of OSshAudit; a line that only moved is no difference.")
    old = ask("Older report")
    new = ask("Newer report") if old else ""
    if not new:
        err("No path entered.")
        return
    try:
        diff = compare_reports(read_report(old), read_report(new))
    except (OSError, ValueError) as e:
        err(str(e))
        return
    render_comparison(diff)
    offer_save(DIFF_FORMATS["html"](diff), "osshaudit-comparison.html")


def module_settings() -> None:
    while True:
        print_header("Settings")
        keys = list(_DEFAULT_CONFIG)
        for i, k in enumerate(keys, 1):
            print(f"  {color(f'[{i}]', C.GREEN)}  {k:<15} {color(str(CONFIG[k])[:60], C.CYAN)}")
        print(f"  {color('[R]', C.YELLOW)}  Reset defaults")
        print(f"  {color('[B]', C.RED)}  Back")
        ch = ask("Choose").upper()
        if ch in ("B", ""):
            return
        if ch == "R":
            CONFIG.clear(); CONFIG.update(_DEFAULT_CONFIG)
            save_config(CONFIG); ok("Defaults restored."); continue
        if not ch.isdigit() or not 1 <= int(ch) <= len(keys):
            err("Invalid choice."); continue
        k = keys[int(ch) - 1]
        cur = CONFIG[k]
        if isinstance(cur, bool):
            CONFIG[k] = not cur
        else:
            v = ask(f"New value for {k}", str(cur))
            try:
                if isinstance(cur, float):
                    nv: Any = float(v)
                    if not 0.5 <= nv <= 15:
                        raise ValueError("timeout must be 0.5–15s")
                elif isinstance(cur, int):
                    nv = int(v)
                    if k == "default_port" and not 0 < nv < 65536:
                        raise ValueError("port must be 1–65535")
                    if k == "min_rsa_bits" and not 1024 <= nv <= 16384:
                        raise ValueError("bits must be 1024–16384")
                else:
                    nv = v
                CONFIG[k] = nv
            except ValueError as e:
                err(f"Invalid value: {e}"); continue
            if k == "save_dir":
                try:
                    Path(CONFIG[k]).expanduser().mkdir(parents=True, exist_ok=True)
                    ok(f"Save dir → {Path(CONFIG[k]).expanduser().resolve()}")
                except OSError as e:
                    err(f"Cannot create directory: {e}")
        if save_config(CONFIG):
            ok(f"{k} = {CONFIG[k]}")

def module_about() -> None:
    print_header("About OSshAudit")
    print()
    info(f"Version : {__version__}  — Professional Edition")
    info(f"Author  : {__author__}")
    info(f"Website : {__website__}")
    info(f"Config  : {_CONFIG_FILE}")
    info(f"Root    : {'yes' if is_root() else 'no'}")
    print()
    section("Scoring model (weights)")
    for cat, (name, w) in CATEGORIES.items():
        print(f"  │ {name:<24} {color('■' * w, C.CYAN)} {w}")
    print()
    section("Algorithm database")
    print(f"  │ {len(CIPHERS)} ciphers · {len(MACS)} MACs · {len(KEX)} KEX · "
          f"{len(HOSTKEY_ALGS)} host-key algorithms · {len(_VERSION_RISKS)} version-risk rules")
    print()
    hint("OSshAudit is read-only: it never edits configs and never attempts SSH logins.")
    hint("A critical finding caps the grade at D; ≥4 high findings cap it at C.")
    hint("For password-strength testing of your own hosts use OBruteSSH (separate tool).")
