

from __future__ import annotations
from .presence import path_is_dir, path_is_file
from .deps import Any, Dict, List, Optional, Path, Tuple, os, pwd, re, stat
from .config import CONFIG, is_root
from .finding_model import finding
from .host_keys import _owner_name
from .key_parser import parse_pubkey_line
from .sshd_parser import SshdConfig, _read_text, file_mode_str

# ═══════════════════════════════════════════════════════════════
# MODULE 3 — AUTHORIZED KEYS AUDIT
# ═══════════════════════════════════════════════════════════════

_RISKY_OPTS = {
    "environment": ("medium", "sets environment variables (honoured only with PermitUserEnvironment)"),
    "permitopen": ("info", "limits port forwarding destinations"),
    "tunnel": ("medium", "forces a tun device"),
    "agent-forwarding": ("low", "re-enables agent forwarding under 'restrict'"),
    "port-forwarding": ("low", "re-enables port forwarding under 'restrict'"),
    "x11-forwarding": ("low", "re-enables X11 forwarding under 'restrict'"),
    "pty": ("info", "re-enables PTY allocation under 'restrict'"),
    "user-rc": ("low", "re-enables ~/.ssh/rc execution under 'restrict'"),
}

_SHELL_LIKE = {"/bin/sh", "/bin/bash", "/bin/zsh", "/usr/bin/bash", "/usr/bin/zsh",
               "/bin/dash", "/usr/bin/fish", "/bin/ksh", "/usr/bin/sh", "/bin/tcsh"}

def list_accounts(all_users: bool = True) -> List[Dict[str, Any]]:
    """Enumerate local accounts with a home directory. Graceful on non-POSIX."""
    out: List[Dict[str, Any]] = []
    seen = set()
    if pwd is not None:
        try:
            for p in pwd.getpwall():
                if p.pw_dir in seen or not p.pw_dir or p.pw_dir in ("/", "/nonexistent"):
                    continue
                if not all_users and p.pw_uid != os.getuid():
                    continue
                if p.pw_uid != 0 and p.pw_uid < 1000 and not os.path.isdir(os.path.join(p.pw_dir, ".ssh")):
                    continue
                seen.add(p.pw_dir)
                out.append({"user": p.pw_name, "uid": p.pw_uid, "gid": p.pw_gid,
                            "home": p.pw_dir, "shell": p.pw_shell})
        except Exception:
            pass
    if not out:
        h = str(Path.home())
        out.append({"user": os.environ.get("USER", "me"), "uid": getattr(os, "getuid", lambda: -1)(),
                    "gid": -1, "home": h, "shell": os.environ.get("SHELL", "")})
    return out

def _authkeys_paths(acct: Dict[str, Any], pattern: str) -> List[Path]:
    paths = []
    for tok in (pattern or ".ssh/authorized_keys").split():
        if tok.lower() == "none":
            continue
        t = tok.replace("%h", acct["home"]).replace("%u", acct["user"]).replace("%U", str(acct["uid"]))
        t = t.replace("%%", "%")
        p = Path(t) if t.startswith("/") else Path(acct["home"]) / t
        paths.append(p)
    return paths

def _perm_issues(path: Path, owner_uid: int, label: str, strict_bits: int) -> List[Dict[str, str]]:
    out = []
    try:
        st = path.stat()
    except (OSError, ValueError):
        return out
    mode = stat.S_IMODE(st.st_mode)
    if mode & 0o002:
        out.append(finding("authkeys", "perm-world", "critical",
                           f"{label} is world-writable ({oct(mode)})",
                           "Any local user can plant a key or tamper with the path and log in as "
                           "this account. (sshd StrictModes would usually refuse it.)",
                           f"chmod o-w {path}", str(path)))
    elif mode & strict_bits:
        out.append(finding("authkeys", "perm-loose", "medium",
                           f"{label} permissions too open ({oct(mode)})",
                           "Group-writable SSH paths let group members add keys.",
                           f"chmod {'700' if path_is_dir(path) else '600'} {path}", str(path)))
    if owner_uid >= 0 and st.st_uid not in (owner_uid, 0):
        out.append(finding("authkeys", "perm-owner", "high",
                           f"{label} owned by another user ({_owner_name(st.st_uid)})",
                           "A different account controls this path.",
                           f"chown {owner_uid} {path}", str(path)))
    return out

def audit_authorized_keys(all_users: Optional[bool] = None,
                          sshd_path: Optional[str] = None,
                          extra_files: Optional[List[str]] = None) -> Dict[str, Any]:
    if all_users is None:
        all_users = bool(CONFIG.get("scan_all_users", True))
    res: Dict[str, Any] = {"accounts": [], "keys": [], "findings": [], "errors": [],
                           "root": is_root()}
    pattern = ".ssh/authorized_keys .ssh/authorized_keys2"
    try:
        cfg = SshdConfig(sshd_path or CONFIG["sshd_config"]).load()
        if cfg.loaded:
            pattern = cfg.get("AuthorizedKeysFile")
    except Exception:
        pass
    targets: List[Tuple[Dict[str, Any], Path]] = []
    for acct in list_accounts(all_users):
        for p in _authkeys_paths(acct, pattern):
            targets.append((acct, p))
    for ef in extra_files or []:
        targets.append(({"user": "(file)", "uid": -1, "gid": -1, "home": str(Path(ef).parent),
                         "shell": ""}, Path(ef).expanduser()))
    fp_map: Dict[str, List[str]] = {}
    denied = 0
    for acct, path in targets:
        try:
            exists = path_is_file(path)
        except PermissionError:
            denied += 1
            continue
        except OSError:
            continue
        if not exists:
            continue
        a_rec = {"user": acct["user"], "file": str(path), "keys": 0, "mode": file_mode_str(path)}
        if acct["uid"] >= 0:
            res["findings"] += _perm_issues(Path(acct["home"]), acct["uid"],
                                            f"Home of {acct['user']}", 0o020)
            res["findings"] += _perm_issues(path.parent, acct["uid"],
                                            f"{acct['user']}'s {path.parent.name}/", 0o077)
        res["findings"] += _perm_issues(path, acct["uid"], f"{acct['user']}'s {path.name}", 0o033)
        txt, e = _read_text(path)
        if txt is None:
            if "permission" in e:
                denied += 1
            res["errors"].append(f"{path}: {e}")
            continue
        if path.name == "authorized_keys2":
            res["findings"].append(finding("authkeys", "authkeys2-file", "medium",
                                           f"Legacy authorized_keys2 file for {acct['user']}",
                                           "Rarely reviewed; a classic place for persistence keys.",
                                           f"Merge into authorized_keys and delete {path}.", str(path)))
        for no, line in enumerate(txt.splitlines(), 1):
            k = parse_pubkey_line(line)
            if k is None:
                continue
            k["user"], k["file"], k["line"] = acct["user"], str(path), no
            a_rec["keys"] += 1
            res["keys"].append(k)
            if k.get("valid"):
                fp_map.setdefault(k["fp"], []).append(f"{acct['user']}:{path.name}:{no}")
            res["findings"] += _key_findings(k, acct)
        res["accounts"].append(a_rec)
    for fp, where in fp_map.items():
        users = {w.split(":")[0] for w in where}
        if len(where) > 1:
            sev = "medium" if len(users) > 1 else "low"
            res["findings"].append(finding(
                "authkeys", "dup-key", sev,
                f"Same key authorised {len(where)}× ({', '.join(sorted(users))})",
                "A single private key unlocks several accounts — its compromise has a "
                "larger blast radius and access becomes hard to attribute.",
                "Issue a distinct key per person/account.", f"{fp}  {'; '.join(where)}"))
    if denied and not res["root"]:
        res["findings"].append(finding("authkeys", "not-root", "info",
                                       f"{denied} path(s) unreadable — not running as root",
                                       "Other users' authorized_keys cannot be inspected.",
                                       "Re-run with sudo for a complete audit.", ""))
    if not res["keys"]:
        res["findings"].append(finding("authkeys", "no-keys", "info", "No authorized keys found",
                                       "No readable authorized_keys files contain keys.", "", ""))
    else:
        res["findings"].append(finding("authkeys", "summary", "pass" if not any(
            f["severity"] in ("critical", "high") for f in res["findings"]) else "info",
            f"{len(res['keys'])} key(s) across {len(res['accounts'])} file(s)", "", "", ""))
    return res

def _key_findings(k: Dict[str, Any], acct: Dict[str, Any]) -> List[Dict[str, str]]:
    out: List[Dict[str, str]] = []
    where = f"{k['file']}:{k['line']}"
    who = acct["user"]
    if not k.get("valid"):
        out.append(finding("authkeys", "invalid", "low", f"Unparseable key line for {who}",
                           k.get("error", ""), "Remove or fix the malformed line.", where))
        return out
    label = f"{k['family']} {k['bits'] or '?'}-bit key '{k['comment'] or '(no comment)'}' ({who})"
    if k["family"] == "DSA":
        out.append(finding("authkeys", "key-dsa", "high", f"Deprecated {label}",
                           "DSA keys are deprecated and rejected by modern OpenSSH.",
                           "Replace with an Ed25519 key: ssh-keygen -t ed25519", where))
    elif k["family"] == "RSA" and k["strength"] == "broken":
        out.append(finding("authkeys", "key-rsa-short", "high", f"Short {label}",
                           "RSA < 2048 bits is factorable.", "Replace with Ed25519 or RSA-4096.", where))
    elif k["family"] == "RSA" and k["strength"] == "weak":
        out.append(finding("authkeys", "key-rsa-weak", "low", f"Sub-recommended {label}",
                           f"Below the configured minimum of {CONFIG.get('min_rsa_bits')} bits.",
                           "Rotate to Ed25519.", where))
    elif k["family"] == "UNKNOWN":
        out.append(finding("authkeys", "key-unknown", "info", f"Unknown key type {k['type']} ({who})",
                           "", "", where))
    if not k["comment"]:
        out.append(finding("authkeys", "no-comment", "low", f"Key without comment for {who}",
                           "Uncommented keys cannot be attributed to a person or device, "
                           "which hinders access reviews.",
                           "Append 'user@device-YYYY' as the comment.", f"{where} {k['fp']}"))
    elif re.search(r"(root@|@localhost|@kali|@parrot|temp|test|backdoor)", k["comment"], re.I):
        out.append(finding("authkeys", "suspicious-comment", "low",
                           f"Suspicious key comment '{k['comment']}' ({who})",
                           "Generic/attack-distro comments often indicate test or planted keys.",
                           "Verify the key owner and remove if unknown.", where))
    opts = dict(k.get("options") or [])
    names = [o for o, _ in k.get("options") or []]
    if "command" in opts:
        cmd = opts["command"]
        sev = "info"
        if cmd.split()[0] in _SHELL_LIKE if cmd.split() else False:
            sev = "medium"
        out.append(finding("authkeys", "opt-command", sev, f"Forced command for {who}: {cmd[:60]}",
                           "Forced commands are good practice for automation keys; ensure the "
                           "command cannot be escaped (no shell, no SSH_ORIGINAL_COMMAND eval).",
                           "Pair with 'restrict' and 'from=' options.", where))
        if "restrict" not in names and not {"no-pty", "no-port-forwarding"} <= set(names):
            out.append(finding("authkeys", "opt-norestrict", "low",
                               f"Forced-command key for {who} not restricted",
                               "Without 'restrict' (or no-port-forwarding,no-agent-forwarding,"
                               "no-X11-forwarding,no-pty) the key can still open tunnels.",
                               "Prefix the key with 'restrict,command=\"...\"'.", where))
    if "from" in opts:
        src = opts["from"]
        if src.strip() in ("*", "*.*", "0.0.0.0/0"):
            out.append(finding("authkeys", "opt-from-any", "low", f"from=\"{src}\" allows any source ({who})",
                               "", "Restrict to specific hosts/CIDRs.", where))
        else:
            out.append(finding("authkeys", "opt-from", "pass", f"Source-restricted key for {who} (from={src[:40]})",
                               "", "", where))
    if "environment" in opts:
        lv, desc = _RISKY_OPTS["environment"]
        if re.search(r"LD_|PATH=|PYTHON|PERL5|BASH_ENV", opts["environment"]):
            lv = "high"
        out.append(finding("authkeys", "opt-environment", lv, f"environment= option for {who}",
                           desc, "Remove the environment option.", f"{where} {opts['environment'][:60]}"))
    for o in names:
        if o in _RISKY_OPTS and o != "environment" and o != "permitopen":
            lv, desc = _RISKY_OPTS[o]
            out.append(finding("authkeys", f"opt-{o}", lv, f"Option '{o}' on key for {who}", desc,
                               "Remove unless deliberately required.", where))
    if k.get("cert") or "cert-authority" in names:
        out.append(finding("authkeys", "cert-authority", "medium" if "principals" not in opts else "info",
                           f"Certificate authority trusted by {who}",
                           "Any certificate signed by this CA can log in; restrict with "
                           "principals=\"...\".", "Add principals= to the cert-authority line.", where))
    if who == "root" and "command" not in opts and "from" not in opts:
        out.append(finding("authkeys", "root-unrestricted", "medium",
                           f"Unrestricted key grants root access ({k['comment'] or k['fp'][:20]})",
                           "Direct root keys bypass sudo logging and per-user accountability.",
                           "Remove, or add from= and command= restrictions.", where))
    return out
