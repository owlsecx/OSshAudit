

from __future__ import annotations
from .presence import path_entries, path_is_dir, path_is_file
from .deps import Any, Dict, List, Optional, Path, base64, os, re, stat, struct
from .authorized_keys import _perm_issues
from .config import CONFIG
from .finding_model import finding
from .key_parser import _read_ssh_string
from .knowledge import CIPHERS, HOSTKEY_ALGS, KEX, MACS, classify_alg
from .sshd_parser import _bool, _read_text, _resolve_include, file_mode_str, split_config_line

# ═══════════════════════════════════════════════════════════════
# MODULE 4 — CLIENT CONFIGURATION AUDIT (ssh_config)
# ═══════════════════════════════════════════════════════════════

def parse_client_config(path: Path, depth: int = 0) -> Dict[str, Any]:
    """
    Parse ssh_config into Host blocks. Returns {"path", "ok", "error",
    "blocks": [{"hosts": "...", "where": "...", "values": {k: v}}]}.
    """
    res: Dict[str, Any] = {"path": str(path), "ok": False, "error": "", "blocks": []}
    txt, e = _read_text(path)
    if txt is None:
        res["error"] = e
        return res
    res["ok"] = True
    cur = {"hosts": "*(global)", "where": f"{path.name}:0", "values": {}}
    res["blocks"].append(cur)
    for no, raw in enumerate(txt.splitlines(), 1):
        key, args = split_config_line(raw)
        if not key:
            continue
        lk = key.lower()
        if lk in ("host", "match"):
            cur = {"hosts": ("Match " if lk == "match" else "") + " ".join(args),
                   "where": f"{path.name}:{no}", "values": {}}
            res["blocks"].append(cur)
            continue
        if lk == "include" and depth < 4:
            base = path.parent if path.is_absolute() else Path.home() / ".ssh"
            for pat in args:
                for inc in _resolve_include(pat, base):
                    sub = parse_client_config(inc, depth + 1)
                    for b in sub["blocks"]:
                        if b["values"]:
                            res["blocks"].append(b)
            continue
        cur["values"].setdefault(lk, " ".join(args))
    return res

def _client_block_findings(blk: Dict[str, Any], src: str) -> List[Dict[str, str]]:
    out: List[Dict[str, str]] = []
    v = blk["values"]
    scope = blk["hosts"]
    is_global = scope.startswith("*")
    where = f"{src} [{scope}] @ {blk['where']}"
    shk = v.get("stricthostkeychecking", "").lower()
    if shk == "no" or shk == "off":
        out.append(finding("client", "strict-hostkey", "high" if is_global else "medium",
                           f"StrictHostKeyChecking no for '{scope}'",
                           "Host keys are never verified — trivial man-in-the-middle.",
                           "Use 'StrictHostKeyChecking accept-new' or 'ask'.", where))
    ukh = v.get("userknownhostsfile", "")
    if ukh.strip() == "/dev/null":
        out.append(finding("client", "knownhosts-null", "medium",
                           f"UserKnownHostsFile /dev/null for '{scope}'",
                           "Host keys are discarded every time; combined with relaxed checking "
                           "this disables MITM protection.", "Remove the override.", where))
    if _bool(v.get("forwardagent", "")):
        out.append(finding("client", "forward-agent", "high" if is_global else "low",
                           f"ForwardAgent yes for '{scope}'",
                           "Root on any destination host can use your agent to authenticate "
                           "as you elsewhere.", "Use 'ProxyJump' instead of agent forwarding.", where))
    if _bool(v.get("forwardx11trusted", "")):
        out.append(finding("client", "x11-trusted", "medium", f"ForwardX11Trusted yes for '{scope}'",
                           "Remote X clients get full access to your display.",
                           "Set 'ForwardX11Trusted no'.", where))
    elif _bool(v.get("forwardx11", "")):
        out.append(finding("client", "x11", "low", f"ForwardX11 yes for '{scope}'", "",
                           "Enable X11 forwarding per-host only when required.", where))
    if _bool(v.get("hashknownhosts", "")) is False and "hashknownhosts" in v:
        out.append(finding("client", "hash-knownhosts", "low", "HashKnownHosts disabled",
                           "Plain-text known_hosts reveals your SSH targets to an attacker who "
                           "steals the file.", "Set 'HashKnownHosts yes'.", where))
    if v.get("verifyhostkeydns", "").lower() == "yes":
        out.append(finding("client", "sshfp", "pass", "VerifyHostKeyDNS enabled", "", "", where))
    if _bool(v.get("permitlocalcommand", "")):
        out.append(finding("client", "localcommand", "low", f"PermitLocalCommand yes for '{scope}'",
                           "LocalCommand runs on your machine after connecting.", "", where))
    if v.get("protocol", "").replace(" ", "") in ("1", "1,2", "2,1"):
        out.append(finding("client", "protocol1", "high", "Client allows SSH protocol 1", "",
                           "Remove 'Protocol' or set it to 2.", where))
    for key, table_, what in (("ciphers", CIPHERS, "ciphers"), ("macs", MACS, "MACs"),
                              ("kexalgorithms", KEX, "KEX"),
                              ("hostkeyalgorithms", HOSTKEY_ALGS, "host-key algs"),
                              ("pubkeyacceptedalgorithms", HOSTKEY_ALGS, "pubkey algs")):
        if key in v:
            algs = [a for a in re.split(r"[,\s]+", v[key].lstrip("+^")) if a]
            if v[key].startswith("-"):
                continue
            bad = [a for a in algs if classify_alg(table_, a) in ("weak", "broken")]
            if bad:
                out.append(finding("client", f"client-{key}", "medium",
                                   f"Client enables weak {what}: {', '.join(bad)} ('{scope}')",
                                   "Weak algorithms enable downgrade when talking to old servers.",
                                   "Limit legacy algorithms to the specific Host that needs them.",
                                   where))
    if v.get("passwordauthentication", "").lower() == "yes" and is_global:
        out.append(finding("client", "client-password", "info", "Client prefers password auth globally",
                           "", "Use keys; enable passwords per-host if needed.", where))
    idf = v.get("identityfile", "")
    if idf and re.search(r"id_dsa", idf):
        out.append(finding("client", "client-dsa", "medium", f"DSA identity configured ({idf})", "",
                           "Generate an Ed25519 key.", where))
    return out

def audit_client_configs(paths: Optional[List[str]] = None) -> Dict[str, Any]:
    if paths is None:
        paths = [CONFIG["ssh_config"], str(Path.home() / ".ssh" / "config")]
    res: Dict[str, Any] = {"files": [], "findings": [], "identities": []}
    for p in paths:
        pp = Path(p).expanduser()
        pc = parse_client_config(pp)
        res["files"].append({"path": str(pp), "ok": pc["ok"], "error": pc["error"],
                             "blocks": len(pc["blocks"])})
        if not pc["ok"]:
            continue
        for blk in pc["blocks"]:
            res["findings"] += _client_block_findings(blk, pp.name)
        if str(pp).startswith(str(Path.home())):
            res["findings"] += _perm_issues(pp, os.getuid() if hasattr(os, "getuid") else -1,
                                            "~/.ssh/config", 0o022)
    res["identities"] = _audit_identities(res["findings"])
    if not any(f["ok"] for f in res["files"]):
        res["findings"].append(finding("client", "no-client-config", "info",
                                       "No ssh client configuration files found", "", "", ""))
    elif not any(f["severity"] in ("critical", "high", "medium", "low") for f in res["findings"]):
        res["findings"].append(finding("client", "client-ok", "pass",
                                       "Client configuration has no risky settings", "", "", ""))
    return res

def _audit_identities(fnd: List[Dict[str, str]]) -> List[Dict[str, Any]]:
    """Inspect the current user's private keys (permissions & passphrase presence)."""
    out: List[Dict[str, Any]] = []
    d = Path.home() / ".ssh"
    try:
        files = sorted(path_entries(d)) if path_is_dir(d) else []
    except OSError:
        files = []
    for p in files:
        if p.suffix == ".pub" or not path_is_file(p) or p.name in (
                "config", "known_hosts", "known_hosts.old", "authorized_keys", "authorized_keys2"):
            continue
        head, _e = _read_text(p)
        if not head or "PRIVATE KEY" not in head[:200]:
            continue
        rec = {"file": str(p), "mode": file_mode_str(p), "encrypted": None, "format": ""}
        if "OPENSSH PRIVATE KEY" in head:
            rec["format"] = "openssh"
            try:
                body = "".join(l for l in head.splitlines() if "-----" not in l)
                blob = base64.b64decode(body)
                if blob.startswith(b"openssh-key-v1\x00"):
                    cipher, _o = _read_ssh_string(blob, 15)
                    rec["encrypted"] = cipher != b"none"
            except (ValueError, struct.error):
                pass
        else:
            rec["format"] = "pem"
            rec["encrypted"] = "ENCRYPTED" in head
        if "DSA PRIVATE KEY" in head:
            fnd.append(finding("client", "id-dsa", "medium", f"DSA private key {p.name}", "",
                               "Replace with Ed25519.", str(p)))
        if rec["encrypted"] is False:
            fnd.append(finding("client", "id-unencrypted", "low", f"Private key {p.name} has no passphrase",
                               "Anyone who copies the file can use it.",
                               f"ssh-keygen -p -f {p}", str(p)))
        try:
            if stat.S_IMODE(p.stat().st_mode) & 0o077:
                fnd.append(finding("client", "id-perms", "high",
                                   f"Private key {p.name} readable by others ({rec['mode']})",
                                   "ssh refuses to use it and other users may copy it.",
                                   f"chmod 600 {p}", str(p)))
        except OSError:
            pass
        out.append(rec)
    return out
