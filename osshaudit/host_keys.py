

from __future__ import annotations
from .presence import path_exists
from .deps import Any, Dict, List, Optional, Path, pwd, re, stat
from .config import CONFIG
from .finding_model import finding
from .key_parser import parse_pubkey_line, ssh_keygen_info
from .sshd_parser import SshdConfig, _read_text

# ═══════════════════════════════════════════════════════════════
# MODULE 2 — HOST KEY INVENTORY
# ═══════════════════════════════════════════════════════════════

def _owner_name(uid: int) -> str:
    if pwd is None:
        return str(uid)
    try:
        return pwd.getpwuid(uid).pw_name
    except KeyError:
        return str(uid)

def inventory_host_keys(ssh_dir: Optional[str] = None,
                        sshd_path: Optional[str] = None) -> Dict[str, Any]:
    """List host keys (public + private) under /etc/ssh and HostKey directives."""
    d = Path(ssh_dir or CONFIG["ssh_dir"]).expanduser()
    res: Dict[str, Any] = {"dir": str(d), "keys": [], "findings": [], "errors": []}
    candidates: Dict[str, Path] = {}
    try:
        for p in sorted(d.glob("ssh_host_*_key")):
            candidates[str(p)] = p
    except OSError as e:
        res["errors"].append(str(e))
    try:
        cfg = SshdConfig(sshd_path or CONFIG["sshd_config"]).load()
        for hk in cfg.get_all("HostKey"):
            p = Path(hk.split()[0]).expanduser()
            candidates.setdefault(str(p), p)
    except Exception:
        pass
    if not path_exists(d):
        res["findings"].append(finding("hostkeys", "dir-missing", "info",
                                       f"{d} does not exist", "OpenSSH server may not be installed.",
                                       "", str(d)))
        return res
    for priv in candidates.values():
        res["keys"].append(_inspect_host_key(priv, res["findings"]))
    if not candidates:
        res["findings"].append(finding("hostkeys", "none", "info", "No host keys found",
                                       f"No ssh_host_*_key files in {d}.",
                                       "Generate with 'ssh-keygen -A' if sshd is used.", str(d)))
    _host_key_summary(res)
    return res

def _inspect_host_key(priv: Path, fnd: List[Dict[str, str]]) -> Dict[str, Any]:
    pub = Path(str(priv) + ".pub")
    k: Dict[str, Any] = {"private": str(priv), "public": str(pub), "type": "?", "family": "?",
                         "bits": 0, "fp": "", "strength": "unknown", "priv_mode": "",
                         "priv_owner": "", "pub_exists": path_exists(pub), "priv_exists": path_exists(priv)}
    parsed = None
    if path_exists(pub):
        txt, e = _read_text(pub)
        if txt:
            parsed = parse_pubkey_line(txt.strip().splitlines()[0] if txt.strip() else "")
    if parsed and parsed.get("valid"):
        k.update({"type": parsed["type"], "family": parsed["family"], "bits": parsed["bits"],
                  "fp": parsed["fp"], "strength": parsed["strength"]})
    else:
        kg = ssh_keygen_info(pub if path_exists(pub) else priv)
        if kg:
            k.update({"family": kg["family"], "bits": kg["bits"], "fp": kg["fp"]})
            k["strength"] = _strength_for(kg["family"], kg["bits"])
        else:
            m = re.search(r"ssh_host_(\w+)_key", priv.name)
            if m:
                k["family"] = m.group(1).upper()
                k["strength"] = _strength_for(k["family"], 0)
    try:
        st = priv.stat()
        k["priv_mode"] = oct(stat.S_IMODE(st.st_mode))
        k["priv_owner"] = _owner_name(st.st_uid)
        if st.st_mode & 0o077 and st.st_mode & 0o007:
            fnd.append(finding("hostkeys", "priv-perms", "critical",
                               f"Host private key readable by others ({k['priv_mode']})",
                               "Any local user can steal the host key and impersonate this server.",
                               f"chmod 600 {priv}", str(priv)))
        elif st.st_mode & 0o037:
            fnd.append(finding("hostkeys", "priv-perms", "medium",
                               f"Host private key permissions loose ({k['priv_mode']})",
                               "Private host keys should be 0600 (or 0640 group ssh_keys).",
                               f"chmod 600 {priv}", str(priv)))
        if st.st_uid != 0:
            fnd.append(finding("hostkeys", "priv-owner", "high",
                               f"Host private key not owned by root ({k['priv_owner']})", "",
                               f"chown root:root {priv}", str(priv)))
    except FileNotFoundError:
        if k["pub_exists"]:
            fnd.append(finding("hostkeys", "orphan-pub", "info", f"Public key without private key: {pub.name}",
                               "Stale file; sshd cannot use it.", f"Remove {pub} or regenerate.", str(pub)))
    except PermissionError:
        k["priv_mode"] = "?"
    except OSError:
        pass
    fam, bits, name = k["family"], k["bits"], priv.name
    if fam == "DSA":
        fnd.append(finding("hostkeys", "dsa", "high", f"DSA host key present ({name})",
                           "DSA is limited to 1024 bits, disabled by default since OpenSSH 7.0 "
                           "and removed in 9.8.",
                           f"Remove the HostKey line and delete {priv}{{,.pub}}.", str(priv)))
    elif fam == "RSA" and bits and bits < 2048:
        fnd.append(finding("hostkeys", "rsa-short", "high", f"RSA host key only {bits} bits ({name})",
                           "RSA keys below 2048 bits are factorable with modest resources.",
                           f"ssh-keygen -t rsa -b 4096 -f {priv} -N ''", str(priv)))
    elif fam == "RSA" and bits and bits < int(CONFIG.get("min_rsa_bits", 3072)):
        fnd.append(finding("hostkeys", "rsa-medium", "low", f"RSA host key {bits} bits ({name})",
                           "NIST recommends ≥ 3072-bit RSA beyond 2030.",
                           f"ssh-keygen -t rsa -b 4096 -f {priv} -N ''", str(priv)))
    elif fam == "ECDSA":
        fnd.append(finding("hostkeys", "ecdsa", "info", f"ECDSA host key ({name})",
                           "NIST curves are acceptable; Ed25519 is preferred.", "", str(priv)))
    elif fam == "ED25519":
        fnd.append(finding("hostkeys", "ed25519", "pass", f"Ed25519 host key present ({name})",
                           "", "", str(priv)))
    return k

def _strength_for(family: str, bits: int) -> str:
    f = family.upper()
    if f == "DSA":
        return "broken"
    if f == "RSA":
        if not bits:
            return "unknown"
        return "broken" if bits < 2048 else ("weak" if bits < int(CONFIG.get("min_rsa_bits", 3072)) else "strong")
    if f.startswith("ED25519"):
        return "strong"
    if f.startswith("ECDSA"):
        return "ok"
    return "unknown"

def _host_key_summary(res: Dict[str, Any]) -> None:
    fams = {k["family"] for k in res["keys"]}
    if res["keys"] and "ED25519" not in fams:
        res["findings"].append(finding("hostkeys", "no-ed25519", "low", "No Ed25519 host key",
                                       "Ed25519 is fast, compact and immune to many implementation "
                                       "pitfalls of ECDSA/RSA.",
                                       "ssh-keygen -t ed25519 -f /etc/ssh/ssh_host_ed25519_key -N ''",
                                       ", ".join(sorted(fams))))
    fps: Dict[str, List[str]] = {}
    for k in res["keys"]:
        if k["fp"]:
            fps.setdefault(k["fp"], []).append(k["private"])
    for fp, paths in fps.items():
        if len(paths) > 1:
            res["findings"].append(finding("hostkeys", "dup-hostkey", "medium",
                                           "Same host key referenced twice", "", "",
                                           f"{fp}: {', '.join(paths)}"))
