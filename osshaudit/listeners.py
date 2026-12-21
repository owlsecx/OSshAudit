

from __future__ import annotations
from .deps import Any, Dict, List, Optional, Path, os, re, shutil, socket, subprocess
from .config import CONFIG
from .finding_model import finding
from .sshd_parser import SshdConfig, _read_text

# ═══════════════════════════════════════════════════════════════
# MODULE 6 — LISTENING SSH SOCKETS
# ═══════════════════════════════════════════════════════════════

_TCP_LISTEN = "0A"

def _hex_ip(h: str) -> str:
    try:
        if len(h) == 8:
            return socket.inet_ntop(socket.AF_INET, bytes.fromhex(h)[::-1])
        if len(h) == 32:
            raw = bytes.fromhex(h)
            words = b"".join(raw[i:i + 4][::-1] for i in range(0, 16, 4))
            return socket.inet_ntop(socket.AF_INET6, words)
    except (ValueError, OSError):
        pass
    return h

def _inode_to_proc() -> Dict[str, str]:
    """Map socket inode → 'pid/comm' (best-effort, needs root for others)."""
    out: Dict[str, str] = {}
    try:
        pids = [p for p in os.listdir("/proc") if p.isdigit()]
    except OSError:
        return out
    for pid in pids:
        fd_dir = f"/proc/{pid}/fd"
        try:
            fds = os.listdir(fd_dir)
        except OSError:
            continue
        comm = ""
        for fd in fds:
            try:
                link = os.readlink(f"{fd_dir}/{fd}")
            except OSError:
                continue
            if link.startswith("socket:["):
                if not comm:
                    try:
                        with open(f"/proc/{pid}/comm", encoding="utf-8") as f:
                            comm = f.read().strip()
                    except OSError:
                        comm = "?"
                out[link[8:-1]] = f"{pid}/{comm}"
    return out

def listening_from_proc() -> List[Dict[str, Any]]:
    socks: List[Dict[str, Any]] = []
    inode_map: Optional[Dict[str, str]] = None
    for fname, fam in (("/proc/net/tcp", "ipv4"), ("/proc/net/tcp6", "ipv6")):
        txt, _e = _read_text(Path(fname))
        if not txt:
            continue
        for ln in txt.splitlines()[1:]:
            parts = ln.split()
            if len(parts) < 10 or parts[3] != _TCP_LISTEN:
                continue
            ip_h, port_h = parts[1].split(":")
            if inode_map is None:
                inode_map = _inode_to_proc()
            socks.append({"family": fam, "addr": _hex_ip(ip_h), "port": int(port_h, 16),
                          "process": inode_map.get(parts[9], ""), "source": "/proc"})
    return socks

def listening_from_ss() -> List[Dict[str, Any]]:
    exe = shutil.which("ss")
    cmd = [exe, "-H", "-ltnp"] if exe else None
    if not cmd:
        exe = shutil.which("netstat")
        if not exe:
            return []
        cmd = [exe, "-ltnp"]
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=5)
    except (OSError, subprocess.TimeoutExpired):
        return []
    out = []
    for ln in r.stdout.splitlines():
        if "LISTEN" not in ln and "ss" not in os.path.basename(cmd[0]):
            continue
        cols = ln.split()
        local = next((c for c in cols if re.search(r":\d+$", c) and c != "*:*"), "")
        if not local:
            continue
        addr, _, port = local.rpartition(":")
        proc = ""
        m = re.search(r'users:\(\("([^"]+)",pid=(\d+)', ln)
        if m:
            proc = f"{m.group(2)}/{m.group(1)}"
        else:
            m = re.search(r"(\d+)/(\S+)\s*$", ln)
            if m:
                proc = f"{m.group(1)}/{m.group(2)}"
        try:
            out.append({"family": "ipv6" if ":" in addr.strip("[]") else "ipv4",
                        "addr": addr.strip("[]") or "*", "port": int(port),
                        "process": proc, "source": os.path.basename(cmd[0])})
        except ValueError:
            continue
    return out

def check_listening(sshd_path: Optional[str] = None) -> Dict[str, Any]:
    res: Dict[str, Any] = {"sockets": [], "ssh": [], "findings": [], "source": ""}
    socks = listening_from_ss()
    if not socks:
        socks = listening_from_proc()
    res["sockets"] = socks
    res["source"] = socks[0]["source"] if socks else "none"
    cfg_ports = {22}
    try:
        cfg = SshdConfig(sshd_path or CONFIG["sshd_config"]).load()
        if cfg.loaded:
            cfg_ports = {int(t) for p in cfg.get_all("Port") or ["22"] for t in p.split() if t.isdigit()} or {22}
    except Exception:
        pass
    ssh_names = ("sshd", "dropbear", "ssh")
    for s in socks:
        pname = s["process"].split("/")[-1] if s["process"] else ""
        if s["port"] in cfg_ports or any(pname.startswith(n) for n in ssh_names):
            res["ssh"].append(s)
    if not socks:
        res["findings"].append(finding("exposure", "listen-unknown", "info",
                                       "Could not enumerate listening sockets",
                                       "ss/netstat unavailable and /proc/net not readable.", "", ""))
        return res
    if not res["ssh"]:
        res["findings"].append(finding("exposure", "no-ssh-listener", "pass",
                                       "No SSH listener detected on this host", "", "",
                                       f"checked ports {sorted(cfg_ports)}"))
        return res
    for s in res["ssh"]:
        wildcard = s["addr"] in ("0.0.0.0", "::", "*", "0:0:0:0:0:0:0:0")
        loop = s["addr"].startswith("127.") or s["addr"] in ("::1",)
        ev = f"{s['addr']}:{s['port']} {s['process']}".strip()
        if wildcard:
            res["findings"].append(finding("exposure", "listen-wild", "low",
                                           f"SSH listening on all {s['family']} interfaces (:{s['port']})",
                                           "Reachable from every network the host is attached to; "
                                           "ensure a host firewall limits sources.",
                                           "Restrict with ListenAddress or firewall rules.", ev))
        elif loop:
            res["findings"].append(finding("exposure", "listen-loop", "pass",
                                           f"SSH bound to loopback only (:{s['port']})", "", "", ev))
        else:
            res["findings"].append(finding("exposure", "listen-specific", "pass",
                                           f"SSH bound to {s['addr']}:{s['port']}", "", "", ev))
        if s["port"] not in cfg_ports:
            res["findings"].append(finding("exposure", "listen-mismatch", "medium",
                                           f"SSH-like process on unexpected port {s['port']}",
                                           "Port is not declared in sshd_config — a second daemon "
                                           "or a rogue/back-door listener?",
                                           "Identify the process and stop it if unauthorised.", ev))
    return res
