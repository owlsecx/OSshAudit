

from __future__ import annotations
from .deps import Any, Dict, List, Optional, Tuple, re, socket, time
from .config import CONFIG
from .constants import __version__
from .finding_model import finding

# ═══════════════════════════════════════════════════════════════
# MODULE 5 — LIVE BANNER PROBE (identification string only)
# ═══════════════════════════════════════════════════════════════

_SSH_ID_RE = re.compile(r"^SSH-(\d+\.\d+)-(\S+)(?:\s+(.*))?$")

# (regex on software string, severity, note)
_VERSION_RISKS: List[Tuple[str, str, str]] = [
    (r"^OpenSSH_[1-6]\.", "high",
     "OpenSSH < 7.0 — end-of-life; multiple user-enumeration and memory-safety CVEs"),
    (r"^OpenSSH_7\.[0-6]", "medium",
     "OpenSSH 7.0–7.6 — vulnerable to username enumeration (CVE-2018-15473)"),
    (r"^OpenSSH_(7\.[7-9]|8\.[0-4])", "low",
     "OpenSSH 7.7–8.4 — outdated; scp client issues (CVE-2020-15778), consider upgrade"),
    (r"^OpenSSH_(8\.[5-9]|9\.[0-7])", "medium",
     "OpenSSH 8.5p1–9.7p1 — check for regreSSHion (CVE-2024-6387) patch level on glibc Linux"),
    (r"^OpenSSH_9\.[0-5]", "low",
     "OpenSSH < 9.6 — Terrapin prefix truncation (CVE-2023-48795) unless patched"),
    (r"^dropbear_(0\.|20(0\d|1\d))", "medium", "Old Dropbear release"),
    (r"^libssh[-_]0\.[0-7]", "high", "libssh < 0.8 — authentication bypass family (CVE-2018-10933)"),
    (r"^Cisco-1\.", "low", "Cisco SSH 1.x — embedded implementation, check vendor advisories"),
    (r"^ROSSSH", "low", "MikroTik RouterOS SSH — keep RouterOS current"),
]

def probe_banner(host: str, port: int = 22, timeout: Optional[float] = None) -> Dict[str, Any]:
    """
    TCP connect and read the SSH identification string. Sends our own
    identification line only after reading the server's, then closes —
    no key exchange, no authentication.
    """
    timeout = float(timeout if timeout is not None else CONFIG.get("timeout", 4.0))
    timeout = max(0.5, min(timeout, 15.0))
    res: Dict[str, Any] = {"host": host, "port": port, "ip": "", "open": False, "banner": "",
                           "pre_banner": [], "proto": "", "software": "", "comment": "",
                           "rtt_ms": 0.0, "error": "", "findings": []}
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except socket.gaierror:
        res["error"] = "DNS resolution failed"
        return res
    except (UnicodeError, OSError) as e:
        res["error"] = f"invalid host: {e}"
        return res
    last = ""
    for fam, typ, proto, _cn, addr in infos[:4]:
        s = socket.socket(fam, typ, proto)
        s.settimeout(timeout)
        t0 = time.time()
        try:
            s.connect(addr)
            res["open"] = True
            res["ip"] = addr[0]
            res["rtt_ms"] = round((time.time() - t0) * 1000, 1)
            data = b""
            deadline = time.time() + timeout
            while time.time() < deadline and len(data) < 8192:
                try:
                    chunk = s.recv(1024)
                except socket.timeout:
                    break
                if not chunk:
                    break
                data += chunk
                if re.search(rb"SSH-[^\r\n]*\r?\n", data):
                    break
            for ln in data.decode("latin-1", "replace").splitlines():
                if ln.startswith("SSH-"):
                    res["banner"] = ln.strip()
                    break
                if ln.strip():
                    res["pre_banner"].append(ln.strip()[:200])
            if res["banner"]:
                try:
                    s.sendall(f"SSH-2.0-OSshAudit_{__version__}\r\n".encode())
                except OSError:
                    pass
            break
        except socket.timeout:
            last = "connection timed out"
        except ConnectionRefusedError:
            last = "connection refused"
        except OSError as e:
            last = e.strerror or str(e)
        finally:
            try:
                s.close()
            except OSError:
                pass
    if not res["open"]:
        res["error"] = last or "unreachable"
        res["findings"].append(finding("exposure", "probe-closed", "info",
                                       f"{host}:{port} not reachable ({res['error']})", "", "",
                                       f"{host}:{port}"))
        return res
    analyse_banner(res)
    return res

def analyse_banner(res: Dict[str, Any]) -> None:
    b = res.get("banner", "")
    fnd = res["findings"]
    tgt = f"{res['host']}:{res['port']}"
    if not b:
        fnd.append(finding("exposure", "no-banner", "info",
                           f"Port open but no SSH identification received ({tgt})",
                           "Service may not be SSH, or it is waiting for the client first.", "", tgt))
        return
    m = _SSH_ID_RE.match(b)
    if not m:
        fnd.append(finding("exposure", "bad-banner", "info", "Non-standard identification string",
                           "", "", b))
        return
    res["proto"], res["software"], res["comment"] = m.group(1), m.group(2), (m.group(3) or "")
    if res["proto"] in ("1.5", "1.0"):
        fnd.append(finding("exposure", "proto1", "critical", f"Server speaks SSH protocol {res['proto']} only",
                           "SSHv1 is broken.", "Upgrade / reconfigure the SSH server.", b))
    elif res["proto"] == "1.99":
        fnd.append(finding("exposure", "proto199", "high", "Server advertises SSH 1.99 (v1 + v2)",
                           "Protocol 1 fallback is enabled.", "Disable protocol 1.", b))
    sw = res["software"]
    matched = False
    for pat, sev, note in _VERSION_RISKS:
        if re.search(pat, sw, re.I):
            matched = True
            fnd.append(finding("exposure", "version-risk", sev, f"{sw}: {note.split(' — ', 1)[-1][:70]}",
                               note, "Upgrade to the latest OpenSSH / vendor-patched package and "
                               "verify the distribution backports.", b))
    if not matched and sw.lower().startswith("openssh_"):
        fnd.append(finding("exposure", "version-ok", "pass", f"{sw} — no known version-level risk",
                           "", "", b))
    if res["comment"]:
        fnd.append(finding("exposure", "banner-disclosure", "low",
                           f"Version comment discloses platform: '{res['comment']}'",
                           "Distribution/patch suffixes help attackers pick exploits.",
                           "Debian/Ubuntu: 'DebianBanner no'.", b))
    if res["pre_banner"]:
        fnd.append(finding("exposure", "pre-banner", "info",
                           f"{len(res['pre_banner'])} line(s) sent before the identification string",
                           " | ".join(res["pre_banner"])[:200], "", tgt))
    if res["port"] == 22:
        fnd.append(finding("exposure", "std-port", "info", "SSH on standard port 22",
                           "Expect continuous automated scanning; ensure rate-limiting "
                           "(fail2ban / PerSourcePenalties) is in place.", "", tgt))
