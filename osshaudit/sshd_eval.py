

from __future__ import annotations
from .presence import path_exists
from .deps import Any, Dict, List, Optional, Path, re
from .config import CONFIG
from .constants import __version__, __website__
from .finding_model import finding
from .knowledge import CIPHERS, DEFAULT_CIPHERS, DEFAULT_HOSTKEY_ALGS, DEFAULT_KEX, DEFAULT_MACS, HOSTKEY_ALGS, KEX, MACS, RECOMMENDED, _CANON, canon, classify_alg, expand_alg_list
from .sshd_parser import SshdConfig, _bool, _read_text, _to_int, parse_time
from .ui import stamp

# ═══════════════════════════════════════════════════════════════
# MODULE 1b — sshd HARDENING EVALUATOR
# ═══════════════════════════════════════════════════════════════

def _ev(cfg: SshdConfig, key: str) -> str:
    """Evidence string 'Key value (source)' for a directive."""
    return f"{canon(key)} {cfg.get(key) or '(empty)'}  [{cfg.src(key)}]"

def _match_note(cfg: SshdConfig, key: str, bad: Any) -> List[Dict[str, str]]:
    """Report Match blocks that re-enable a risky value."""
    out = []
    for crit, val in cfg.match_overrides(key):
        if callable(bad) and bad(val):
            out.append(finding(
                "access", f"match-{key.lower()}", "medium",
                f"Match block overrides {canon(key)} → {val}",
                f"Inside 'Match {crit}' the setting {canon(key)} is relaxed. "
                "Make sure the matched population is intended and minimal.",
                f"Review the 'Match {crit}' block and remove the override unless required.",
                f"Match {crit}: {canon(key)} {val}"))
    return out

def check_root_login(cfg: SshdConfig) -> List[Dict[str, str]]:
    v = cfg.get("PermitRootLogin").lower()
    ev = _ev(cfg, "PermitRootLogin")
    fix = "Set 'PermitRootLogin no' and use a regular account plus sudo."
    if v == "yes":
        f = [finding("auth", "root-login", "critical", "Root login with password allowed",
                     "PermitRootLogin yes lets anyone guess the root password directly; "
                     "root is the first account every brute-force bot tries.", fix, ev)]
    elif v in ("prohibit-password", "without-password"):
        sev = "low" if cfg.explicit("PermitRootLogin") else "medium"
        f = [finding("auth", "root-login", sev, f"Root login permitted with keys ({v})",
                     "Root may log in with a public key. Direct root sessions defeat "
                     "per-user accountability in audit logs.", fix, ev)]
    elif v == "forced-commands-only":
        f = [finding("auth", "root-login", "low", "Root login only for forced commands",
                     "Acceptable for automation (backups) when the forced commands are tightly "
                     "scoped in authorized_keys.", fix, ev)]
    elif v == "no":
        f = [finding("auth", "root-login", "pass", "Root login disabled", "", "", ev)]
    else:
        f = [finding("auth", "root-login", "medium", f"Unrecognised PermitRootLogin value '{v}'",
                     "sshd may refuse to start or fall back to defaults.", fix, ev)]
    return f + _match_note(cfg, "PermitRootLogin", lambda x: x.lower() != "no")

def check_password_auth(cfg: SshdConfig) -> List[Dict[str, str]]:
    out = []
    v = _bool(cfg.get("PasswordAuthentication"))
    ev = _ev(cfg, "PasswordAuthentication")
    if v:
        sev = "high" if cfg.explicit("PasswordAuthentication") else "medium"
        out.append(finding("auth", "password-auth", sev, "Password authentication enabled",
                           "Passwords can be brute-forced or credential-stuffed over the "
                           "network. Key-based (or certificate) authentication is far stronger.",
                           "Deploy keys for all users, then set 'PasswordAuthentication no'.", ev))
    else:
        out.append(finding("auth", "password-auth", "pass", "Password authentication disabled", "", "", ev))
    kbd = cfg.get("KbdInteractiveAuthentication") if cfg.explicit("KbdInteractiveAuthentication") \
        else cfg.get("ChallengeResponseAuthentication")
    use_pam = _bool(cfg.get("UsePAM"))
    if _bool(kbd) and use_pam and not v:
        out.append(finding("auth", "kbd-interactive", "medium",
                           "Keyboard-interactive auth enabled with PAM",
                           "With UsePAM yes, keyboard-interactive can still prompt for the "
                           "Unix password even though PasswordAuthentication is 'no'.",
                           "Set 'KbdInteractiveAuthentication no' unless you rely on PAM-based MFA.",
                           f"KbdInteractiveAuthentication {kbd}"))
    elif _bool(kbd):
        out.append(finding("auth", "kbd-interactive", "info",
                           "Keyboard-interactive authentication enabled",
                           "Fine when used for TOTP/MFA via PAM, otherwise disable it.",
                           "Set 'KbdInteractiveAuthentication no' if unused.",
                           f"KbdInteractiveAuthentication {kbd}"))
    out += _match_note(cfg, "PasswordAuthentication", lambda x: _bool(x) is True)
    return out

def check_empty_passwords(cfg: SshdConfig) -> List[Dict[str, str]]:
    ev = _ev(cfg, "PermitEmptyPasswords")
    if _bool(cfg.get("PermitEmptyPasswords")):
        return [finding("auth", "empty-passwords", "critical", "Empty passwords permitted",
                        "Accounts with no password can log in remotely without any secret.",
                        "Set 'PermitEmptyPasswords no'.", ev)]
    return [finding("auth", "empty-passwords", "pass", "Empty passwords refused", "", "", ev)]

def check_pubkey(cfg: SshdConfig) -> List[Dict[str, str]]:
    ev = _ev(cfg, "PubkeyAuthentication")
    if _bool(cfg.get("PubkeyAuthentication")) is False:
        return [finding("auth", "pubkey", "medium", "Public key authentication disabled",
                        "Without keys, users are forced onto weaker password authentication.",
                        "Set 'PubkeyAuthentication yes'.", ev)]
    out = [finding("auth", "pubkey", "pass", "Public key authentication enabled", "", "", ev)]
    akf = cfg.get("AuthorizedKeysFile")
    if "authorized_keys2" in akf:
        out.append(finding("auth", "authkeys2", "low", "Legacy authorized_keys2 still honoured",
                           "authorized_keys2 has been deprecated since 2001 and is an easy "
                           "place for an attacker to hide a backdoor key.",
                           "Set 'AuthorizedKeysFile .ssh/authorized_keys'.",
                           f"AuthorizedKeysFile {akf}"))
    akc = cfg.get("AuthorizedKeysCommand", "")
    if akc and akc.lower() != "none":
        user = cfg.get("AuthorizedKeysCommandUser", "")
        sev = "medium" if not user or user == "root" else "info"
        out.append(finding("auth", "authkeys-command", sev,
                           f"AuthorizedKeysCommand in use ({akc})",
                           "Keys are fetched from an external program. Ensure it is owned by "
                           "root, not writable by others, and runs as an unprivileged user.",
                           "Set 'AuthorizedKeysCommandUser nobody' (or a dedicated user).",
                           f"AuthorizedKeysCommandUser {user or '(unset)'}"))
    rsa_min = _to_int(cfg.get("RequiredRSASize", ""))
    if rsa_min is not None and rsa_min < 2048:
        out.append(finding("crypto", "required-rsa-size", "high",
                           f"RequiredRSASize too low ({rsa_min})",
                           "RSA keys below 2048 bits are considered breakable.",
                           "Set 'RequiredRSASize 3072'.", f"RequiredRSASize {rsa_min}"))
    return out

def check_protocol(cfg: SshdConfig) -> List[Dict[str, str]]:
    if not cfg.explicit("Protocol"):
        return [finding("crypto", "protocol", "pass", "SSH protocol 2 only (implicit)", "", "",
                        "Protocol (default 2)")]
    v = cfg.get("Protocol").replace(" ", "")
    ev = _ev(cfg, "Protocol")
    if "1" in v.split(","):
        return [finding("crypto", "protocol", "critical", "SSH protocol 1 enabled",
                        "SSHv1 is cryptographically broken (CRC-32 compensation attack, "
                        "session hijacking).", "Set 'Protocol 2' or remove the directive "
                        "(modern OpenSSH only supports v2).", ev)]
    return [finding("crypto", "protocol", "info", "Obsolete 'Protocol' directive present",
                    "OpenSSH ≥ 7.4 ignores this keyword; it is harmless but outdated.",
                    "Remove the 'Protocol' line.", ev)]

def _check_alg_list(cfg: SshdConfig, key: str, table_: Dict[str, str],
                    defaults: List[str], what: str) -> List[Dict[str, str]]:
    algs = expand_alg_list(cfg.get(key, ""), defaults) if cfg.explicit(key) else list(defaults)
    ev_prefix = f"{canon(key)} [{cfg.src(key)}]"
    broken = [a for a in algs if classify_alg(table_, a) == "broken"]
    weak   = [a for a in algs if classify_alg(table_, a) == "weak"]
    unknown = [a for a in algs if classify_alg(table_, a) == "unknown"]
    out = []
    fix = f"Set '{canon(key)} {RECOMMENDED.get(canon(key), '')}'."
    if broken:
        out.append(finding("crypto", f"{key.lower()}-broken", "high",
                           f"Broken {what} enabled: {', '.join(broken)}",
                           f"These {what} are cryptographically broken and allow downgrade or "
                           "decryption attacks.", fix, f"{ev_prefix}: {','.join(algs)}"))
    if weak:
        sev = "medium" if cfg.explicit(key) else "low"
        out.append(finding("crypto", f"{key.lower()}-weak", sev,
                           f"Weak {what} enabled: {', '.join(weak)}",
                           f"These {what} are legacy (SHA-1, CBC mode or small tags) and "
                           "should be removed.", fix, f"{ev_prefix}: {','.join(algs)}"))
    if unknown:
        out.append(finding("crypto", f"{key.lower()}-unknown", "info",
                           f"Unrecognised {what}: {', '.join(unknown)}",
                           "Not in OSshAudit's database — verify the names manually.", "",
                           f"{ev_prefix}"))
    if not algs:
        out.append(finding("crypto", f"{key.lower()}-empty", "medium",
                           f"{canon(key)} resolves to an empty list",
                           "sshd will refuse to start or no algorithm can be negotiated.",
                           fix, ev_prefix))
    if not broken and not weak and algs:
        label = "explicitly hardened" if cfg.explicit(key) else "defaults (modern OpenSSH)"
        out.append(finding("crypto", f"{key.lower()}-ok", "pass",
                           f"{canon(key)}: only strong/acceptable {what} — {label}",
                           "", "", f"{ev_prefix}: {','.join(algs)}"))
    if not cfg.explicit(key):
        out.append(finding("crypto", f"{key.lower()}-implicit", "info",
                           f"{canon(key)} not set — relying on compiled-in defaults",
                           "Defaults differ between OpenSSH versions and distributions; older "
                           "builds still enable SHA-1 or CBC algorithms.",
                           fix, ev_prefix))
    return out

def check_ciphers(cfg: SshdConfig) -> List[Dict[str, str]]:
    return _check_alg_list(cfg, "Ciphers", CIPHERS, DEFAULT_CIPHERS, "ciphers")

def check_macs(cfg: SshdConfig) -> List[Dict[str, str]]:
    return _check_alg_list(cfg, "MACs", MACS, DEFAULT_MACS, "MACs")

def check_kex(cfg: SshdConfig) -> List[Dict[str, str]]:
    return _check_alg_list(cfg, "KexAlgorithms", KEX, DEFAULT_KEX, "key-exchange algorithms")

def check_hostkey_algs(cfg: SshdConfig) -> List[Dict[str, str]]:
    out = _check_alg_list(cfg, "HostKeyAlgorithms", HOSTKEY_ALGS, DEFAULT_HOSTKEY_ALGS,
                          "host-key algorithms")
    for key in ("PubkeyAcceptedAlgorithms", "PubkeyAcceptedKeyTypes", "CASignatureAlgorithms"):
        if cfg.explicit(key):
            algs = expand_alg_list(cfg.get(key), DEFAULT_HOSTKEY_ALGS)
            bad = [a for a in algs if classify_alg(HOSTKEY_ALGS, a) in ("weak", "broken")]
            if bad:
                out.append(finding("crypto", f"{key.lower()}-weak", "medium",
                                   f"{canon(key)} accepts legacy signatures: {', '.join(bad)}",
                                   "ssh-rsa (SHA-1) and ssh-dss signatures are deprecated.",
                                   f"Remove {', '.join(bad)} from {canon(key)}.",
                                   _ev(cfg, key)))
    return out

def check_access_lists(cfg: SshdConfig) -> List[Dict[str, str]]:
    users = cfg.get_all("AllowUsers")
    groups = cfg.get_all("AllowGroups")
    deny_u = cfg.get_all("DenyUsers")
    deny_g = cfg.get_all("DenyGroups")
    out = []
    if not users and not groups:
        out.append(finding("access", "allow-lists", "medium", "No AllowUsers / AllowGroups restriction",
                           "Every local account with a valid shell may attempt SSH login, "
                           "including service accounts created by packages.",
                           "Add 'AllowGroups sshusers' (create the group and add permitted users).",
                           "AllowUsers/AllowGroups (unset)"))
    else:
        desc = []
        if users:
            desc.append("AllowUsers " + " ".join(users))
        if groups:
            desc.append("AllowGroups " + " ".join(groups))
        out.append(finding("access", "allow-lists", "pass", "Login restricted by allow-list",
                           "", "", "; ".join(desc)[:200]))
        all_tokens = " ".join(users).split()
        if "*" in all_tokens or "*@*" in all_tokens:
            out.append(finding("access", "allow-wildcard", "medium", "AllowUsers contains a bare wildcard",
                               "A '*' pattern allows every user and negates the allow-list.",
                               "List explicit user names or use AllowGroups.", "AllowUsers *"))
        if "root" in all_tokens:
            out.append(finding("access", "allow-root", "low", "root explicitly listed in AllowUsers",
                               "root is permitted by the allow-list; combine with PermitRootLogin no.",
                               "Remove root from AllowUsers.", "AllowUsers ... root"))
    if deny_u or deny_g:
        out.append(finding("access", "deny-lists", "info", "Deny lists configured",
                           "Deny lists are evaluated before allow lists.", "",
                           ("DenyUsers " + " ".join(deny_u) + " DenyGroups " + " ".join(deny_g)).strip()))
    return out

def check_max_auth(cfg: SshdConfig) -> List[Dict[str, str]]:
    out = []
    n = _to_int(cfg.get("MaxAuthTries"))
    ev = _ev(cfg, "MaxAuthTries")
    if n is None:
        out.append(finding("auth", "maxauthtries", "low", "MaxAuthTries value unreadable", "",
                           "Set 'MaxAuthTries 3'.", ev))
    elif n > 4:
        out.append(finding("auth", "maxauthtries", "medium" if n > 6 else "low",
                           f"MaxAuthTries is {n} (recommended ≤ 4)",
                           "Each connection may try many passwords/keys before disconnect, "
                           "making brute force cheaper.", "Set 'MaxAuthTries 3'.", ev))
    else:
        out.append(finding("auth", "maxauthtries", "pass", f"MaxAuthTries {n}", "", "", ev))
    lg = parse_time(cfg.get("LoginGraceTime"))
    ev = _ev(cfg, "LoginGraceTime")
    if lg is not None and (lg == 0 or lg > 60):
        out.append(finding("session", "logingracetime", "low",
                           f"LoginGraceTime is {'unlimited' if lg == 0 else str(lg) + 's'} (recommended ≤ 60s)",
                           "Long grace periods let unauthenticated connections hold slots "
                           "(MaxStartups exhaustion / DoS).", "Set 'LoginGraceTime 30'.", ev))
    else:
        out.append(finding("session", "logingracetime", "pass", f"LoginGraceTime {lg}s", "", "", ev))
    ms = cfg.get("MaxStartups")
    parts = ms.split(":")
    first = _to_int(parts[0]) if parts else None
    if first is not None and first > 10:
        out.append(finding("session", "maxstartups", "low",
                           f"MaxStartups {ms} is permissive",
                           "Many concurrent unauthenticated connections are allowed before "
                           "random early drop starts.", "Set 'MaxStartups 10:30:60'.",
                           _ev(cfg, "MaxStartups")))
    msess = _to_int(cfg.get("MaxSessions"))
    if msess is not None and msess > 10:
        out.append(finding("session", "maxsessions", "low", f"MaxSessions {msess} (recommended ≤ 10)",
                           "Many multiplexed sessions per connection broaden abuse of a "
                           "single compromised session.", "Set 'MaxSessions 4'.",
                           _ev(cfg, "MaxSessions")))
    return out

def check_forwarding(cfg: SshdConfig) -> List[Dict[str, str]]:
    out = []
    if _bool(cfg.get("X11Forwarding")):
        out.append(finding("forwarding", "x11", "medium", "X11 forwarding enabled",
                           "A compromised server can attack the client's X display "
                           "(keystroke capture, screenshots).",
                           "Set 'X11Forwarding no'.", _ev(cfg, "X11Forwarding")))
    else:
        out.append(finding("forwarding", "x11", "pass", "X11 forwarding disabled", "", "",
                           _ev(cfg, "X11Forwarding")))
    tcp = cfg.get("AllowTcpForwarding").lower()
    if tcp in ("yes", "all"):
        out.append(finding("forwarding", "tcp", "low", "TCP forwarding allowed",
                           "Users can tunnel arbitrary traffic through the host, bypassing "
                           "network controls.", "Set 'AllowTcpForwarding no' (or 'local').",
                           _ev(cfg, "AllowTcpForwarding")))
    else:
        out.append(finding("forwarding", "tcp", "pass", f"TCP forwarding restricted ({tcp})", "", "",
                           _ev(cfg, "AllowTcpForwarding")))
    if _bool(cfg.get("AllowAgentForwarding")):
        out.append(finding("forwarding", "agent", "low", "Agent forwarding allowed",
                           "Root on this host can hijack forwarded agents of connected users.",
                           "Set 'AllowAgentForwarding no'.", _ev(cfg, "AllowAgentForwarding")))
    if _bool(cfg.get("AllowStreamLocalForwarding")) and cfg.explicit("AllowStreamLocalForwarding"):
        out.append(finding("forwarding", "streamlocal", "low", "Unix-socket forwarding allowed",
                           "Users can forward Unix domain sockets (e.g. docker.sock).",
                           "Set 'AllowStreamLocalForwarding no'.",
                           _ev(cfg, "AllowStreamLocalForwarding")))
    gp = cfg.get("GatewayPorts").lower()
    if gp in ("yes", "clientspecified"):
        out.append(finding("forwarding", "gatewayports", "medium", f"GatewayPorts {gp}",
                           "Remote forwards bind on all interfaces, exposing tunnelled services "
                           "to the network.", "Set 'GatewayPorts no'.", _ev(cfg, "GatewayPorts")))
    pt = cfg.get("PermitTunnel").lower()
    if pt not in ("no", ""):
        out.append(finding("forwarding", "tunnel", "medium", f"PermitTunnel {pt}",
                           "tun/tap device forwarding creates full layer-2/3 VPNs.",
                           "Set 'PermitTunnel no'.", _ev(cfg, "PermitTunnel")))
    if _bool(cfg.get("PermitUserEnvironment")) or (
            cfg.explicit("PermitUserEnvironment") and cfg.get("PermitUserEnvironment").lower() not in ("no",)):
        out.append(finding("forwarding", "userenv", "high", "PermitUserEnvironment enabled",
                           "Users can set LD_PRELOAD etc. via ~/.ssh/environment and bypass "
                           "ForceCommand / restricted shells.", "Set 'PermitUserEnvironment no'.",
                           _ev(cfg, "PermitUserEnvironment")))
    out += _match_note(cfg, "X11Forwarding", lambda x: _bool(x) is True)
    out += _match_note(cfg, "AllowTcpForwarding", lambda x: x.lower() in ("yes", "all"))
    return out

def check_timeouts(cfg: SshdConfig) -> List[Dict[str, str]]:
    out = []
    iv = parse_time(cfg.get("ClientAliveInterval")) or 0
    cm = _to_int(cfg.get("ClientAliveCountMax"))
    ev = f"ClientAliveInterval {iv}  ClientAliveCountMax {cm}"
    if iv <= 0:
        out.append(finding("session", "idle-timeout", "medium", "No idle session timeout",
                           "ClientAliveInterval is 0 — abandoned sessions stay open indefinitely.",
                           "Set 'ClientAliveInterval 300' and 'ClientAliveCountMax 2'.", ev))
    elif iv > 900:
        out.append(finding("session", "idle-timeout", "low", f"Idle timeout long ({iv}s)",
                           "Sessions may idle a long time before the server checks the client.",
                           "Set 'ClientAliveInterval 300'.", ev))
    else:
        out.append(finding("session", "idle-timeout", "pass", f"ClientAliveInterval {iv}s", "", "", ev))
    if cm is not None and cm == 0 and iv > 0:
        out.append(finding("session", "alive-count", "info", "ClientAliveCountMax 0",
                           "On OpenSSH ≥ 8.2 a count of 0 disables the disconnect logic.",
                           "Use 'ClientAliveCountMax 2'.", ev))
    elif cm is not None and cm > 3:
        out.append(finding("session", "alive-count", "low", f"ClientAliveCountMax {cm} (recommended ≤ 3)",
                           "Unresponsive clients are tolerated for a long time.",
                           "Set 'ClientAliveCountMax 2'.", ev))
    return out

def check_misc_auth(cfg: SshdConfig) -> List[Dict[str, str]]:
    out = []
    if _bool(cfg.get("HostbasedAuthentication")):
        out.append(finding("auth", "hostbased", "high", "Host-based authentication enabled",
                           "Trust is delegated to client hosts (rhosts-style), which is easily abused.",
                           "Set 'HostbasedAuthentication no'.", _ev(cfg, "HostbasedAuthentication")))
    if _bool(cfg.get("IgnoreRhosts")) is False:
        out.append(finding("auth", "ignorerhosts", "high", "IgnoreRhosts disabled",
                           ".rhosts / .shosts files are honoured.", "Set 'IgnoreRhosts yes'.",
                           _ev(cfg, "IgnoreRhosts")))
    else:
        out.append(finding("auth", "ignorerhosts", "pass", "rhosts files ignored", "", "",
                           _ev(cfg, "IgnoreRhosts")))
    for legacy in ("RhostsRSAAuthentication", "RSAAuthentication", "UsePrivilegeSeparation",
                   "ServerKeyBits"):
        if cfg.explicit(legacy):
            out.append(finding("auth", f"legacy-{legacy.lower()}", "info",
                               f"Deprecated directive '{legacy}' present",
                               "Removed from modern OpenSSH; indicates an old, un-reviewed config.",
                               f"Delete the '{legacy}' line.", _ev(cfg, legacy)))
    pam = _bool(cfg.get("UsePAM"))
    if pam is False:
        out.append(finding("auth", "usepam", "low", "UsePAM disabled",
                           "PAM account/session modules (lockout, limits, MFA, auditing) are not "
                           "applied. Many distributions expect 'UsePAM yes'.",
                           "Set 'UsePAM yes' (and keep PasswordAuthentication no).",
                           _ev(cfg, "UsePAM")))
    else:
        out.append(finding("auth", "usepam", "pass", "PAM integration enabled", "", "",
                           _ev(cfg, "UsePAM")))
    if _bool(cfg.get("StrictModes")) is False:
        out.append(finding("access", "strictmodes", "high", "StrictModes disabled",
                           "sshd will accept authorized_keys files that other users can modify.",
                           "Set 'StrictModes yes'.", _ev(cfg, "StrictModes")))
    if _bool(cfg.get("GSSAPIAuthentication")):
        out.append(finding("auth", "gssapi", "info", "GSSAPI authentication enabled",
                           "Only needed in Kerberos environments; it slows logins otherwise.",
                           "Set 'GSSAPIAuthentication no' if Kerberos is not used.",
                           _ev(cfg, "GSSAPIAuthentication")))
    am = cfg.get("AuthenticationMethods")
    if am and am.lower() != "any":
        out.append(finding("auth", "authmethods", "pass", f"AuthenticationMethods {am}",
                           "Multi-factor / chained authentication configured.", "",
                           _ev(cfg, "AuthenticationMethods")))
    return out

def check_logging(cfg: SshdConfig) -> List[Dict[str, str]]:
    out = []
    ll = cfg.get("LogLevel").upper()
    if ll in ("QUIET", "FATAL", "ERROR"):
        out.append(finding("logging", "loglevel", "medium", f"LogLevel {ll} suppresses auth logs",
                           "Failed and successful logins will not be recorded.",
                           "Set 'LogLevel VERBOSE' (logs key fingerprints).", _ev(cfg, "LogLevel")))
    elif ll == "INFO":
        out.append(finding("logging", "loglevel", "low", "LogLevel INFO (VERBOSE recommended)",
                           "VERBOSE records the fingerprint of the key used for each login, "
                           "which is essential for incident response.",
                           "Set 'LogLevel VERBOSE'.", _ev(cfg, "LogLevel")))
    elif ll.startswith("DEBUG"):
        out.append(finding("logging", "loglevel", "low", f"LogLevel {ll}",
                           "Debug logging may record sensitive data and fill disks.",
                           "Set 'LogLevel VERBOSE'.", _ev(cfg, "LogLevel")))
    else:
        out.append(finding("logging", "loglevel", "pass", f"LogLevel {ll}", "", "", _ev(cfg, "LogLevel")))
    b = cfg.get("Banner")
    if not b or b.lower() == "none":
        out.append(finding("logging", "banner", "low", "No pre-login warning banner",
                           "A legal notice ('authorized use only') supports prosecution and is "
                           "required by many compliance frameworks.",
                           "Create /etc/issue.net and set 'Banner /etc/issue.net'.", _ev(cfg, "Banner")))
    else:
        bp = Path(b)
        if not path_exists(bp):
            out.append(finding("logging", "banner", "low", f"Banner file missing ({b})", "",
                               "Create the banner file or fix the path.", _ev(cfg, "Banner")))
        else:
            txt, _e = _read_text(bp)
            leak = bool(txt and re.search(r"(ubuntu|debian|centos|red hat|kernel|\\[rvsm])",
                                          txt, re.I))
            if leak:
                out.append(finding("logging", "banner-leak", "low",
                                   "Banner discloses OS / version information",
                                   "Banners should not reveal distribution or kernel details.",
                                   "Replace with a neutral legal notice.", f"Banner {b}"))
            else:
                out.append(finding("logging", "banner", "pass", f"Warning banner configured ({b})",
                                   "", "", _ev(cfg, "Banner")))
    if _bool(cfg.get("DebianBanner", "yes")) and cfg.explicit("DebianBanner") is False:
        out.append(finding("logging", "debianbanner", "info",
                           "Distribution suffix may be shown in the SSH version string",
                           "Debian/Ubuntu append the package version (e.g. 'Ubuntu-3ubuntu0.1') "
                           "which aids attacker fingerprinting.",
                           "On Debian-based systems set 'DebianBanner no'.", "DebianBanner (default yes)"))
    if _bool(cfg.get("UseDNS")):
        out.append(finding("logging", "usedns", "info", "UseDNS enabled",
                           "Reverse DNS lookups slow logins and log spoofable hostnames.",
                           "Set 'UseDNS no'.", _ev(cfg, "UseDNS")))
    if _bool(cfg.get("PrintLastLog")) is False:
        out.append(finding("logging", "lastlog", "info", "PrintLastLog disabled",
                           "Users are not shown their last login, hiding suspicious access.",
                           "Set 'PrintLastLog yes'.", _ev(cfg, "PrintLastLog")))
    return out

def check_network_cfg(cfg: SshdConfig) -> List[Dict[str, str]]:
    out = []
    ports = []
    for p in cfg.get_all("Port") or ["22"]:
        for t in p.split():
            n = _to_int(t)
            if n:
                ports.append(n)
    ports = ports or [22]
    out.append(finding("exposure", "port", "info", f"sshd configured on port(s) {', '.join(map(str, ports))}",
                       "A non-standard port reduces automated noise but is not a security control.",
                       "", "Port " + " ".join(map(str, ports))))
    la = cfg.get_all("ListenAddress")
    if not la or any(a.split(":")[0] in ("0.0.0.0", "::", "[::]") for a in la):
        out.append(finding("exposure", "listen-all", "low", "sshd listens on all interfaces",
                           "If SSH is only needed from a management network, bind it there.",
                           "Set 'ListenAddress <mgmt-ip>'.",
                           "ListenAddress " + (" ".join(la) if la else "(default: all)")))
    else:
        out.append(finding("exposure", "listen-all", "pass", "ListenAddress restricted", "", "",
                           "ListenAddress " + " ".join(la)))
    comp = cfg.get("Compression").lower()
    if comp == "yes" and cfg.explicit("Compression"):
        out.append(finding("session", "compression", "info", "Pre-auth compression requested",
                           "'Compression yes' is treated as 'delayed' on modern sshd; older "
                           "versions exposed zlib to unauthenticated users.",
                           "Set 'Compression no' (or 'delayed').", _ev(cfg, "Compression")))
    for sub in cfg.get_all("Subsystem"):
        if sub.lower().startswith("sftp") and "internal-sftp" not in sub:
            out.append(finding("session", "sftp", "info", "External sftp-server binary used",
                               "internal-sftp supports ChrootDirectory without extra binaries and "
                               "can log file operations.",
                               "Use 'Subsystem sftp internal-sftp -f AUTHPRIV -l INFO'.",
                               f"Subsystem {sub}"))
    return out

def check_hygiene(cfg: SshdConfig) -> List[Dict[str, str]]:
    out = []
    for key, where, first in cfg.duplicates:
        out.append(finding("access", "duplicate", "info", f"Duplicate directive {key} ignored",
                           f"Only the first occurrence ({first}) is effective; the later one at "
                           f"{where} has no effect and may mislead reviewers.",
                           "Remove the duplicate line.", f"{key} @ {where}"))
    for key, where in cfg.unknown[:10]:
        out.append(finding("access", "unknown-directive", "info", f"Unrecognised directive '{key}'",
                           "Typos make sshd refuse to start or silently skip intended hardening.",
                           "Check spelling against 'man sshd_config'.", f"{key} @ {where}"))
    for f in cfg.files:
        if not f.get("ok") or not f.get("mode"):
            continue
        try:
            m = int(f["mode"], 8)
        except ValueError:
            continue
        if m & 0o022:
            out.append(finding("access", "config-perms", "high",
                               f"Config file writable by group/others ({f['mode']})",
                               "Non-root users could rewrite sshd configuration.",
                               f"chmod 600 {f['path']} && chown root:root {f['path']}",
                               f["path"]))
    return out

SSHD_CHECKS = [
    check_root_login, check_password_auth, check_empty_passwords, check_pubkey,
    check_protocol, check_ciphers, check_macs, check_kex, check_hostkey_algs,
    check_access_lists, check_max_auth, check_forwarding, check_timeouts,
    check_misc_auth, check_logging, check_network_cfg, check_hygiene,
]

def audit_sshd(path: Optional[str] = None, text: Optional[str] = None) -> Dict[str, Any]:
    """Run all sshd_config checks; never raises."""
    path = path or CONFIG["sshd_config"]
    cfg = SshdConfig(path)
    if text is not None:
        cfg.load_text(text, path)
    else:
        cfg.load()
    res: Dict[str, Any] = {"path": path, "loaded": cfg.loaded, "findings": [],
                           "parsed": cfg.as_dict(), "errors": list(cfg.errors)}
    if not cfg.loaded:
        res["findings"].append(finding("access", "sshd-missing", "info",
                                       f"sshd_config not readable ({path})",
                                       "; ".join(cfg.errors) or "file missing",
                                       "Run as root or pass --config PATH.", path))
        return res
    for chk in SSHD_CHECKS:
        try:
            res["findings"].extend(chk(cfg))
        except Exception as e:  # never crash on a single check
            res["findings"].append(finding("access", chk.__name__, "info",
                                           f"Check {chk.__name__} failed", str(e)))
    return res

def remediation_snippet(findings: List[Dict[str, str]]) -> str:
    """Build a hardened sshd_config drop-in from failing findings."""
    lines = ["# /etc/ssh/sshd_config.d/00-osshaudit-hardening.conf",
             f"# Generated by OSshAudit v{__version__} ({__website__}) — {stamp()}",
             "# Review before applying; validate with: sshd -t",
             "# sshd uses the FIRST value it reads: make sure 'Include",
             "# /etc/ssh/sshd_config.d/*.conf' sits at the top of sshd_config.", ""]
    seen = set()
    for f in findings:
        if f["severity"] in ("pass", "info") and "implicit" not in f["check"]:
            continue
        for m in re.finditer(r"'([A-Z][A-Za-z0-9]+ [^']+)'", f.get("fix", "")):
            directive = m.group(1)
            k = directive.split()[0]
            if (k in seen or k not in _CANON.values() or '<' in directive
                    or k in ("Match", "Protocol", "Include")):
                continue
            seen.add(k)
            lines.append(directive)
    if len(lines) == 6:
        lines.append("# Nothing to change — configuration already meets recommendations.")
    lines += ["", "# Then: sudo sshd -t && sudo systemctl reload ssh(d)"]
    return "\n".join(lines) + "\n"
