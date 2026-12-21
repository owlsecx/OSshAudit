

from __future__ import annotations
from .deps import Dict, List, Tuple, re

# ═══════════════════════════════════════════════════════════════
# CRYPTOGRAPHIC ALGORITHM KNOWLEDGE BASE
# ═══════════════════════════════════════════════════════════════
# Classification: "strong" (recommended), "ok" (acceptable/legacy-safe),
# "weak" (should be removed), "broken" (must be removed).

CIPHERS: Dict[str, str] = {
    "chacha20-poly1305@openssh.com": "strong",
    "aes256-gcm@openssh.com":        "strong",
    "aes128-gcm@openssh.com":        "strong",
    "aes256-ctr":                    "strong",
    "aes192-ctr":                    "strong",
    "aes128-ctr":                    "ok",
    "aes256-cbc":                    "weak",
    "aes192-cbc":                    "weak",
    "aes128-cbc":                    "weak",
    "rijndael-cbc@lysator.liu.se":   "weak",
    "3des-cbc":                      "broken",
    "blowfish-cbc":                  "broken",
    "cast128-cbc":                   "broken",
    "arcfour":                       "broken",
    "arcfour128":                    "broken",
    "arcfour256":                    "broken",
    "des-cbc":                       "broken",
    "none":                          "broken",
}

MACS: Dict[str, str] = {
    "hmac-sha2-512-etm@openssh.com": "strong",
    "hmac-sha2-256-etm@openssh.com": "strong",
    "umac-128-etm@openssh.com":      "strong",
    "hmac-sha2-512":                 "ok",
    "hmac-sha2-256":                 "ok",
    "umac-128@openssh.com":          "ok",
    "umac-64-etm@openssh.com":       "weak",
    "umac-64@openssh.com":           "weak",
    "hmac-sha1-etm@openssh.com":     "weak",
    "hmac-sha1":                     "weak",
    "hmac-sha1-96":                  "weak",
    "hmac-sha1-96-etm@openssh.com":  "weak",
    "hmac-md5":                      "broken",
    "hmac-md5-96":                   "broken",
    "hmac-md5-etm@openssh.com":      "broken",
    "hmac-md5-96-etm@openssh.com":   "broken",
    "hmac-ripemd160":                "weak",
    "hmac-ripemd160@openssh.com":    "weak",
    "hmac-ripemd160-etm@openssh.com": "weak",
    "none":                          "broken",
}

KEX: Dict[str, str] = {
    "mlkem768x25519-sha256":               "strong",
    "sntrup761x25519-sha512":              "strong",
    "sntrup761x25519-sha512@openssh.com":  "strong",
    "curve25519-sha256":                   "strong",
    "curve25519-sha256@libssh.org":        "strong",
    "diffie-hellman-group18-sha512":       "strong",
    "diffie-hellman-group16-sha512":       "strong",
    "diffie-hellman-group-exchange-sha256": "ok",
    "diffie-hellman-group14-sha256":       "ok",
    "ecdh-sha2-nistp521":                  "ok",
    "ecdh-sha2-nistp384":                  "ok",
    "ecdh-sha2-nistp256":                  "ok",
    "diffie-hellman-group14-sha1":         "weak",
    "diffie-hellman-group-exchange-sha1":  "weak",
    "diffie-hellman-group1-sha1":          "broken",
    "gss-gex-sha1-":                       "weak",
    "gss-group1-sha1-":                    "broken",
    "gss-group14-sha1-":                   "weak",
}

HOSTKEY_ALGS: Dict[str, str] = {
    "ssh-ed25519":                          "strong",
    "ssh-ed25519-cert-v01@openssh.com":     "strong",
    "sk-ssh-ed25519@openssh.com":           "strong",
    "rsa-sha2-512":                         "strong",
    "rsa-sha2-256":                         "strong",
    "rsa-sha2-512-cert-v01@openssh.com":    "strong",
    "rsa-sha2-256-cert-v01@openssh.com":    "strong",
    "ecdsa-sha2-nistp256":                  "ok",
    "ecdsa-sha2-nistp384":                  "ok",
    "ecdsa-sha2-nistp521":                  "ok",
    "sk-ecdsa-sha2-nistp256@openssh.com":   "ok",
    "ssh-rsa":                              "weak",
    "ssh-rsa-cert-v01@openssh.com":         "weak",
    "ssh-dss":                              "broken",
    "ssh-dss-cert-v01@openssh.com":         "broken",
}

# Public key blob type → (family, default strength)
KEY_TYPES: Dict[str, Tuple[str, str]] = {
    "ssh-ed25519":                        ("ED25519", "strong"),
    "sk-ssh-ed25519@openssh.com":         ("ED25519-SK", "strong"),
    "ssh-rsa":                            ("RSA", "depends"),
    "ecdsa-sha2-nistp256":                ("ECDSA", "ok"),
    "ecdsa-sha2-nistp384":                ("ECDSA", "ok"),
    "ecdsa-sha2-nistp521":                ("ECDSA", "ok"),
    "sk-ecdsa-sha2-nistp256@openssh.com": ("ECDSA-SK", "ok"),
    "ssh-dss":                            ("DSA", "broken"),
}

RECOMMENDED = {
    "Ciphers": "chacha20-poly1305@openssh.com,aes256-gcm@openssh.com,"
               "aes128-gcm@openssh.com,aes256-ctr,aes192-ctr,aes128-ctr",
    "MACs": "hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com,"
            "umac-128-etm@openssh.com",
    "KexAlgorithms": "sntrup761x25519-sha512@openssh.com,curve25519-sha256,"
                     "curve25519-sha256@libssh.org,diffie-hellman-group16-sha512,"
                     "diffie-hellman-group18-sha512",
    "HostKeyAlgorithms": "ssh-ed25519,ssh-ed25519-cert-v01@openssh.com,"
                         "rsa-sha2-512,rsa-sha2-256",
}

def classify_alg(table_: Dict[str, str], name: str) -> str:
    """Return strength class of an algorithm name (prefix match for gss-*)."""
    n = name.strip().lower()
    if n in table_:
        return table_[n]
    for k, v in table_.items():
        if k.endswith("-") and n.startswith(k):
            return v
    return "unknown"

def expand_alg_list(value: str, defaults: List[str]) -> List[str]:
    """
    Apply OpenSSH list modifiers: '+' append, '-' remove (wildcards),
    '^' prepend. Plain lists replace the defaults.
    """
    v = (value or "").strip()
    if not v:
        return list(defaults)
    if v[0] in "+-^":
        op, body = v[0], v[1:]
        items = [x.strip() for x in body.split(",") if x.strip()]
        cur = list(defaults)
        if op == "+":
            return cur + [i for i in items if i not in cur]
        if op == "^":
            return items + [c for c in cur if c not in items]
        pats = [_glob_to_re(i) for i in items]
        return [c for c in cur if not any(p.match(c) for p in pats)]
    return [x.strip() for x in v.split(",") if x.strip()]

def _glob_to_re(pat: str) -> "re.Pattern[str]":
    out = ""
    for ch in pat:
        if ch == "*":
            out += ".*"
        elif ch == "?":
            out += "."
        else:
            out += re.escape(ch)
    return re.compile("^" + out + "$", re.I)

# Approximate modern OpenSSH (9.x) server defaults used when a directive
# is absent from the configuration.
DEFAULT_CIPHERS = ["chacha20-poly1305@openssh.com", "aes128-ctr", "aes192-ctr",
                   "aes256-ctr", "aes128-gcm@openssh.com", "aes256-gcm@openssh.com"]
DEFAULT_MACS = ["umac-64-etm@openssh.com", "umac-128-etm@openssh.com",
                "hmac-sha2-256-etm@openssh.com", "hmac-sha2-512-etm@openssh.com",
                "hmac-sha1-etm@openssh.com", "umac-64@openssh.com",
                "umac-128@openssh.com", "hmac-sha2-256", "hmac-sha2-512", "hmac-sha1"]
DEFAULT_KEX = ["sntrup761x25519-sha512@openssh.com", "curve25519-sha256",
               "curve25519-sha256@libssh.org", "ecdh-sha2-nistp256",
               "ecdh-sha2-nistp384", "ecdh-sha2-nistp521",
               "diffie-hellman-group-exchange-sha256",
               "diffie-hellman-group16-sha512", "diffie-hellman-group18-sha512",
               "diffie-hellman-group14-sha256"]
DEFAULT_HOSTKEY_ALGS = ["ssh-ed25519", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384",
                        "ecdsa-sha2-nistp521", "rsa-sha2-512", "rsa-sha2-256"]

# sshd defaults (lower-case keys) for directives evaluated by the auditor
SSHD_DEFAULTS: Dict[str, str] = {
    "port": "22",
    "permitrootlogin": "prohibit-password",
    "passwordauthentication": "yes",
    "kbdinteractiveauthentication": "yes",
    "challengeresponseauthentication": "yes",
    "pubkeyauthentication": "yes",
    "permitemptypasswords": "no",
    "hostbasedauthentication": "no",
    "ignorerhosts": "yes",
    "usepam": "no",
    "maxauthtries": "6",
    "maxsessions": "10",
    "maxstartups": "10:30:100",
    "logingracetime": "120",
    "x11forwarding": "no",
    "allowtcpforwarding": "yes",
    "allowagentforwarding": "yes",
    "allowstreamlocalforwarding": "yes",
    "gatewayports": "no",
    "permittunnel": "no",
    "permituserenvironment": "no",
    "clientaliveinterval": "0",
    "clientalivecountmax": "3",
    "tcpkeepalive": "yes",
    "loglevel": "INFO",
    "syslogfacility": "AUTH",
    "strictmodes": "yes",
    "banner": "none",
    "printmotd": "yes",
    "printlastlog": "yes",
    "usedns": "no",
    "compression": "yes",
    "protocol": "2",
    "listenaddress": "",
    "addressfamily": "any",
    "gssapiauthentication": "no",
    "kerberosauthentication": "no",
    "authorizedkeysfile": ".ssh/authorized_keys .ssh/authorized_keys2",
    "authenticationmethods": "any",
    "permitopen": "any",
    "debianbanner": "yes",
    "versionaddendum": "none",
    "rekeylimit": "default none",
    "fingerprinthash": "sha256",
}

# Canonical capitalisation for display
_CANON: Dict[str, str] = {}
for _k in ("Port", "PermitRootLogin", "PasswordAuthentication", "KbdInteractiveAuthentication",
           "ChallengeResponseAuthentication", "PubkeyAuthentication", "PermitEmptyPasswords",
           "HostbasedAuthentication", "IgnoreRhosts", "UsePAM", "MaxAuthTries", "MaxSessions",
           "MaxStartups", "LoginGraceTime", "X11Forwarding", "AllowTcpForwarding",
           "AllowAgentForwarding", "AllowStreamLocalForwarding", "GatewayPorts", "PermitTunnel",
           "PermitUserEnvironment", "ClientAliveInterval", "ClientAliveCountMax", "TCPKeepAlive",
           "LogLevel", "SyslogFacility", "StrictModes", "Banner", "PrintMotd", "PrintLastLog",
           "UseDNS", "Compression", "Protocol", "ListenAddress", "AddressFamily",
           "GSSAPIAuthentication", "KerberosAuthentication", "AuthorizedKeysFile",
           "AuthenticationMethods", "PermitOpen", "DebianBanner", "VersionAddendum",
           "RekeyLimit", "FingerprintHash", "Ciphers", "MACs", "KexAlgorithms",
           "HostKeyAlgorithms", "HostKey", "AllowUsers", "AllowGroups", "DenyUsers",
           "DenyGroups", "Subsystem", "Include", "Match", "ForceCommand", "ChrootDirectory",
           "AuthorizedKeysCommand", "AuthorizedKeysCommandUser", "TrustedUserCAKeys",
           "RevokedKeys", "PubkeyAcceptedAlgorithms", "PubkeyAcceptedKeyTypes",
           "CASignatureAlgorithms", "RequiredRSASize", "PerSourcePenalties",
           "PerSourceMaxStartups", "UsePrivilegeSeparation", "RSAAuthentication",
           "RhostsRSAAuthentication", "ServerKeyBits", "PidFile", "AcceptEnv", "SetEnv"):
    _CANON[_k.lower()] = _k

def canon(key: str) -> str:
    return _CANON.get(key.lower(), key)
