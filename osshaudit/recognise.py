from __future__ import annotations

import re
from pathlib import Path

# ═══════════════════════════════════════════════════════════════
# IS IT A CONFIGURATION OF THIS PRODUCT AT ALL?
# ═══════════════════════════════════════════════════════════════

# One setting that only such a configuration has is enough. A file without any
# is not graded: no finding in it would look like a hardened system.
_KNOWN = re.compile(r"""^\s*(?:Port|ListenAddress|AddressFamily|HostKey\w*|PermitRootLogin|PasswordAuthentication|PubkeyAuthentication|AuthorizedKeys\w+|Permit\w+|Allow\w+|Deny\w+|Ciphers|MACs|Kex\w+|Subsystem|Include|Match|UsePAM|X11\w+|Print\w+|ClientAlive\w+|Login\w+|Max\w+|LogLevel|SyslogFacility|Kbd\w+|ChallengeResponseAuthentication|KerberosAuthentication|GSSAPI\w+|StrictModes|Banner|UseDNS|Compression|TCPKeepAlive|AcceptEnv|ChrootDirectory|ForceCommand|AuthenticationMethods|Protocol|UsePrivilegeSeparation|PidFile|RekeyLimit|Hostbased\w+|Ignore\w+|GatewayPorts|TrustedUserCAKeys|RevokedKeys|VersionAddendum|CASignatureAlgorithms|FingerprintHash|DisableForwarding|RequiredRSASize|SetEnv|StreamLocal\w+|DebianBanner|Expose\w+|ModuliFile|PerSource\w+)(?:\s+|\s*=\s*)\S""", re.I | re.M | re.X)
_LIMIT = 2_000_000


def why_unknown(path) -> str:
    """Reason why a file or directory cannot be graded, "" if it can."""
    path = Path(path)
    try:
        files = [path] if path.is_file() else sorted(p for p in path.rglob("*") if p.is_file())[:2000]
    except OSError as e:
        return e.strerror or str(e)
    if not files:
        return "empty directory" if path.is_dir() else "not found"
    denied = ""
    for p in files:
        try:
            with open(p, "rb") as fh:
                text = fh.read(_LIMIT).decode("utf-8", "replace")
        except OSError as e:
            denied = e.strerror or str(e)
            continue
        if _KNOWN.search(text):
            return ""
    return denied or "no sshd setting in it"
