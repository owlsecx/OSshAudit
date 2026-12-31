

from __future__ import annotations
from .deps import Any, Dict, List, Optional, Path, Tuple, base64, hashlib, re, shutil, struct, subprocess
from .config import CONFIG
from .knowledge import KEY_TYPES

# ═══════════════════════════════════════════════════════════════
# SSH PUBLIC KEY PARSING (native, no external dependency)
# ═══════════════════════════════════════════════════════════════

def _read_ssh_string(blob: bytes, off: int) -> Tuple[bytes, int]:
    if off + 4 > len(blob):
        raise ValueError("truncated key blob")
    (n,) = struct.unpack(">I", blob[off:off + 4])
    off += 4
    if n > len(blob) - off:
        raise ValueError("bad length in key blob")
    return blob[off:off + n], off + n

def _mpint_bits(b: bytes) -> int:
    b = b.lstrip(b"\x00")
    if not b:
        return 0
    return (len(b) - 1) * 8 + b[0].bit_length()

def key_bits_from_blob(ktype: str, blob: bytes) -> int:
    """Derive key size from the wire-format public key blob."""
    try:
        name, off = _read_ssh_string(blob, 0)
        t = name.decode("ascii", "replace")
        if t != ktype and not ktype.endswith("-cert-v01@openssh.com"):
            return 0
        if t == "ssh-rsa":
            _e, off = _read_ssh_string(blob, off)
            n, off = _read_ssh_string(blob, off)
            return _mpint_bits(n)
        if t == "ssh-dss":
            p, off = _read_ssh_string(blob, off)
            return _mpint_bits(p)
        if "nistp256" in t:
            return 256
        if "nistp384" in t:
            return 384
        if "nistp521" in t:
            return 521
        if "ed25519" in t:
            return 256
    except (ValueError, struct.error):
        return 0
    return 0

def fingerprint_sha256(blob: bytes) -> str:
    d = hashlib.sha256(blob).digest()
    return "SHA256:" + base64.b64encode(d).decode().rstrip("=")

def fingerprint_md5(blob: bytes) -> str:
    d = hashlib.md5(blob).hexdigest()  # display only, as ssh-keygen -E md5
    return "MD5:" + ":".join(d[i:i + 2] for i in range(0, 32, 2))

_KEYTYPE_RE = re.compile(
    r"(?:^|\s)((?:sk-)?(?:ssh-(?:rsa|dss|ed25519)|ecdsa-sha2-nistp(?:256|384|521))"
    r"(?:@openssh\.com)?(?:-cert-v01@openssh\.com)?)\s+([A-Za-z0-9+/=]{20,})(?:\s+(.*))?$")

def split_key_options(line: str) -> Tuple[str, str]:
    """
    Split an authorized_keys line into (options, rest). Options are a
    comma list before the key type and may contain quoted commas/spaces.
    """
    s = line.strip()
    m = _KEYTYPE_RE.search(s)
    if not m:
        return "", s
    start = m.start(1)
    return s[:start].strip(), s[start:]

def parse_options(opts: str) -> List[Tuple[str, str]]:
    out: List[Tuple[str, str]] = []
    cur, in_q = "", False
    for ch in opts:
        if ch == '"':
            in_q = not in_q
            cur += ch
        elif ch == "," and not in_q:
            if cur.strip():
                out.append(_opt_kv(cur.strip()))
            cur = ""
        else:
            cur += ch
    if cur.strip():
        out.append(_opt_kv(cur.strip()))
    return out

def _opt_kv(tok: str) -> Tuple[str, str]:
    if "=" in tok:
        k, v = tok.split("=", 1)
        return k.strip().lower(), v.strip().strip('"')
    return tok.lower(), ""

def parse_pubkey_line(line: str) -> Optional[Dict[str, Any]]:
    """Parse one public key / authorized_keys line → dict or None."""
    s = line.strip()
    if not s or s.startswith("#"):
        return None
    if not _KEYTYPE_RE.search(s):
        return {"valid": False, "raw": s[:80], "error": "no recognised key type / base64 blob"}
    opts, rest = split_key_options(s)
    parts = rest.split(None, 2)
    if len(parts) < 2:
        return {"valid": False, "raw": s[:80], "error": "unparseable line"}
    ktype, b64 = parts[0], parts[1]
    comment = parts[2] if len(parts) > 2 else ""
    try:
        blob = base64.b64decode(b64, validate=True)
    except (ValueError, base64.binascii.Error):  # type: ignore[attr-defined]
        return {"valid": False, "raw": s[:80], "type": ktype, "error": "invalid base64"}
    base_type = ktype.replace("-cert-v01@openssh.com", "")
    family, strength = KEY_TYPES.get(base_type, ("UNKNOWN", "unknown"))
    bits = key_bits_from_blob(ktype, blob)
    if family == "RSA":
        minb = int(CONFIG.get("min_rsa_bits", 3072))
        strength = "broken" if bits < 2048 else ("weak" if bits < minb else "strong")
    return {
        "valid": True, "type": ktype, "family": family, "bits": bits,
        "strength": strength, "comment": comment.strip(),
        "options": parse_options(opts), "options_raw": opts,
        "fp": fingerprint_sha256(blob), "md5": fingerprint_md5(blob),
        "cert": ktype.endswith("-cert-v01@openssh.com"),
    }

def ssh_keygen_info(path: Path) -> Optional[Dict[str, Any]]:
    """Use `ssh-keygen -l -f` when available (short timeout)."""
    if not CONFIG.get("use_ssh_keygen", True):
        return None
    exe = shutil.which("ssh-keygen")
    if not exe:
        return None
    try:
        r = subprocess.run([exe, "-l", "-f", str(path)], capture_output=True,
                           text=True, timeout=5)
    except (OSError, subprocess.TimeoutExpired):
        return None
    if r.returncode != 0:
        return None
    m = re.match(r"^(\d+)\s+(\S+)\s+(.*?)\s+\(([^)]+)\)\s*$", r.stdout.strip().splitlines()[0]
                 if r.stdout.strip() else "")
    if not m:
        return None
    return {"bits": int(m.group(1)), "fp": m.group(2), "comment": m.group(3),
            "family": m.group(4).upper()}
