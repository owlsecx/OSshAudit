

from __future__ import annotations
from .deps import Any, Dict, List, Optional, Path, Tuple, glob, os, re, stat
from .knowledge import SSHD_DEFAULTS, _CANON, canon

# ═══════════════════════════════════════════════════════════════
# MODULE 1a — sshd_config PARSER
# ═══════════════════════════════════════════════════════════════

# Directives that may legitimately appear multiple times and accumulate
_MULTI_KEYS = {"port", "listenaddress", "hostkey", "allowusers", "allowgroups",
               "denyusers", "denygroups", "acceptenv", "setenv", "subsystem",
               "include", "hostcertificate", "permitopen", "permitlisten"}

def split_config_line(line: str) -> Tuple[str, List[str]]:
    """
    Split one sshd/ssh config line into (keyword, args) honouring
    double-quotes and the optional '=' separator. Returns ('', []) for
    blanks and comments.
    """
    s = line.strip()
    if not s or s.startswith("#"):
        return "", []
    m = re.match(r"^([A-Za-z][A-Za-z0-9]*)\s*(?:=\s*|\s+)?(.*)$", s)
    if not m:
        return "", []
    key, rest = m.group(1), m.group(2)
    args: List[str] = []
    cur = ""
    in_q = False
    had = False
    for ch in rest:
        if ch == '"':
            in_q = not in_q
            had = True
            continue
        if ch == "#" and not in_q and not cur and not had:
            break
        if ch.isspace() and not in_q:
            if cur or had:
                args.append(cur)
                cur, had = "", False
            continue
        cur += ch
    if cur or had:
        args.append(cur)
    return key, args

def _read_text(path: Path) -> Tuple[Optional[str], str]:
    """Read a file → (text, error). Never raises."""
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            return f.read(), ""
    except FileNotFoundError:
        return None, "not found"
    except PermissionError:
        return None, "permission denied (try running as root)"
    except IsADirectoryError:
        return None, "is a directory"
    except OSError as e:
        return None, str(e)

def _resolve_include(pattern: str, base_dir: Path) -> List[Path]:
    p = os.path.expanduser(pattern)
    if not os.path.isabs(p):
        p = str(base_dir / p)
    try:
        return [Path(x) for x in sorted(glob.glob(p)) if os.path.isfile(x)]
    except (OSError, re.error):
        return []

class SshdConfig:
    """
    Parsed sshd_config. Global directives follow OpenSSH semantics:
    the FIRST obtained value wins (except multi-value keys which
    accumulate). Match blocks are captured separately.
    """

    def __init__(self, main_path: str) -> None:
        self.main_path = main_path
        self.files: List[Dict[str, Any]] = []
        self.values: Dict[str, List[str]] = {}
        self.sources: Dict[str, str] = {}
        self.multi: Dict[str, List[Tuple[str, str]]] = {}
        self.matches: List[Dict[str, Any]] = []
        self.unknown: List[Tuple[str, str]] = []
        self.duplicates: List[Tuple[str, str, str]] = []
        self.errors: List[str] = []
        self.loaded = False

    # -- parsing ---------------------------------------------------------
    def load(self) -> "SshdConfig":
        path = Path(self.main_path).expanduser()
        self._parse_file(path, depth=0, match=None)
        self.loaded = any(f.get("ok") for f in self.files)
        return self

    def load_text(self, text: str, label: str = "<text>") -> "SshdConfig":
        self.files.append({"path": label, "ok": True, "lines": text.count("\n") + 1,
                           "error": "", "mode": ""})
        self._parse_lines(text.splitlines(), label, Path("/etc/ssh"), 0, None)
        self.loaded = True
        return self

    def _parse_file(self, path: Path, depth: int, match: Optional[Dict[str, Any]]) -> None:
        if depth > 8:
            self.errors.append(f"Include depth exceeded at {path}")
            return
        if any(f["path"] == str(path) for f in self.files):
            return
        text, e = _read_text(path)
        entry = {"path": str(path), "ok": text is not None, "error": e,
                 "lines": (text.count("\n") + 1) if text else 0,
                 "mode": file_mode_str(path)}
        self.files.append(entry)
        if text is None:
            self.errors.append(f"{path}: {e}")
            return
        self._parse_lines(text.splitlines(), str(path), path.parent, depth, match)

    def _parse_lines(self, lines: List[str], src: str, base: Path, depth: int,
                     match: Optional[Dict[str, Any]]) -> None:
        cur_match = match
        for no, raw in enumerate(lines, 1):
            try:
                key, args = split_config_line(raw)
            except Exception:  # defensive — never crash on odd input
                continue
            if not key:
                continue
            lk = key.lower()
            where = f"{os.path.basename(src)}:{no}"
            if lk == "include":
                base_dir = Path("/etc/ssh") if not str(base).startswith("/") else base
                for pat in args:
                    targets = _resolve_include(pat, base_dir)
                    if not targets:
                        self.files.append({"path": pat, "ok": False,
                                           "error": "no files matched", "lines": 0, "mode": ""})
                    for t in targets:
                        self._parse_file(t, depth + 1, cur_match)
                continue
            if lk == "match":
                cur_match = {"criteria": " ".join(args), "where": where, "values": {}}
                self.matches.append(cur_match)
                continue
            if cur_match is not None:
                cur_match["values"].setdefault(lk, args)
                continue
            if lk not in _CANON and lk not in SSHD_DEFAULTS:
                self.unknown.append((key, where))
            if lk in _MULTI_KEYS:
                self.multi.setdefault(lk, []).append((" ".join(args), where))
                if lk not in self.values:
                    self.values[lk] = args
                    self.sources[lk] = where
                continue
            if lk in self.values:
                self.duplicates.append((canon(lk), where, self.sources[lk]))
                continue
            self.values[lk] = args
            self.sources[lk] = where

    # -- accessors -------------------------------------------------------
    def explicit(self, key: str) -> bool:
        return key.lower() in self.values

    def get(self, key: str, default: Optional[str] = None) -> str:
        lk = key.lower()
        if lk in self.values:
            return " ".join(self.values[lk])
        if default is not None:
            return default
        return SSHD_DEFAULTS.get(lk, "")

    def get_all(self, key: str) -> List[str]:
        lk = key.lower()
        if lk in self.multi:
            return [v for v, _ in self.multi[lk]]
        if lk in self.values:
            return [" ".join(self.values[lk])]
        return []

    def src(self, key: str) -> str:
        return self.sources.get(key.lower(), "default")

    def match_overrides(self, key: str) -> List[Tuple[str, str]]:
        lk = key.lower()
        return [(m["criteria"], " ".join(m["values"][lk]))
                for m in self.matches if lk in m["values"]]

    def as_dict(self) -> Dict[str, Any]:
        return {
            "main": self.main_path,
            "files": self.files,
            "values": {canon(k): " ".join(v) for k, v in self.values.items()},
            "multi": {canon(k): [x for x, _ in v] for k, v in self.multi.items()},
            "matches": [{"criteria": m["criteria"], "where": m["where"],
                         "values": {canon(k): " ".join(v) for k, v in m["values"].items()}}
                        for m in self.matches],
            "unknown": [k for k, _ in self.unknown],
            "duplicates": [list(d) for d in self.duplicates],
            "errors": self.errors,
        }

def file_mode_str(path: Path) -> str:
    try:
        st = path.stat()
        return oct(stat.S_IMODE(st.st_mode))
    except OSError:
        return ""

def _bool(v: str) -> Optional[bool]:
    v = (v or "").strip().lower()
    if v in ("yes", "true", "on", "1"):
        return True
    if v in ("no", "false", "off", "0"):
        return False
    return None

def parse_time(v: str) -> Optional[int]:
    """Parse sshd time format (e.g. 1m30s, 120, 2h) into seconds."""
    v = (v or "").strip().lower()
    if not v:
        return None
    if v.isdigit():
        return int(v)
    total = 0
    mult = {"s": 1, "m": 60, "h": 3600, "d": 86400, "w": 604800}
    for num, unit in re.findall(r"(\d+)([smhdw]?)", v):
        total += int(num) * mult.get(unit or "s", 1)
    return total if total or v.startswith("0") else None

def _to_int(v: str) -> Optional[int]:
    try:
        return int(str(v).strip().split()[0])
    except (ValueError, IndexError):
        return None
