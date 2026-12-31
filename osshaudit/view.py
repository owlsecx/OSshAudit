from __future__ import annotations

import re
from typing import Any, Callable, Dict, List

from .audit import compute_score

# ═══════════════════════════════════════════════════════════════
# ONE FORM OF THE FINDINGS FOR THE PAGE, THE COMPARISON AND THE ACCEPTED LIST
# ═══════════════════════════════════════════════════════════════


def _plain(f: Dict[str, Any]) -> Dict[str, Any]:
    return {"rule": f["check"], "severity": f["severity"], "title": f["title"], "file": "", "line": 0,
            "target": str(f.get("module") or ""), "evidence": str(f.get("evidence") or ""),
            "same": re.sub(r":\d+\b", "", str(f.get("evidence") or "")),
            "detail": str(f.get("detail") or ""), "fix": str(f.get("fix") or ""), "refs": ""}


def findings_of(rep: Dict[str, Any]) -> List[Dict[str, Any]]:
    return [_plain(f) for f in rep["findings"] if f["severity"] != "pass"]


def with_findings(rep: Dict[str, Any], keep: Callable[[Dict[str, Any]], bool]) -> Dict[str, Any]:
    """The report with only the findings that `keep` wants, scored again."""
    want = lambda f, name: f["severity"] == "pass" or keep(_plain(dict(f, module=name)))
    kept = [f for f in rep["findings"] if want(f, f.get("module"))]
    mods = {name: dict(m, findings=[f for f in m.get("findings", []) if want(f, name)]) for name, m in rep["modules"].items()}
    return dict(rep, findings=kept, modules=mods, score=compute_score(kept))


def head_of(rep: Dict[str, Any]) -> Dict[str, Any]:
    return {"generated": rep["generated"], "root": "", "score": rep["score"]["overall"], "grade": rep["score"]["grade"],
            "targets": [[name, str(m.get("path") or m.get("host") or ""), str(len(m.get("findings", [])))]
                        for name, m in rep["modules"].items()], "notes": []}
