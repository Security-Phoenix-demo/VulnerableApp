"""Turn ONE Purple Deep web-scan export into scorer input rows.

Usage: python3 -m vulnapp_score.build_findings export.json <assessmentId prefix> rows.json

Each row is {"endpoint", "cwe", "method", "title"}: one row per finding (its own
endpoint and method) and one per family endpoint (empty method), carrying the
family CWE and the family weakness as title. A full URL becomes its path; a joined
endpoint ("a, b") is kept as written (the lenient scorer splits it). A finding
whose family is missing gets cwe None and an empty title. Rows are de-duplicated
and sorted. An export that does not hold exactly one scan with that prefix is
refused (exports can be cumulative or belong to another scan).
"""
import json
import os
import re
import sys
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse


MIN_PREFIX = 6


class ExportMismatch(ValueError):
    """The export does not hold exactly one scan matching the prefix."""


def _norm(endpoint: Any) -> str:
    e = str(endpoint or "").strip()
    if e.startswith("http") and "," not in e:
        return urlparse(e).path
    return re.sub(r"https?://[^/\s,]+", "", e)


def _pick_target(export: Dict[str, Any], prefix: str) -> Dict[str, Any]:
    prefix = str(prefix).strip()
    if len(prefix) < MIN_PREFIX:
        raise ExportMismatch(
            f"assessment prefix must be at least {MIN_PREFIX} characters, got {prefix!r}")
    hits = [t for t in export.get("targets") or []
            if str((t.get("scan") or {}).get("assessmentId", "")).startswith(prefix)]
    if not hits:
        raise ExportMismatch(f"no target with assessmentId starting {prefix!r}")
    if len(hits) > 1:
        ids = ", ".join(str(t["scan"]["assessmentId"]) for t in hits)
        raise ExportMismatch(f"prefix {prefix!r} is ambiguous, matches: {ids}")
    return hits[0]


def select_target(export: Dict[str, Any], scan: Optional[str] = None) -> Dict[str, Any]:
    """The one scan to score. With a prefix, exactly one assessmentId must match
    (see _pick_target). Without one, the export must hold exactly one scan: a
    cumulative export never silently falls back to its first target."""
    if scan:
        return _pick_target(export, scan)
    targets = export.get("targets") or []
    if not targets:
        raise ExportMismatch("the export holds no scan")
    if len(targets) > 1:
        raise ExportMismatch(
            f"the export holds {len(targets)} scans; select one with --scan <assessmentId prefix>")
    return targets[0]


def _list(value: Any) -> List[Any]:
    """A JSON list, or an empty one (a string must not be iterated per character)."""
    return value if isinstance(value, list) else []


def build_rows(export: Dict[str, Any], assessment_prefix: str) -> List[Dict[str, Any]]:
    """Rows for the one scan whose assessmentId starts with the prefix."""
    target = _pick_target(export, assessment_prefix)
    family_list = [f for f in _list((target.get("report") or {}).get("families"))
                   if isinstance(f, dict)]
    # only families that carry an id can be looked up; a missing id never collides on None
    families = {f["familyId"]: f for f in family_list if f.get("familyId") is not None}
    rows = set()  # type: set[Tuple[str, Optional[str], str, str]]
    for f in _list(target.get("findings")):
        fid = f.get("familyId")
        fam = (families.get(fid) if fid is not None else None) or {}
        rows.add((_norm(f.get("endpoint")), fam.get("cwe") or None,
                  f.get("method") or "", fam.get("weakness") or ""))
    for fam in family_list:
        for e in _list(fam.get("endpoints")):
            rows.add((_norm(e), fam.get("cwe") or None, "", fam.get("weakness") or ""))
    ordered = sorted(rows, key=lambda r: (r[0], r[1] or "", r[2], r[3]))
    return [{"endpoint": e, "cwe": c, "method": m, "title": t} for e, c, m, t in ordered]


def main(argv: Optional[List[str]] = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    if len(args) != 3:
        print("usage: build_findings export.json <assessmentId prefix> rows.json", file=sys.stderr)
        return 1
    src, prefix, dst = args
    try:
        export = json.loads(Path(src).read_text())
        rows = build_rows(export, prefix)
        scan_id = _pick_target(export, prefix)["scan"]["assessmentId"]
        out = Path(dst)
        fd, tmp = tempfile.mkstemp(dir=str(out.parent), prefix=".vs-", suffix=".tmp")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(json.dumps(rows, indent=1))
            os.replace(tmp, out)
        except BaseException:
            Path(tmp).unlink(missing_ok=True)
            raise
    except (OSError, ValueError, AttributeError, TypeError, KeyError) as exc:
        print(f"{src}: {exc}", file=sys.stderr)
        return 1
    print(f"rows={len(rows)} scan={scan_id}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
