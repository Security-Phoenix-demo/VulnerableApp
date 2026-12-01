"""Lenient matching rules, applied on top of the strict classifier.

Rules (tried after strict TRUE/TRAP, before the noise / WRONG_CLASS /
UNMATCHED fallback):
  1. joined endpoints ("a, b", "a + b", "a -> b") and a leading HTTP verb are
     split; each part may match its own row;
  2. a finding whose title names a route counts for that route;
  3. extra CWEs from cwe_lenient.json "accept";
  4. a finding on the route whose TITLE matches the row's "title_terms"
     regex counts with any CWE.
A lenient match on a SECURE row is a TRAP, on an EXPLOITABLE row it is TRUE.
"""

import json
import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from . import score as _strict

LENIENT_PATH = Path(__file__).parent / "data" / "cwe_lenient.json"
_SPLIT_RE = re.compile(r"\s*(?:,|\+|->)\s*")
_VERB_RE = re.compile(
    r"^\s*(GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)\s+(\S.*)$", re.IGNORECASE)
Result = Dict[str, Optional[str]]


def load_lenient() -> Dict[str, Any]:
    return json.loads(LENIENT_PATH.read_text())


def split_endpoint(endpoint: str) -> List[Tuple[str, str]]:
    """(method, endpoint) parts; method is "" unless a verb prefixed it."""
    parts: List[Tuple[str, str]] = []
    for raw in _SPLIT_RE.split(endpoint or ""):
        if not raw.strip():
            continue
        m = _VERB_RE.match(raw)
        parts.append((m.group(1).upper(), m.group(2)) if m else ("", raw.strip()))
    return parts or [("", "")]


def _title_routes(title: str, rows: List[Dict[str, Any]]) -> List[str]:
    out: List[str] = []
    for route in sorted({r.get("route") for r in rows if r.get("route")}):
        if re.search(re.escape(route) + r"(?![A-Za-z0-9_])", title or "",
                     re.IGNORECASE):
            out.append(route)
    return out


def _row_matches(row: Dict[str, Any], cwe: Optional[str], title: str,
                 related: Dict[str, List[str]], data: Dict[str, Any]) -> bool:
    if cwe and _strict.cwe_match(cwe, row["cwe"], related):
        return True
    knum = _strict._cwe_num(row["cwe"])
    accepted = data.get("accept", {}).get(knum or "", {}).get("cwes", [])
    if any(n in accepted for n in _strict._cwe_nums(cwe)):
        return True
    terms = data.get("title_terms", {}).get(knum or "")
    return bool(terms and re.search(terms, title or "", re.IGNORECASE))


def _credit(route: str, method: str, cwe: Optional[str], title: str,
            key_rows: List[Dict[str, Any]], related: Dict[str, List[str]],
            data: Dict[str, Any]) -> Optional[Result]:
    """Strict CWE match over all candidate rows (EXPLOITABLE, then SECURE)
    first; accept / title_terms only when strict credited nothing."""
    cands = _strict.route_rows(key_rows, route, method)
    for use_lenient in (False, True):
        for verdict, cls in (("EXPLOITABLE", "TRUE"), ("SECURE", "TRAP")):
            for r in cands:
                if r["verdict"] != verdict:
                    continue
                ok = (_row_matches(r, cwe, title, related, data) if use_lenient
                      else _strict.cwe_match(cwe, r["cwe"], related))
                if ok:
                    return {"class": cls, "entry_id": r["id"]}
    return None


def classify_lenient(finding: Dict[str, Any], key_rows: List[Dict[str, Any]],
                     related: Dict[str, List[str]],
                     data: Dict[str, Any]) -> List[Result]:
    """One result per credited entry (a split finding may credit several).
    If any part is TRUE, TRAP parts are dropped."""
    cwe = finding.get("cwe")
    title = finding.get("title") or ""
    base_method = (finding.get("method") or "").upper()
    parts = [(_strict.norm_route(p), v or base_method)
             for v, p in split_endpoint(finding.get("endpoint", ""))]
    targets = list(dict.fromkeys(parts))
    credits: List[Result] = []
    seen = set()

    def run(tgts: List[Tuple[str, str]]) -> None:
        for route, method in tgts:
            c = _credit(route, method, cwe, title, key_rows, related, data)
            if c and c["entry_id"] not in seen:
                seen.add(c["entry_id"])
                credits.append(c)

    run(targets)
    if not credits:  # rule 2: title routes only as a fallback
        run([(r, base_method) for r in _title_routes(title, key_rows)])
    if any(c["class"] == "TRUE" for c in credits):
        credits = [c for c in credits if c["class"] == "TRUE"]
    if credits:
        return credits

    # Fallback: strict verdict per part; prefer WRONG_CLASS, else the first.
    fallbacks = [_strict.classify(
        dict(finding, endpoint=part, method=verb or finding.get("method", "")),
        key_rows, related) for verb, part in split_endpoint(
            finding.get("endpoint", ""))]
    for res in fallbacks:
        if res["class"] == "WRONG_CLASS":
            return [res]
    return [fallbacks[0]]
