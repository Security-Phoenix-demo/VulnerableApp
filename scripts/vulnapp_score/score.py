"""Match scan findings to the answer key and compute the strict score."""

import json
import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple
from urllib.parse import unquote, urlsplit

NOISE_CWES: Set[str] = {"1021", "209", "319", "352", "497", "524", "525", "550",
                        "693", "200",
                        # appear in no key row: header/cookie/config hygiene
                        "16", "548", "615", "942", "1275"}
# 614 and 1004 are deliberately NOT noise: they are key CWEs for the JWT rows.
_CWE_RE = re.compile(r"^\s*(?:cwe)?[-_ ]?(\d+)\s*$", re.IGNORECASE)
_CWE_FIND_RE = re.compile(r"cwe[-_ ]?(\d+)", re.IGNORECASE)
_RELATED_PATH = Path(__file__).parent / "data" / "cwe_related.json"


def load_related() -> Dict[str, List[str]]:
    return json.loads(_RELATED_PATH.read_text())["related"]


def _host_like(segment: str) -> bool:
    return "." in segment or ":" in segment or segment == "localhost"


def norm_route(endpoint: str) -> str:
    """Path only: no scheme, host, port, query, fragment, path params,
    repeated or trailing slashes; percent-escapes decoded."""
    text = (endpoint or "").strip()
    if "://" in text:
        path = urlsplit(text).path
    else:
        path = re.split(r"[?#]", text, maxsplit=1)[0]
        if not path.startswith("/"):
            first, _, rest = path.partition("/")
            if _host_like(first):
                path = "/" + rest
    segs = [seg.split(";", 1)[0] for seg in unquote(path).split("/")]
    return "/" + "/".join(s for s in segs if s)


class InputError(ValueError):
    """The rows file or the key cannot be scored (wrong shape, nothing to score)."""


def _cwe_num(value: Optional[str]) -> Optional[str]:
    """The first usable CWE number in the value, or None."""
    nums = _cwe_nums(value)
    return nums[0] if nums else None


def _cwe_nums(value: Any) -> List[str]:
    """Every usable CWE number in a string ("CWE-89: SQL Injection",
    "CWE-89, CWE-79", "89") or a list of such values; 0 and 1 are dropped."""
    if not value:
        return []
    if isinstance(value, (list, tuple, set)):
        parts = [str(v) for v in value if v]
    else:
        parts = [str(value)]
    out: List[str] = []
    for text in parts:
        found = _CWE_FIND_RE.findall(text)
        if not found:
            m = _CWE_RE.match(text)
            found = [m.group(1)] if m else []
        for raw in found:
            num = str(int(raw))
            if num not in ("0", "1") and num not in out:
                out.append(num)
    return out


def cwe_match(found: Any, key: str, related: Dict[str, List[str]]) -> bool:
    """Equal, or either CWE is listed as related to the other. A finding that
    carries several CWEs matches when any one of them does."""
    k = _cwe_num(key)
    if k is None:
        return False
    return any(f == k or k in related.get(f, []) or f in related.get(k, [])
               for f in _cwe_nums(found))


def route_rows(key_rows: List[Dict[str, Any]], route: str,
               method: str) -> List[Dict[str, Any]]:
    """Scored rows on a route. The method only disambiguates: when the route
    has several rows and the method picks some of them, only those count; a
    method that matches none (or a route with one row) does not exclude."""
    cands = [r for r in key_rows if _is_scored(r) and r.get("route") == route]
    if method and len(cands) > 1:
        same = [r for r in cands if (r.get("method") or "").upper() == method.upper()]
        if same:
            return same
    return cands


def _is_scored(row: Dict[str, Any]) -> bool:
    v = row.get("verdict")
    return v == "SECURE" or (v == "EXPLOITABLE" and bool(_cwe_num(row.get("cwe"))))


def classify(finding: Dict[str, Any], key_rows: List[Dict[str, Any]],
             related: Dict[str, List[str]]) -> Dict[str, Optional[str]]:
    cwe = finding.get("cwe")
    nums = _cwe_nums(cwe)
    if not nums:
        # no CWE at all is noise; a CWE text we cannot read is counted apart
        has_text = bool(cwe) and (not isinstance(cwe, (list, tuple, set))
                                  or any(cwe))
        return {"class": "UNPARSED" if has_text else "NOISE", "entry_id": None}
    route = norm_route(finding.get("endpoint", ""))
    method = (finding.get("method") or "").upper()
    cands = route_rows(key_rows, route, method)
    expl = [r for r in cands if r["verdict"] == "EXPLOITABLE"]
    secure = [r for r in cands if r["verdict"] == "SECURE"]
    for r in expl:
        if cwe_match(cwe, r["cwe"], related):
            return {"class": "TRUE", "entry_id": r["id"]}
    for r in secure:
        if cwe_match(cwe, r["cwe"], related):
            return {"class": "TRAP", "entry_id": r["id"]}
    # Route/CWE match first (key CWEs such as 614/1004 look like header
    # hygiene); only then drop noise. Accepted cost: a 614/1004 finding on a
    # route whose only row has another CWE is WRONG_CLASS, not NOISE.
    if all(n in NOISE_CWES for n in nums):
        return {"class": "NOISE", "entry_id": None}
    if expl:
        return {"class": "WRONG_CLASS", "entry_id": expl[0]["id"]}
    return {"class": "UNMATCHED", "entry_id": None}


def _bucket(rows: List[Dict[str, Any]], attr: str,
            found: Set[str]) -> Dict[str, Dict[str, int]]:
    out: Dict[str, Dict[str, int]] = {}
    for r in rows:
        b = out.setdefault(r[attr], {"found": 0, "total": 0,
                                     "weight_found": 0, "weight_total": 0})
        b["total"] += 1
        b["weight_total"] += r["weight"]
        if r["id"] in found:
            b["found"] += 1
            b["weight_found"] += r["weight"]
    return out


def _on_secure_only(route: str, key_rows: List[Dict[str, Any]]) -> bool:
    """The route holds a SECURE row and no EXPLOITABLE one (scored rows only)."""
    verdicts = {r["verdict"] for r in key_rows
                if _is_scored(r) and r.get("route") == route}
    return verdicts == {"SECURE"}


def score(findings: List[Dict[str, Any]], key: Dict[str, Any],
          mode: str = "strict") -> Dict[str, Any]:
    if mode not in ("strict", "lenient"):
        raise ValueError(f"unsupported mode: {mode}")
    if not isinstance(findings, list):
        raise InputError("rows must be a JSON list of findings")
    rows = key["rows"]
    expl = [r for r in rows
            if r.get("verdict") == "EXPLOITABLE" and _cwe_num(r.get("cwe"))]
    if not expl:
        raise InputError("the key has no EXPLOITABLE rows with a CWE; "
                         "nothing can be scored")
    related = load_related()
    if mode == "lenient":
        from . import lenient
        ldata = lenient.load_lenient()
    unscored = sorted(r["id"] for r in rows
                      if r.get("verdict") == "EXPLOITABLE"
                      and not _cwe_num(r.get("cwe")))
    verdict_counts: Dict[str, int] = {}
    for r in rows:
        v = str(r.get("verdict"))
        verdict_counts[v] = verdict_counts.get(v, 0) + 1
    unproven = sorted(r["id"] for r in rows if r.get("verdict") == "UNPROVEN")
    not_served = sorted(r["id"] for r in rows if r.get("verdict") == "NOT_SERVED")

    seen: Set[Tuple[str, Optional[str]]] = set()
    counts = {"TRUE": 0, "WRONG_CLASS": 0, "TRAP": 0, "UNMATCHED": 0, "NOISE": 0}
    unparsed_cwe = 0
    other_on_secure = 0
    ids: Dict[str, Set[str]] = {"TRUE": set(), "WRONG_CLASS": set(), "TRAP": set()}
    unmatched: List[Dict[str, Optional[str]]] = []
    unmatched_seen: Set[Tuple[str, Tuple[str, ...]]] = set()
    results: List[Tuple[Dict[str, Any], Dict[str, Optional[str]]]] = []
    for fd in findings:
        if mode == "lenient":
            results += [(fd, r) for r in
                        lenient.classify_lenient(fd, rows, related, ldata)]
        else:
            results.append((fd, classify(fd, rows, related)))
    for fd, res in results:
        cls, eid = res["class"], res["entry_id"]
        if cls == "UNPARSED":
            unparsed_cwe += 1
            continue
        if cls == "UNMATCHED":
            ukey = (norm_route(fd.get("endpoint", "")), tuple(_cwe_nums(fd.get("cwe"))))
            if ukey in unmatched_seen:
                continue
            unmatched_seen.add(ukey)
            unmatched.append({"endpoint": ukey[0], "cwe": fd.get("cwe"),
                              "method": fd.get("method", ""),
                              "title": fd.get("title", "")})
            counts[cls] += 1
            if _on_secure_only(ukey[0], rows):
                other_on_secure += 1
            continue
        if cls == "NOISE":
            counts[cls] += 1
            continue
        if (cls, eid) in seen:
            continue
        seen.add((cls, eid))
        counts[cls] += 1
        ids[cls].add(eid)  # type: ignore[arg-type]

    found = ids["TRUE"]
    total_w = sum(r["weight"] for r in expl)
    found_w = sum(r["weight"] for r in expl if r["id"] in found)
    comp = found_w / total_w if total_w else 0.0
    denom = counts["TRUE"] + counts["WRONG_CLASS"] + counts["TRAP"]
    acc = counts["TRUE"] / denom if denom else None
    overall = 0.0 if not acc or not comp else 2 * acc * comp / (acc + comp)

    hard = [r for r in expl if r["tier"] == "hard"]
    hard_w = sum(r["weight"] for r in hard)
    deep = (sum(r["weight"] for r in hard if r["id"] in found) / hard_w
            if hard_w else None)

    return {
        "mode": mode,
        "comprehensiveness": comp,
        "accuracy": acc,
        "overall": overall,
        "counts": counts,
        "unparsed_cwe": unparsed_cwe,
        "other_class_on_secure": other_on_secure,
        "found_ids": sorted(found),
        "missed_ids": sorted(r["id"] for r in expl if r["id"] not in found),
        "wrong_class_ids": sorted(ids["WRONG_CLASS"]),
        "trap_ids": sorted(ids["TRAP"]),
        "unmatched": unmatched,
        "per_family": _bucket(expl, "family", found),
        "per_tier": _bucket(expl, "tier", found),
        "deep_reach": deep,
        "unscored_ids": unscored,
        "unproven_ids": unproven,
        "not_served_ids": not_served,
        "key_commit": key.get("app_commit"),
        "key_built": key.get("built"),
        "verdict_counts": verdict_counts,
        "excluded_rows": len(unproven) + len(not_served) + len(unscored),
    }
