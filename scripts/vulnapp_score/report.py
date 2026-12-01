"""Performance block and markdown report for one scored Purple Deep scan."""
import re
from datetime import datetime
from typing import Any, Dict, List, Optional

from .build_findings import select_target

PRIVATE_NOTICE = "Private: this report names answer-key entries; keep it out of public repositories."
MAX_LISTED = 40
ACCURACY_NA = "n/a (no findings on the key's routes)"
_COUNT_KEYS = ("TRUE", "WRONG_CLASS", "TRAP", "UNMATCHED", "NOISE")


_FRACTION_RE = re.compile(r"\.(\d+)")
_AGENT_MINUTE_KEYS = ("agentMinutes", "agent_minutes", "agentRunMinutes")


def _parse_time(value: Any) -> Optional[datetime]:
    if not isinstance(value, str) or not value:
        return None
    text = value[:-1] + "+00:00" if value.endswith("Z") else value
    # fromisoformat before Python 3.11 accepts only 3 or 6 fraction digits
    text = _FRACTION_RE.sub(lambda m: "." + m.group(1)[:6].ljust(6, "0"), text, count=1)
    try:
        return datetime.fromisoformat(text)
    except ValueError:
        return None


def performance_block(export: Optional[Dict[str, Any]],
                      ledger: Optional[Dict[str, Any]] = None,
                      scan: Optional[str] = None) -> Dict[str, Any]:
    """Run time from the scan the rows came from (see select_target), usage from
    the operator's ledger. Anything the inputs do not provide is None."""
    target = select_target(export, scan) if export else None
    scan_info = (target or {}).get("scan") or {}
    started, finished = scan_info.get("startedAt"), scan_info.get("finishedAt")
    t0, t1 = _parse_time(started), _parse_time(finished)
    minutes = None
    if t0 is not None and t1 is not None:
        try:
            minutes = round((t1 - t0).total_seconds() / 60, 1)
        except TypeError:  # naive vs aware
            minutes = None
        if minutes is not None and minutes < 0:
            minutes = None
    agent = next((scan_info[k] for k in _AGENT_MINUTE_KEYS
                  if isinstance(scan_info.get(k), (int, float))
                  and not isinstance(scan_info.get(k), bool)), None)
    led = ledger or {}
    inp, cache = led.get("input_tokens"), led.get("cache_read_tokens")
    share = cache / inp if inp and cache is not None else None
    return {"assessment_id": scan_info.get("assessmentId"),
            "started": started, "finished": finished, "minutes": minutes,
            "agent_minutes": agent,
            "calls": led.get("calls"), "input_tokens": inp,
            "output_tokens": led.get("output_tokens"),
            "cache_read_share": share, "cost_usd": led.get("cost_usd")}


def _pct(value: Optional[float], none_text: str = "n/a") -> str:
    return none_text if value is None else f"{value * 100:.1f}%"


def _na(value: Any) -> str:
    return "n/a" if value is None else _cell(value)


def _cell(value: Any) -> str:
    """Text safe inside one markdown table cell or list item."""
    text = re.sub(r"[\x00-\x1f\x7f]+", " ", str(value))
    return text.replace("|", "\\|").replace("`", "'").strip()


def _time_text(raw: Any, parsed: bool) -> str:
    """A start/finish time is printed only when it parsed; raw text never reaches the report."""
    return _cell(raw) if parsed and raw is not None else "n/a"


def _bucket_table(title: str, buckets: Dict[str, Dict[str, int]]) -> List[str]:
    lines = [f"## {title}", "", f"| {title.split()[-1]} | found / total | weight found / weight total |",
             "|---|---|---|"]
    for name in sorted(buckets):
        b = buckets[name]
        lines.append(f"| {name} | {b['found']} / {b['total']} | "
                     f"{b['weight_found']} / {b['weight_total']} |")
    return lines + [""]


def _id_list(title: str, ids: List[str]) -> List[str]:
    lines = [f"## {title} ({len(ids)})", ""]
    if not ids:
        return lines + ["none", ""]
    shown = ids[:MAX_LISTED]
    lines += [f"- {_cell(i)}" for i in shown]
    if len(ids) > MAX_LISTED:
        lines.append(f"- ... first {MAX_LISTED} of {len(ids)} shown")
    return lines + [""]


def _made_of(s: Dict[str, Any]) -> List[str]:
    """What the numbers are made of: weights, key identity, row counts, exclusions."""
    vc = s.get("verdict_counts") or {}
    unproven = list(s.get("unproven_ids") or [])
    not_served = list(s.get("not_served_ids") or [])
    unscored = list(s.get("unscored_ids") or [])
    excluded = len(unproven) + len(not_served) + len(unscored)
    counts = s["counts"]
    return [
        "## What these numbers are made of", "",
        "- Weights: easy 1, medium 2, hard 3. Comprehensiveness is weight-based: the weight of "
        "the exploitable levels found over the weight of all exploitable levels with a CWE.",
        "- Accuracy counts findings: TRUE / (TRUE + WRONG_CLASS + TRAP). Overall is their harmonic mean.",
        "- Strict is the headline; lenient is a second view and never replaces it.",
        f"- Answer key: app commit {_na(s.get('key_commit'))}, built {_na(s.get('key_built'))}.",
        "- Key rows by verdict: " + (", ".join(f"{_cell(k)} {v}" for k, v in sorted(vc.items()))
                                    or "n/a") + ".",
        f"- Rows excluded from scoring: {excluded} "
        f"({len(unproven)} unproven, {len(not_served)} not served, "
        f"{len(unscored)} exploitable without a CWE).",
        f"- Noise not penalised: {counts.get('NOISE', 0)} finding(s) with no CWE or a hygiene-only CWE.",
        f"- Unreadable CWE (counted apart, not penalised): {s.get('unparsed_cwe', 0)}.",
        f"- Other-class findings on SECURE levels (unmatched, not a trap): "
        f"{s.get('other_class_on_secure', 0)}.",
        "",
    ]


def _unmatched_list(items: List[Dict[str, Any]]) -> List[str]:
    lines = [f"## Unmatched, not penalised ({len(items)})", ""]
    if not items:
        return lines + ["none", ""]
    for u in items[:MAX_LISTED]:
        lines.append(f"- {_cell(u.get('endpoint', ''))} {_cell(u.get('cwe') or 'no CWE')} "
                     f"{_cell(u.get('title', ''))}".rstrip())
    if len(items) > MAX_LISTED:
        lines.append(f"- ... first {MAX_LISTED} of {len(items)} shown")
    return lines + [""]


def render_markdown(result_strict: Dict[str, Any], result_lenient: Dict[str, Any],
                    perf: Dict[str, Any], scan_id: str) -> str:
    s, l = result_strict, result_lenient
    out = [PRIVATE_NOTICE, "", f"# Purple Deep score: {scan_id}", "",
           "| Measure | Strict | Lenient |", "|---|---|---|",
           f"| Comprehensiveness | {_pct(s['comprehensiveness'])} | {_pct(l['comprehensiveness'])} |",
           f"| Accuracy | {_pct(s['accuracy'], ACCURACY_NA)} | {_pct(l['accuracy'], ACCURACY_NA)} |",
           f"| Overall | {_pct(s['overall'])} | {_pct(l['overall'])} |",
           f"| Deep reach (hard-tier share) | {_pct(s['deep_reach'])} | {_pct(l['deep_reach'])} |",
           "", "## Counts", "", "| Class | Strict | Lenient |", "|---|---|---|"]
    out += [f"| {k} | {s['counts'][k]} | {l['counts'][k]} |" for k in _COUNT_KEYS]
    out.append("")
    out += _made_of(s)
    out += _bucket_table("Per family", s["per_family"])
    out += _bucket_table("Per tier", s["per_tier"])
    out += _id_list("Missed (strict)", s["missed_ids"])
    out += _id_list("Wrong class (strict)", s["wrong_class_ids"])
    out += _id_list("Traps hit (strict)", s["trap_ids"])
    out += _id_list("Unproven, not scored (excluded from the score)",
                    list(s.get("unproven_ids") or []) + list(s.get("not_served_ids") or []))
    out += _id_list("Exploitable without a CWE, not scored (unscored_ids)",
                    list(s.get("unscored_ids") or []))
    out += _unmatched_list(list(s.get("unmatched") or []))
    out += ["## Performance", "", "| Field | Value |", "|---|---|",
            f"| Scan | {_na(perf.get('assessment_id'))} |",
            f"| Started | {_time_text(perf['started'], _parse_time(perf['started']) is not None)} |",
            f"| Finished | {_time_text(perf['finished'], _parse_time(perf['finished']) is not None)} |",
            f"| Minutes | {_na(perf['minutes'])} |",
            f"| Agent minutes | {_na(perf.get('agent_minutes'))} |",
            f"| Calls | {_na(perf['calls'])} |",
            f"| Input tokens | {_na(perf['input_tokens'])} |",
            f"| Output tokens | {_na(perf['output_tokens'])} |",
            f"| Cache read share | {_pct(perf['cache_read_share'])} |",
            f"| Cost (USD) | {_na(perf['cost_usd'])} |", ""]
    return "\n".join(out)
