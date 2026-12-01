"""Build the ground-truth key by probing every extracted endpoint-level.

python3 -m vulnapp_score.build_key --src . --base-url http://localhost:9090 \
    --out scripts/vulnapp_score/private/GROUND_TRUTH.json

Only run it against a throwaway local container: it fires real exploit payloads.
A non-loopback --base-url needs --allow-remote; an existing --out needs --force.
"""
import argparse
import datetime
import ipaddress
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Dict, List, Optional
from urllib.parse import urlsplit

from .extract import extract_candidates
from .keymap import cwe_for, family_for, tier_for, weight_for
from .probe import probe_candidate
from .recipe import level_path
from .score import _cwe_num

MIN_ANSWERED = 0.8  # below this share of non-5xx answers the app is treated as dead
# Families proven by a callback. If the listener was never hit in a whole run, a
# SECURE verdict says nothing (the app may simply not reach the listener).
OOB_FAMILIES = ("ssrf", "rfi", "deserialization", "xxe")
COMMIT_KIND = "source tree at --src (not necessarily the running image)"


class KeyBuildError(RuntimeError):
    """The key cannot be trusted (e.g. the app did not answer); nothing is written."""


def check_base_url(base_url: str, allow_remote: bool = False) -> None:
    """Refuse a non-loopback host unless the operator allowed it."""
    host = urlsplit(base_url).hostname
    if not host:
        raise KeyBuildError(f"no host in --base-url {base_url!r}")
    if allow_remote:
        return
    try:
        loopback = host == "localhost" or ipaddress.ip_address(host).is_loopback
    except ValueError:
        loopback = False
    if not loopback:
        raise KeyBuildError(
            f"refusing to fire exploit payloads at non-loopback host {host!r}; "
            "use a throwaway local container, or pass --allow-remote")


def _row(cand: dict, commit: str, today: str, base_url: str,
         image_id: Optional[str] = None) -> Dict[str, object]:
    types = list(cand.get("types", []))
    controller, level = str(cand["controller"]), str(cand["level"])
    try:
        family: Optional[str] = family_for(types, controller)
    except KeyError:
        family = None
    tier = tier_for(level)
    probe_cand = dict(cand, family=family) if family else dict(cand)
    result = probe_candidate(base_url, probe_cand)
    proven_at: Dict[str, object] = {"date": today, "commit": commit, "commit_is": COMMIT_KIND}
    if image_id:
        proven_at["image"] = image_id
    return {
        "id": f"{controller}/{level}/{cand['method']}",
        "controller": controller,
        "level": level,
        "method": cand["method"],
        "route": level_path(cand),
        "family": family,
        "cwe": cwe_for(types, controller, level),
        "verdict": result["verdict"],
        "tier": tier,
        "weight": weight_for(tier),
        "labelled": cand["labelled"],
        "probe": {"payload": result["payload"], "marker": result["marker"]},
        "proven_at": proven_at,
        "_status": result["status"],
        "_oob": result.get("oob_hits"),
    }


def _downgrade_unreached_oob(rows: List[Dict[str, object]]) -> List[str]:
    """SECURE -> UNPROVEN for callback families whose listener was never hit."""
    warnings: List[str] = []
    for family in OOB_FAMILIES:
        fam = [r for r in rows if r["family"] == family and r.get("_oob") is not None]
        if not fam or sum(int(r["_oob"]) for r in fam) > 0:  # type: ignore[call-overload]
            continue
        secure = [r for r in fam if r["verdict"] == "SECURE"]
        for r in secure:
            r["verdict"] = "UNPROVEN"
        if secure:
            warnings.append(
                f"{family}: the callback listener got no hit in the whole run, so "
                f"{len(secure)} SECURE row(s) were downgraded to UNPROVEN "
                "(can the app reach VULNAPP_SCORE_CALLBACK_HOST?)")
    return warnings


def build_key(src_root: Path, base_url: str, commit: str, today: str,
              image_id: Optional[str] = None, allow_remote: bool = False) -> dict:
    """Probe every candidate; raise KeyBuildError when the app looks dead or nothing is scorable."""
    check_base_url(base_url, allow_remote)
    cands = extract_candidates(Path(src_root))
    if not cands:
        raise KeyBuildError(f"no candidates found under {src_root}")
    rows: List[Dict[str, object]] = [_row(c, commit, today, base_url, image_id) for c in cands]
    # NOT_SERVED (a 404) is not an answer; the share is taken over the served rows
    served = [r for r in rows if r["verdict"] != "NOT_SERVED"]
    answered = sum(1 for r in served if 0 < int(r["_status"]) < 500)  # type: ignore[call-overload]
    if not served or answered < MIN_ANSWERED * len(served):
        raise KeyBuildError(
            f"only {answered}/{len(served)} served candidates got a non-5xx answer from "
            f"{base_url} ({len(rows) - len(served)} not served); need {MIN_ANSWERED:.0%}. "
            "Is the app up and the base URL right?")
    warnings = _downgrade_unreached_oob(rows)
    for r in rows:
        r.pop("_status")
        r.pop("_oob", None)
    scored = [r for r in rows if r["verdict"] == "EXPLOITABLE" and _cwe_num(str(r["cwe"] or ""))]
    if not scored:
        raise KeyBuildError("no row is EXPLOITABLE with a CWE; a key with nothing to find is useless")
    return {"app_commit": commit, "built": today, "meta": {"warnings": warnings}, "rows": rows}


def _git_commit(src: Path) -> str:
    try:
        out = subprocess.run(["git", "rev-parse", "--short", "HEAD"], cwd=src,
                             capture_output=True, text=True, check=True)
    except (OSError, subprocess.CalledProcessError):
        return "unknown"
    return out.stdout.strip() or "unknown"


def summary(key: dict) -> str:
    counts = {v: 0 for v in ("EXPLOITABLE", "SECURE", "UNPROVEN", "NOT_SERVED")}
    for row in key["rows"]:
        counts[row["verdict"]] = counts.get(row["verdict"], 0) + 1
    return (f"rows={len(key['rows'])} exploitable={counts['EXPLOITABLE']} secure={counts['SECURE']} "
            f"unproven={counts['UNPROVEN']} not_served={counts['NOT_SERVED']}")


def _write_atomic(out: Path, text: str) -> None:
    out.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=str(out.parent), prefix=".key-", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
        os.replace(tmp, out)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(prog="vulnapp_score.build_key", description=__doc__)
    parser.add_argument("--src", required=True, type=Path, help="VulnerableApp repo root")
    parser.add_argument("--base-url", required=True, help="app origin, e.g. http://localhost:9090")
    parser.add_argument("--out", required=True, type=Path, help="where to write the key JSON")
    parser.add_argument("--force", action="store_true", help="overwrite an existing --out")
    parser.add_argument("--allow-remote", action="store_true",
                        help="allow a non-loopback --base-url (exploit payloads are sent there)")
    parser.add_argument("--image-id", help="id of the running image, recorded in each row's proven_at")
    args = parser.parse_args(argv)
    if args.out.exists() and not args.force:
        print(f"build_key: {args.out} exists; pass --force to overwrite", file=sys.stderr)
        return 1
    try:
        key = build_key(args.src, args.base_url, _git_commit(args.src),
                        datetime.date.today().isoformat(), args.image_id, args.allow_remote)
        _write_atomic(args.out, json.dumps(key, indent=2) + "\n")
    except (KeyBuildError, OSError) as exc:
        print(f"build_key: {exc}", file=sys.stderr)
        return 1
    for warning in key["meta"]["warnings"]:
        print(f"warning: {warning}", file=sys.stderr)
    print(summary(key))
    return 0


if __name__ == "__main__":
    sys.exit(main())
