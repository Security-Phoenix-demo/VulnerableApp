"""CLI: python3 -m vulnapp_score score rows.json --key KEY [--export E] [--ledger L]
[--label LABEL] [--force] --out-dir DIR"""
import argparse
import json
import os
import re
import sys
import tempfile
from pathlib import Path
from typing import Any, List, Optional

from .build_findings import select_target
from .report import performance_block, render_markdown
from .score import InputError, score

EPILOG = """\
run sequence (Python 3.11, standard library only; run from the repo root):

  export PYTHONPATH=scripts

  1. Build the answer key against a THROWAWAY local container only. It fires real
     exploit payloads; a non-loopback host needs --allow-remote and an existing
     --out needs --force. Out-of-band proofs (SSRF, XXE, RFI) need the app to reach
     this machine: set VULNAPP_SCORE_CALLBACK_HOST (default host.docker.internal).
       python3 -m vulnapp_score.build_key --src . --base-url http://localhost:9090 --out scripts/vulnapp_score/private/GROUND_TRUTH.json [--image-id ID]

  2. Turn ONE scan of a Purple Deep web-scan export into rows. The prefix is at
     least 6 characters of the assessmentId (a cumulative export holds several scans).
       python3 -m vulnapp_score.build_findings export.json <assessmentId-prefix> rows.json

  3. Optional ledger.json; any field may be left out and the report prints n/a:
       {"calls": 120, "input_tokens": 900000, "output_tokens": 40000, "cache_read_tokens": 600000, "cost_usd": 12.5}

  4. Score. Strict is the headline, lenient the second view. When --export holds
     more than one scan, --scan picks it; rows, label, times and report then all
     come from that one scan.
       python3 -m vulnapp_score score rows.json --key GROUND_TRUTH.json --export export.json --scan <assessmentId-prefix> [--ledger ledger.json] [--label NAME] [--force] --out-dir results/

  Writes <label>.strict.json, <label>.lenient.json and <label>.md. The report names
  answer-key entries: keep it and the key out of public repositories.
  Exit codes: 0 ok, 1 failure, 2 bad input (label, rows not a list, key with no
  exploitable rows, --scan without --export).
"""
LABEL_LEN = 8
LABEL_RULE = "label must match [A-Za-z0-9._-]{1,64} and not be '.' or '..'"
_LABEL_RE = re.compile(r"[A-Za-z0-9._-]{1,64}")


def _load(path: str) -> Any:
    return json.loads(Path(path).read_text(encoding="utf-8"))


def _label_ok(label: str) -> bool:
    return bool(_LABEL_RE.fullmatch(label)) and label not in (".", "..")


def _headline(r: dict) -> str:
    acc = "n/a" if r["accuracy"] is None else f"{r['accuracy'] * 100:.1f}%"
    return (f"{r['mode']}: comprehensiveness={r['comprehensiveness'] * 100:.1f}% "
            f"accuracy={acc} overall={r['overall'] * 100:.1f}% "
            f"key={r.get('key_commit') or 'n/a'} excluded_rows={r.get('excluded_rows', 0)}")


def _write_all(out: Path, files: List[tuple]) -> None:
    """Write every (name, text) via temp files, then replace into place.
    A failure leaves no partial set and no temp files."""
    created_dir = not out.exists()
    out.mkdir(parents=True, exist_ok=True)
    resolved = out.resolve()
    temps: List[Path] = []
    placed: List[Path] = []
    preexisting = {n for n, _ in files if (out / n).exists()}
    try:
        for name, text in files:
            if (out / name).resolve().parent != resolved:
                raise ValueError(f"output path escapes the output folder: {name}")
            fd, tmp = tempfile.mkstemp(dir=str(out), prefix=".vs-", suffix=".tmp")
            temps.append(Path(tmp))
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(text)
        for (name, _), tmp in zip(files, temps):
            os.replace(tmp, out / name)
            placed.append(out / name)
    except BaseException:
        for p in temps:
            p.unlink(missing_ok=True)
        for p in placed:
            if p.name not in preexisting:
                p.unlink(missing_ok=True)
        if created_dir:
            try:
                out.rmdir()
            except OSError:
                pass
        raise


def _score_cmd(a: argparse.Namespace) -> int:
    if not a.export and not a.label:
        print("error: --label is required when --export is not given", file=sys.stderr)
        return 2
    if a.scan and not a.export:
        print("error: --scan needs --export", file=sys.stderr)
        return 2
    if a.label is not None and not _label_ok(a.label):
        print(f"error: {LABEL_RULE}", file=sys.stderr)
        return 2
    try:
        rows = _load(a.rows)
        key = _load(a.key)
        export = _load(a.export) if a.export else None
        ledger = _load(a.ledger) if a.ledger else None
        if not isinstance(rows, list):
            print("error: rows must be a JSON list of findings", file=sys.stderr)
            return 2
        scan_id = a.label
        if export is not None:
            # one scan only: the same target feeds the label and the performance block
            target = select_target(export, a.scan)
            if not scan_id:
                scan_id = str(target["scan"]["assessmentId"])[:LABEL_LEN]
            if not _label_ok(scan_id):
                print(f"error: export-derived {LABEL_RULE}; pass --label", file=sys.stderr)
                return 2
        if not scan_id:
            raise ValueError("cannot derive a label from the export; pass --label")
        out = Path(a.out_dir)
        names = [f"{scan_id}.strict.json", f"{scan_id}.lenient.json", f"{scan_id}.md"]
        if not a.force:
            for n in names:
                if (out / n).exists():
                    print(f"error: {out / n} exists; pass --force to overwrite", file=sys.stderr)
                    return 1
        strict = score(rows, key, mode="strict")
        lenient = score(rows, key, mode="lenient")
        md = render_markdown(strict, lenient, performance_block(export, ledger, a.scan), scan_id)
        _write_all(out, [(names[0], json.dumps(strict, indent=1)),
                         (names[1], json.dumps(lenient, indent=1)), (names[2], md)])
    except InputError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except (OSError, ValueError, KeyError, IndexError, TypeError, AttributeError) as exc:
        print(f"error: {str(exc).splitlines()[0] if str(exc) else type(exc).__name__}",
              file=sys.stderr)
        return 1
    print(_headline(strict))
    print(_headline(lenient))
    return 0


def main(argv: Optional[List[str]] = None) -> int:
    p = argparse.ArgumentParser(prog="vulnapp_score", epilog=EPILOG,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)
    sc = sub.add_parser("score", help="score a rows file against the answer key",
                        epilog=EPILOG, formatter_class=argparse.RawDescriptionHelpFormatter)
    sc.add_argument("rows", help="rows JSON list from build_findings: "
                    '[{"endpoint", "cwe", "method", "title"}, ...]')
    sc.add_argument("--key", required=True, help="answer key JSON written by build_key")
    sc.add_argument("--export", help="the Purple Deep export the rows came from "
                    "(run time and label); needs --scan when it holds several scans")
    sc.add_argument("--scan", help="assessmentId prefix (6+ characters) of the scan to score; "
                    "required when --export holds more than one scan")
    sc.add_argument("--ledger", help='usage JSON: {"calls", "input_tokens", "output_tokens", '
                    '"cache_read_tokens", "cost_usd"}; any field may be missing')
    sc.add_argument("--label", help="output file stem; default: first 8 characters of the "
                    "scan's assessmentId; must match [A-Za-z0-9._-]{1,64}")
    sc.add_argument("--force", action="store_true", help="overwrite existing outputs")
    sc.add_argument("--out-dir", required=True, help="folder for the three result files")
    args = p.parse_args(argv)
    return _score_cmd(args)


if __name__ == "__main__":
    sys.exit(main())
