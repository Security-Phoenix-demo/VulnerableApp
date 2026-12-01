"""Extract candidate endpoint-levels from the VulnerableApp Java annotations.

Each candidate is a dict with keys: controller, level, method, labelled,
types, file.  Parsing is a small string-aware scanner rather than a bare
regex, so parentheses and escaped quotes inside annotation strings, and
comment markers inside string literals, do not break matching.
"""
import re
from pathlib import Path
from typing import Dict, List, Optional, Tuple

VULN_DIR = Path("src/main/java/org/sasanlabs/service/vulnerability")

_ANNOTATION_RE = re.compile(
    r"@(VulnerableAppRestController|VulnerableAppRequestMapping|AttackVector)\s*\("
)


def strip_comments(src: str) -> str:
    """Remove // and /* */ comments, leaving string/char literals intact.

    Newlines are preserved so line structure survives.
    """
    out: List[str] = []
    i, n = 0, len(src)
    while i < n:
        c = src[i]
        two = src[i : i + 2]
        if c == '"' or c == "'":
            j = _skip_literal(src, i)
            out.append(src[i:j])
            i = j
        elif two == "//":
            while i < n and src[i] != "\n":
                i += 1
        elif two == "/*":
            end = src.find("*/", i + 2)
            end = n if end == -1 else end + 2
            out.append("\n" * src.count("\n", i, end))
            i = end
        else:
            out.append(c)
            i += 1
    return "".join(out)


def _skip_literal(src: str, i: int) -> int:
    """Return the index just past the string/char literal starting at i."""
    quote = src[i]
    j = i + 1
    n = len(src)
    while j < n:
        if src[j] == "\\":
            j += 2
            continue
        if src[j] == quote:
            return j + 1
        if src[j] == "\n":  # unterminated; bail out
            return j
        j += 1
    return n


def _balanced_args(src: str, open_idx: int) -> Tuple[str, int]:
    """Given the index of '(', return (inner text, index after ')')."""
    depth = 0
    i, n = open_idx, len(src)
    while i < n:
        c = src[i]
        if c == '"' or c == "'":
            i = _skip_literal(src, i)
            continue
        if c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
            if depth == 0:
                return src[open_idx + 1 : i], i + 1
        i += 1
    return src[open_idx + 1 :], n


class ExtractError(ValueError):
    """A seen annotation could not be resolved; never drop it silently."""


def _resolve_controller(args: str, src: str) -> Optional[str]:
    m = re.search(r"\bvalue\s*=\s*(\"(?:[^\"\\]|\\.)*\"|[\w.]+)", args)
    if not m:
        m = re.match(r"\s*(\"(?:[^\"\\]|\\.)*\")\s*(?:,|$)", args)  # positional form
    if not m:
        return None
    raw = m.group(1)
    if raw.startswith('"'):
        return raw[1:-1]
    const = raw.split(".")[-1]
    c = re.search(r"\b" + re.escape(const) + r"\s*=\s*\"([^\"]+)\"", src)
    return c.group(1) if c else None


def extract_from_source(src: str, file_label: str) -> List[Dict[str, object]]:
    src = strip_comments(src)
    controller: Optional[str] = None
    rows: List[Dict[str, object]] = []
    pending_types: List[str] = []
    for m in _ANNOTATION_RE.finditer(src):
        kind = m.group(1)
        args, _ = _balanced_args(src, m.end() - 1)
        if kind == "VulnerableAppRestController":
            controller = _resolve_controller(args, src)
            if controller is None:
                raise ExtractError(
                    f"{file_label}: cannot resolve controller name from "
                    f"@VulnerableAppRestController({' '.join(args.split())})"
                )
        elif kind == "AttackVector":
            pending_types.extend(re.findall(r"VulnerabilityType\.([A-Z_0-9]+)", args))
        else:
            lvl = re.search(r"LevelConstants\.(LEVEL_\d+)", args)
            if controller is None:
                continue  # mapping in a file with no controller annotation
            if not lvl:
                raise ExtractError(
                    f"{file_label}: @VulnerableAppRequestMapping without "
                    f"LevelConstants.LEVEL_n: ({' '.join(args.split())})"
                )
            rows.append(
                {
                    "controller": controller,
                    "level": lvl.group(1),
                    "method": "POST" if re.search(r"RequestMethod\.POST", args) else "GET",
                    "labelled": "SECURE" if "Variant.SECURE" in args else "UNSECURE",
                    "types": sorted(set(pending_types)),
                    "file": file_label,
                }
            )
            pending_types = []
    return rows


def extract_candidates(src_root: Path) -> List[Dict[str, object]]:
    """List candidate endpoint-levels under src_root (the repo root)."""
    root = Path(src_root)
    rows: List[Dict[str, object]] = []
    for f in sorted((root / VULN_DIR).rglob("*.java")):
        rows.extend(extract_from_source(f.read_text(encoding="utf-8"), str(f.relative_to(root))))
    return rows
