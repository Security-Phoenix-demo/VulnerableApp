"""Fire a family's exploit at a running VulnerableApp and judge one endpoint-level.

Verdicts:
  EXPLOITABLE  a payload produced the family's proof marker.
               A recipe may mark a proof "error-text" (ctx["proof_kind"]): a leak
               of error text that no breakout of the query caused. It is only
               weak evidence: the probe keeps trying the other payloads, and if
               no strong proof turns up the verdict is UNPROVEN, never a trap.
  SECURE       every payload failed AND the plain control request returned 200.
  NOT_SERVED   the control's first request hit a missing route (framework 404).
  UNPROVEN     no recipe, unknown family, or the control failed (5xx, timeout,
               connection error, app-level 404): absence of proof, not security.
"""
import http.client
from contextlib import nullcontext
from typing import Dict, Optional, Tuple
from urllib.parse import urlsplit

from .keymap import family_for
from .recipe import Recipe, Request, Response
from .recipes_injection import INJECTION_RECIPES
from .recipes_more import MORE_RECIPES

__all__ = ["RECIPES", "Recipe", "Request", "Response", "probe_candidate", "send"]

RECIPES: Dict[str, Recipe] = {**INJECTION_RECIPES, **MORE_RECIPES}


def send(base_url: str, req: Request, timeout: float) -> Response:
    """Send one request without following redirects; network failure gives status 0."""
    method, path, body, headers = req
    url = urlsplit(base_url)
    conn_cls = http.client.HTTPSConnection if url.scheme == "https" else http.client.HTTPConnection
    conn = conn_cls(url.hostname or "localhost", url.port, timeout=timeout)
    try:
        conn.request(method, url.path.rstrip("/") + path, body=body, headers=headers)
        resp = conn.getresponse()
        data = resp.read().decode("utf-8", errors="replace")
        return resp.status, data, {k.lower(): v for k, v in resp.getheaders()}
    except (OSError, http.client.HTTPException):  # includes timeouts and refused connections
        return 0, "", {}
    finally:
        conn.close()


def _route_missing(resp: Response) -> bool:
    """A framework 404 (no handler), not an app-level 404 such as "File not found"."""
    status, body, _ = resp
    compact = body.replace(" ", "")
    return status == 404 and (not body.strip() or '"error":"NotFound"' in compact)


def _result(verdict: str, payload: str = "", marker: str = "", status: int = 0) -> Dict[str, object]:
    return {"verdict": verdict, "payload": payload, "marker": marker, "status": status}


def _family(cand: dict) -> Optional[str]:
    if cand.get("family"):
        return str(cand["family"])
    try:
        return family_for(list(cand.get("types", [])), str(cand.get("controller", "")))
    except KeyError:
        return None


def _attempt(
    base_url: str, cand: dict, recipe: Recipe, ctx: dict, value: str, timeout: float
) -> Tuple[Response, bool, Response]:
    """Run every step for one value; return (last response, conclusive, first response).

    Not conclusive when any step got no response (status 0) or a non-final step
    got a 5xx (e.g. a store step that failed): such an attempt says nothing about
    the payload. A 5xx on the final step is a real answer and stays conclusive.
    The first response is the one that tells whether the level's route exists;
    a later step may legitimately 404 (e.g. fetching a file that was never stored).
    """
    ctx["payload"] = value
    ctx.pop("marker", None)
    ctx.pop("proof_kind", None)
    last: Response = (0, "", {})
    first: Optional[Response] = None
    conclusive = True
    steps = recipe.steps(cand, ctx)
    for i, step in enumerate(steps):
        req = step(last) if callable(step) else step
        last = send(base_url, req, timeout)
        first = last if first is None else first
        final = i == len(steps) - 1
        if last[0] == 0 or (not final and last[0] >= 500):
            conclusive = False
    return last, conclusive and bool(steps), first if first is not None else last


def _run(base_url: str, cand: dict, recipe: Recipe, ctx: dict, timeout: float) -> Dict[str, object]:
    control: Optional[Response] = None
    # SECURE needs a clean control, at least one payload tried, and every attempt conclusive.
    all_conclusive = True
    control_value = recipe.control(cand)
    if control_value is not None:
        control, all_conclusive, first = _attempt(base_url, cand, recipe, ctx, control_value, timeout)
        if _route_missing(first):
            return _result("NOT_SERVED", status=404)
    ctx["control"] = control
    last: Optional[Response] = None
    weak: Optional[Tuple[str, str, int]] = None  # first error-text-only proof
    for payload in recipe.payloads(cand):
        last, conclusive, first = _attempt(base_url, cand, recipe, ctx, payload, timeout)
        all_conclusive = all_conclusive and conclusive
        if control is None and _route_missing(first):
            return _result("NOT_SERVED", status=404)
        status, body, headers = last
        if recipe.proven(status, body, headers, ctx):
            if ctx.get("proof_kind") == "error-text":
                weak = weak or (payload, str(ctx.get("marker", "")), status)
                continue
            return _result("EXPLOITABLE", payload, str(ctx.get("marker", "")), status)
    if weak is not None:
        return _result("UNPROVEN", weak[0], f"error-text only: {weak[1]}", weak[2])
    if control is not None and control[0] == 200 and last is not None and all_conclusive:
        return _result("SECURE", status=200)
    reference = control or last
    return _result("UNPROVEN", status=reference[0] if reference else 0)


def probe_candidate(
    base_url: str,
    cand: dict,
    recipes: Dict[str, Recipe] = RECIPES,
    timeout: float = 8.0,
) -> Dict[str, object]:
    """Probe one candidate; base_url is the server origin, e.g. http://localhost:9090.

    Returns {"verdict", "payload", "marker", "status"}.
    """
    family = _family(cand)
    recipe = recipes.get(family) if family else None
    if recipe is None:
        return _result("UNPROVEN")
    factory = recipe.context if recipe.context is not None else (lambda: nullcontext({}))
    with factory() as ctx:
        result = _run(base_url, cand, recipe, ctx, timeout)
        if recipe.context is not None and "callback_hits" in ctx:
            # callback families: how many distinct attempts reached the listener
            result["oob_hits"] = len(ctx["callback_hits"])
        return result
