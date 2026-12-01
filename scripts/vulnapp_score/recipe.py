"""Recipe type and request builders shared by the prober and every recipe module.

Kept apart from probe.py so recipe modules (recipes_injection.py, and Task 4's
recipes_more.py) can import it without a circular import through RECIPES.
"""
from dataclasses import dataclass
from typing import Callable, ContextManager, Dict, List, Optional, Tuple, Union
from urllib.parse import quote, urlencode

# (method, path_and_query, body, headers); path is relative to the server origin.
Request = Tuple[str, str, Optional[bytes], Dict[str, str]]
# (status, body, lower-cased headers); status 0 = no response.
Response = Tuple[int, str, Dict[str, str]]
# A step is a Request, or a function building it from the previous step's response
# (e.g. fetch the file an upload step just stored under a server-chosen name).
Step = Union[Request, Callable[[Response], Request]]

CONTEXT_PATH = "/VulnerableApp"


def _single_attempt(cand: dict) -> List[str]:
    return [""]


def _no_control(cand: dict) -> Optional[str]:
    return None


@dataclass(frozen=True)
class Recipe:
    """How to exploit one family.

    steps:    (candidate, ctx) -> steps run in order; ctx["payload"] holds the
              value under test. Earlier steps run for their side effects only.
              A callable step receives the previous step's Response.
    proven:   judges the LAST response: (status, body, headers, ctx). ctx["control"]
              is the control attempt's (status, body, headers) or None. It may set
              ctx["marker"] to the evidence it matched.
    context:  optional factory yielding the ctx dict (e.g. a local listener).
    payloads: candidate -> values tried in order; the first proof wins.
    control:  candidate -> a benign value for the plain control request, or None.
              Without a control a level can never be SECURE.
    """

    steps: Callable[[dict, dict], List[Step]]
    proven: Callable[[int, str, Dict[str, str], dict], bool]
    context: Optional[Callable[[], ContextManager[dict]]] = None
    payloads: Callable[[dict], List[str]] = _single_attempt
    control: Callable[[dict], Optional[str]] = _no_control


def level_path(cand: dict) -> str:
    """'/VulnerableApp/{controller}/{level}' for a candidate."""
    return f"{CONTEXT_PATH}/{cand['controller']}/{cand['level']}"


def param_request(cand: dict, params: Dict[str, str], encoded: bool = False) -> Request:
    """Send params to the candidate's level, honouring its HTTP method.

    encoded=True means the values are already percent-encoded and go out as-is
    (needed by payloads that depend on a precise encoding, e.g. %2E%2E%2F).
    """
    post = cand.get("method") == "POST"
    if encoded:
        query = "&".join(f"{quote(k, safe='')}={v}" for k, v in params.items())
    elif post:
        query = urlencode(params)  # form encoding: space -> "+"
    else:
        query = urlencode(params, quote_via=quote)  # query encoding: space -> "%20"
    if post:
        headers = {"Content-Type": "application/x-www-form-urlencoded"}
        return ("POST", level_path(cand), query.encode("utf-8"), headers)
    path = level_path(cand) + (f"?{query}" if query else "")
    return ("GET", path, None, {})
