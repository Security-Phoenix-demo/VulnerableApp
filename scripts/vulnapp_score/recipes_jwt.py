"""JWT recipe: the check is chosen by the level's key CWE (keymap.CWE_OVERRIDES).

  CWE-598   the app-issued token is accepted back from the URL query (?JWT=)
  CWE-347   a forged token is accepted: alg "none", the degenerate token "...",
            or an RS256 token signed with our own key embedded in its jwk header
  CWE-1004  the JWT cookie is set without HttpOnly
  CWE-614   the JWT cookie is set without Secure
CWE-326 (weak HMAC key) needs offline cracking, not one request: no check.
A failed check never means SECURE (checked levels get no control); levels with
no check send one liveness request so the key builder sees them answer.
"""
import base64
import functools
import hashlib
import json
import secrets
from typing import Dict, List, Optional, Tuple

from .keymap import cwe_for
from .recipe import Recipe, Request, Response, Step, level_path, param_request

Ctx = dict
LIVENESS = "liveness"
FORGERIES = ["alg-none", "empty-token", "jwk-header"]
JWT_CHECKS: Dict[str, List[str]] = {
    "CWE-598": ["token-in-url"],
    "CWE-347": FORGERIES,
    "CWE-1004": ["cookie-no-httponly"],
    "CWE-614": ["cookie-no-secure"],
}
_MARKERS = {
    "alg-none": 'forged alg "none" token accepted',
    "empty-token": 'degenerate token "..." accepted',
    "jwk-header": "RS256 token signed with an attacker key from its own jwk header accepted",
}
# DER DigestInfo prefix for SHA-256 (RFC 8017, EMSA-PKCS1-v1_5).
_SHA256_DIGEST_INFO = bytes.fromhex("3031300d060960864801650304020105000420")


def _b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def _b64json(data: dict) -> str:
    return _b64(json.dumps(data, separators=(",", ":")).encode())


def _int_bytes(n: int) -> bytes:
    return n.to_bytes((n.bit_length() + 7) // 8 or 1, "big")


def none_alg_token() -> str:
    """An unsigned token with alg "none" (empty signature)."""
    return _b64json({"alg": "none", "typ": "JWT"}) + "." + _b64json({"sub": "vulnapp-score"}) + "."


def _probable_prime(n: int, rounds: int = 40) -> bool:
    if n < 2:
        return False
    for p in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37):
        if n % p == 0:
            return n == p
    d, s = n - 1, 0
    while d % 2 == 0:
        d, s = d // 2, s + 1
    for _ in range(rounds):
        x = pow(secrets.randbelow(n - 3) + 2, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(s - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


def _prime(bits: int) -> int:
    while True:
        cand = secrets.randbits(bits) | (1 << (bits - 1)) | (1 << (bits - 2)) | 1
        if _probable_prime(cand):
            return cand


@functools.lru_cache(maxsize=1)
def _rsa_key(bits: int = 2048) -> Tuple[int, int, int]:
    """A throwaway RSA key generated in memory per process: (n, e, d). Never stored."""
    e = 65537
    while True:
        p, q = _prime(bits // 2), _prime(bits // 2)
        phi = (p - 1) * (q - 1)
        if p != q and phi % e != 0:
            return p * q, e, pow(e, -1, phi)


def _rs256(signing_input: bytes, n: int, d: int) -> bytes:
    k = (n.bit_length() + 7) // 8
    t = _SHA256_DIGEST_INFO + hashlib.sha256(signing_input).digest()
    em = b"\x00\x01" + b"\xff" * (k - len(t) - 3) + b"\x00" + t
    return pow(int.from_bytes(em, "big"), d, n).to_bytes(k, "big")


def jwk_header_token() -> str:
    """RS256 token whose header carries the public half of the key that signed it."""
    n, e, d = _rsa_key()
    head = _b64json({"alg": "RS256", "typ": "JWT",
                     "jwk": {"kty": "RSA", "e": _b64(_int_bytes(e)), "n": _b64(_int_bytes(n))}})
    signing_input = head + "." + _b64json({"sub": "vulnapp-score"})
    return signing_input + "." + _b64(_rs256(signing_input.encode(), n, d))


def _forged(check: str) -> str:
    if check == "alg-none":
        return none_alg_token()
    if check == "empty-token":
        return "..."
    return jwk_header_token()


def _json(body: str) -> dict:
    try:
        value = json.loads(body)
    except ValueError:
        return {}
    return value if isinstance(value, dict) else {}


def _cwe(cand: dict) -> Optional[str]:
    return cwe_for(list(cand.get("types", [])), str(cand.get("controller", "")), str(cand.get("level", "")))


def _jwt_payloads(cand: dict) -> List[str]:
    return list(JWT_CHECKS.get(_cwe(cand) or "", []))


def _jwt_control(cand: dict) -> Optional[str]:
    return None if _cwe(cand) in JWT_CHECKS else LIVENESS


def _jwt_steps(cand: dict, ctx: Ctx) -> List[Step]:
    check = ctx["payload"]
    if check in FORGERIES:
        token = _forged(check)
        # LEVEL_7 reads the Authorization header, the others the JWT cookie; each ignores the other.
        return [("GET", level_path(cand), None, {"Cookie": "JWT=" + token, "Authorization": token})]
    if check == "token-in-url":
        ctx["jwt_url_token"] = ""

        def resend(prev: Response) -> Request:
            token = _json(prev[1]).get("content")
            if isinstance(token, str) and token.count(".") == 2:
                ctx["jwt_url_token"] = token
                return param_request(cand, {"JWT": token})
            return param_request(cand, {"JWT": "vulnapp-score-invalid"})

        return [param_request(cand, {}), resend]
    return [param_request(cand, {"fetch": "true"})]  # cookie checks and liveness


def _cookie_attrs(set_cookie: str) -> Optional[List[str]]:
    if not set_cookie.strip().startswith("JWT="):
        return None
    return [part.strip().split("=", 1)[0].lower() for part in set_cookie.split(";")[1:]]


def _jwt_proven(status: int, body: str, headers: Dict[str, str], ctx: Ctx) -> bool:
    check = str(ctx.get("payload"))
    valid = status == 200 and _json(body).get("isValid") is True
    if check == "token-in-url" and valid and ctx.get("jwt_url_token"):
        ctx["marker"] = "app-issued token accepted from the URL query (?JWT=)"
        return True
    # A real acceptance answers content=null (includeToken = !isValid). A level that
    # ignored the forgery falls through to "here is a fresh token": 200, isValid:true,
    # content=<new token>. That must never count as the forgery being accepted.
    if check in FORGERIES and valid and _json(body).get("content") is None:
        ctx["marker"] = _MARKERS[check]
        return True
    attrs = _cookie_attrs(headers.get("set-cookie", ""))
    if attrs is not None and check == "cookie-no-httponly" and "httponly" not in attrs:
        ctx["marker"] = "JWT cookie set without HttpOnly"
        return True
    if attrs is not None and check == "cookie-no-secure" and "secure" not in attrs:
        ctx["marker"] = "JWT cookie set without Secure"
        return True
    return False


JWT_RECIPE = Recipe(steps=_jwt_steps, proven=_jwt_proven, payloads=_jwt_payloads, control=_jwt_control)
