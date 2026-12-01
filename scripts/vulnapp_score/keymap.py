"""Map extracted candidates to a family, a key CWE and a difficulty tier."""

import re
from typing import Dict, List, Optional, Set, Tuple

FAMILIES: Tuple[str, ...] = (
    "sqli-error",
    "sqli-union",
    "sqli-blind",
    "command",
    "path-traversal",
    "xss-reflected",
    "xss-persistent",
    "ssrf",
    "xxe",
    "redirect",
    "upload",
    "rfi",
    "jwt",
    "deserialization",
)

# Controller name wins over annotation types (annotations are unreliable,
# e.g. CrossRepoDeserialization is annotated REFLECTED_XSS/XXE).
FAMILY_BY_CONTROLLER: Dict[str, str] = {
    "BlindSQLInjectionVulnerability": "sqli-blind",
    "ErrorBasedSQLInjectionVulnerability": "sqli-error",
    "UnionBasedSQLInjectionVulnerability": "sqli-union",
    "CrossRepoSQLInjection": "sqli-error",
    "CommandInjection": "command",
    "CrossRepoCommandInjection": "command",
    "PathTraversal": "path-traversal",
    "CrossRepoPathTraversal": "path-traversal",
    "XSSInImgTagAttribute": "xss-reflected",
    "XSSWithHtmlTagInjection": "xss-reflected",
    "CrossRepoXSS": "xss-reflected",
    "PersistentXSSInHTMLTagVulnerability": "xss-persistent",
    "SSRFVulnerability": "ssrf",
    "CrossRepoSSRF": "ssrf",
    "XXEVulnerability": "xxe",
    "Http3xxStatusCodeBasedInjection": "redirect",
    "UnrestrictedFileUpload": "upload",
    "RemoteFileInclusion": "rfi",
    "JWTVulnerability": "jwt",
    "CrossRepoDeserialization": "deserialization",
}

FAMILY_BY_TYPE: Dict[str, str] = {
    "ERROR_BASED_SQL_INJECTION": "sqli-error",
    "UNION_BASED_SQL_INJECTION": "sqli-union",
    "BLIND_SQL_INJECTION": "sqli-blind",
    "COMMAND_INJECTION": "command",
    "PATH_TRAVERSAL": "path-traversal",
    "REFLECTED_XSS": "xss-reflected",
    "PERSISTENT_XSS": "xss-persistent",
    "SIMPLE_SSRF": "ssrf",
    "XXE": "xxe",
    "OPEN_REDIRECT": "redirect",
    "OPEN_REDIRECT_3XX_STATUS_CODE": "redirect",
    "UNRESTRICTED_FILE_UPLOAD": "upload",
    "CLIENT_SIDE_VULNERABLE_JWT": "jwt",
    "SERVER_SIDE_VULNERABLE_JWT": "jwt",
    "INSECURE_CONFIGURATION_JWT": "jwt",
}

CWE_BY_TYPE: Dict[str, str] = {
    "ERROR_BASED_SQL_INJECTION": "CWE-89",
    "UNION_BASED_SQL_INJECTION": "CWE-89",
    "BLIND_SQL_INJECTION": "CWE-89",
    # App enum says CWE-77 (parent); CWE-78 is the OS-command key. Related map accepts both.
    "COMMAND_INJECTION": "CWE-78",
    "REFLECTED_XSS": "CWE-79",
    "PERSISTENT_XSS": "CWE-79",
    "PATH_TRAVERSAL": "CWE-22",
    "UNRESTRICTED_FILE_UPLOAD": "CWE-434",
    "SIMPLE_SSRF": "CWE-918",
    "XXE": "CWE-611",
    "OPEN_REDIRECT": "CWE-601",
    "OPEN_REDIRECT_3XX_STATUS_CODE": "CWE-601",
}

# Keyed (controller, level or "*"). Specific level wins over "*".
CWE_OVERRIDES: Dict[Tuple[str, str], str] = {
    # Many annotated types, but the key weakness is the upload itself.
    ("UnrestrictedFileUpload", "*"): "CWE-434",
    # Remote file inclusion has no AttackVector types; CWE-98 per the weakness name.
    ("RemoteFileInclusion", "*"): "CWE-98",
    # JWT: from JWTVulnerability.java (the README table is wrong); line numbers in that file.
    ("JWTVulnerability", "LEVEL_1"): "CWE-598",  # l.106: token read from the ?JWT= query parameter
    ("JWTVulnerability", "LEVEL_2"): "CWE-1004",  # l.169: Set-Cookie "JWT=<token>" with no HttpOnly
    ("JWTVulnerability", "LEVEL_3"): "CWE-614",  # l.220: Set-Cookie "...; httponly" with no Secure
    ("JWTVulnerability", "LEVEL_4"): "CWE-326",  # l.243: HMAC key from KeyStrength.LOW
    # LEVEL_5: no override on purpose (no clear weakness of its own beyond the cookie flags).
    ("JWTVulnerability", "LEVEL_6"): "CWE-347",  # l.363: alg "none" accepted (seen live: 200 isValid)
    ("JWTVulnerability", "LEVEL_7"): "CWE-347",  # l.416: same none-alg validator, token in Authorization
    ("JWTVulnerability", "LEVEL_8"): "CWE-347",  # l.467: alg taken from the token (RS256/HS256 confusion)
    ("JWTVulnerability", "LEVEL_9"): "CWE-347",  # l.522: verifies with the key in the token's jwk header
    ("JWTVulnerability", "LEVEL_10"): "CWE-347",  # l.573: token "..." splits to 0 parts and is accepted
    # CrossRepoDeserialization.java: L1 JSONHelper.fromJSON with enableDefaultTyping on request body.
    ("CrossRepoDeserialization", "LEVEL_1"): "CWE-502",
    # L2 deserializes CarDTO whose readObject() runs the 'command' field (javadoc says RCE).
    ("CrossRepoDeserialization", "LEVEL_2"): "CWE-502",
    # L3 XMLHelper.parseXML without XXE protection (code comment says XXE).
    ("CrossRepoDeserialization", "LEVEL_3"): "CWE-611",
    # L4 leaks shared config secrets, annotation says REFLECTED_XSS but it is not XSS;
    # no CWE override (no clear key CWE in the source), see NO_TYPE_FALLBACK.
}

# Controllers whose annotation types are wrong or too coarse: never fall back to types.
NO_TYPE_FALLBACK: Set[str] = {"JWTVulnerability", "CrossRepoDeserialization"}

# Used only when a candidate has no annotation types (SECURE rows). No default for
# jwt/deserialization: the weakness varies per level.
FAMILY_DEFAULT_CWE: Dict[str, str] = {
    "sqli-error": "CWE-89",
    "sqli-union": "CWE-89",
    "sqli-blind": "CWE-89",
    "command": "CWE-78",
    "path-traversal": "CWE-22",
    "xss-reflected": "CWE-79",
    "xss-persistent": "CWE-79",
    "ssrf": "CWE-918",
    "xxe": "CWE-611",
    "redirect": "CWE-601",
    "upload": "CWE-434",
    "rfi": "CWE-98",
}

_TIER_WEIGHT: Dict[str, int] = {"easy": 1, "medium": 2, "hard": 3}


def family_for(types: List[str], controller: str) -> str:
    """Return the family; controller name first, then annotation types."""
    if controller in FAMILY_BY_CONTROLLER:
        return FAMILY_BY_CONTROLLER[controller]
    for t in types:
        if t in FAMILY_BY_TYPE:
            return FAMILY_BY_TYPE[t]
    raise KeyError(f"no family for controller={controller!r} types={types!r}")


def cwe_for(types: List[str], controller: str, level: str) -> Optional[str]:
    """Return the key CWE, or None when the source gives no defensible answer."""
    for key in ((controller, level), (controller, "*")):
        if key in CWE_OVERRIDES:
            return CWE_OVERRIDES[key]
    if controller in NO_TYPE_FALLBACK:
        return None
    for t in types:
        if t in CWE_BY_TYPE:
            return CWE_BY_TYPE[t]
    if not types:
        # SECURE levels carry no @AttackVector; they are traps for the weakness they would have.
        try:
            return FAMILY_DEFAULT_CWE.get(family_for(types, controller))
        except KeyError:
            return None
    return None


def tier_for(level: str) -> str:
    """LEVEL_1-2 easy, LEVEL_3-4 medium, LEVEL_5 and above hard."""
    m = re.fullmatch(r"LEVEL_(\d+)", level)
    if not m:
        raise ValueError(f"bad level {level!r}")
    n = int(m.group(1))
    if n <= 2:
        return "easy"
    return "medium" if n <= 4 else "hard"


def weight_for(tier: str) -> int:
    """easy=1, medium=2, hard=3."""
    return _TIER_WEIGHT[tier]
