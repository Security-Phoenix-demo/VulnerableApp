"""SSRF, XXE, redirect, upload, RFI, deserialization and JWT recipes against a fake app.

Everything runs on 127.0.0.1: the fake app (ephemeral port) and the prober's own
callback listener (VULNAPP_SCORE_CALLBACK_HOST=127.0.0.1). No other network.
"""
import base64
import json
import os
import re
import threading
import unittest
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Dict, List
from unittest import mock
from urllib.parse import parse_qs, unquote, urlsplit

from vulnapp_score.callback import callback_listener
from vulnapp_score.probe import RECIPES, probe_candidate
from vulnapp_score.recipes_more import location_host, multipart_body

ENV = {"VULNAPP_SCORE_CALLBACK_HOST": "127.0.0.1"}
TOKEN = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2ln"
PASSWD = "root:x:0:0:root:/root:/bin/bash"


def _fetch(url: str) -> str:
    with urllib.request.urlopen(url, timeout=3) as r:  # only ever the 127.0.0.1 listener
        return r.read().decode()


def _b64d(part: str) -> bytes:
    return base64.urlsafe_b64decode(part + "=" * (-len(part) % 4))


def _cookie_jwt(headers: object) -> str:
    cookie = headers.get("Cookie", "")  # type: ignore[attr-defined]
    return cookie[4:] if cookie.startswith("JWT=") else ""


def _alg(token: str) -> str:
    try:
        return json.loads(_b64d(token.split(".")[0])).get("alg", "")
    except ValueError:
        return ""


def _jwk_verifies(token: str) -> bool:
    """RS256 check with the key the token itself carries (what LEVEL_9 does)."""
    import hashlib
    try:
        head_b64, body_b64, sig_b64 = token.split(".")
        jwk = json.loads(_b64d(head_b64))["jwk"]
    except (ValueError, KeyError):
        return False
    n = int.from_bytes(_b64d(jwk["n"]), "big")
    e = int.from_bytes(_b64d(jwk["e"]), "big")
    k = (n.bit_length() + 7) // 8
    em = pow(int.from_bytes(_b64d(sig_b64), "big"), e, n).to_bytes(k, "big")
    digest = hashlib.sha256(f"{head_b64}.{body_b64}".encode()).digest()
    prefix = bytes.fromhex("3031300d060960864801650304020105000420")
    return em == b"\x00\x01" + b"\xff" * (k - len(prefix) - len(digest) - 3) + b"\x00" + prefix + digest


def _first_url(text: str) -> str:
    m = re.search(r'SYSTEM "(http://[^"]+)"', text)
    return m.group(1) if m else ""


class FakeApp(BaseHTTPRequestHandler):
    files: Dict[str, bytes] = {}

    def log_message(self, *args: object) -> None:
        pass

    def _send(self, status: int, body: str = "", headers: Dict[str, str] = {},
              ctype: str = "application/json") -> None:
        data = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        for k, v in headers.items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def _json(self, content: object, valid: bool = True, status: int = 200, headers: Dict[str, str] = {}) -> None:
        self._send(status, json.dumps({"content": content, "isValid": valid}), headers)

    def do_GET(self) -> None:
        url = urlsplit(self.path)
        q = {k: v[0] for k, v in parse_qs(url.query).items()}
        p = url.path.replace("/VulnerableApp/", "", 1)
        if p == "SSRFVulnerability/LEVEL_1":
            self._json(_fetch(q["fileurl"]))
        elif p == "SSRFVulnerability/LEVEL_5":
            self._json("Provided URL not valid", False)
        elif p == "Http3xxStatusCodeBasedInjection/LEVEL_1":
            self._send(302, headers={"Location": q["returnTo"]})
        elif p == "Http3xxStatusCodeBasedInjection/LEVEL_2":  # app-relative prefix: never external
            self._send(302, headers={"Location": "/VulnerableApp/" + q["returnTo"]})
        elif p == "Http3xxStatusCodeBasedInjection/LEVEL_6":
            self._send(302, headers={"Location": "http://127.0.0.1:1" + q["returnTo"]})
        elif p == "Http3xxStatusCodeBasedInjection/LEVEL_8":
            self._send(200)
        elif p == "RemoteFileInclusion/LEVEL_1":
            self._send(200, "<html>" + (_fetch(q["url"]) if "url" in q else "") + "</html>", ctype="text/html")
        elif p == "RemoteFileInclusion/LEVEL_2":
            self._send(200, "<html></html>", ctype="text/html")
        elif p == "RemoteFileInclusion/LEVEL_3":  # reflects the url parameter, never fetches it
            self._send(200, "<html>" + q.get("url", "") + "</html>", ctype="text/html")
        elif p.startswith("upload/") and unquote(p[7:]) in FakeApp.files:
            name = unquote(p[7:])
            ctype = "text/html" if name.endswith(".html") else "image/png"
            self._send(200, FakeApp.files[name].decode("latin-1"), ctype=ctype)
        elif p == "JWTVulnerability/LEVEL_1":
            if "JWT" in q:
                ok = q["JWT"] == TOKEN
                self._json(None if ok else q["JWT"], ok, 200 if ok else 401)
            else:
                self._json(TOKEN)
        elif p == "JWTVulnerability/LEVEL_2":  # CWE-1004: no HttpOnly on the JWT cookie
            self._json(TOKEN, headers={"Set-Cookie": "JWT=" + TOKEN})
        elif p == "JWTVulnerability/LEVEL_3":  # CWE-614: HttpOnly but no Secure
            self._json(TOKEN, headers={"Set-Cookie": "JWT=" + TOKEN + "; httponly"})
        elif p == "JWTVulnerability/LEVEL_4":  # CWE-326: nothing a request can show
            self._json(TOKEN)
        elif p == "JWTVulnerability/LEVEL_6":  # accepts alg "none"
            ok = _alg(_cookie_jwt(self.headers)) == "none"
            self._json(None, ok, 200 if ok else 401)
        elif p == "JWTVulnerability/LEVEL_8":  # ignores the cookie: "no token, here is a fresh one"
            self._json(TOKEN, True, headers={"Set-Cookie": "JWT=" + TOKEN + "; httponly"})
        elif p == "JWTVulnerability/LEVEL_9":  # trusts the key in the jwk header
            ok = _jwk_verifies(_cookie_jwt(self.headers))
            self._json(None, ok, 200 if ok else 401)
        elif p == "JWTVulnerability/LEVEL_10":  # rejects every forged token
            self._json("bad", False, 401)
        elif p == "CrossRepoDeserialization/LEVEL_4":
            self._json("config")
        else:
            self._send(404, '{"status":404,"error":"Not Found"}')

    def do_POST(self) -> None:
        url = urlsplit(self.path)
        p = url.path.replace("/VulnerableApp/", "", 1)
        body = self.rfile.read(int(self.headers.get("Content-Length", "0")))
        text = body.decode("latin-1")
        if p == "XXEVulnerability/LEVEL_1":  # resolves external entities and DTDs over http
            if _first_url(text):
                _fetch(_first_url(text))
            self._json({"name": "n"})
        elif p == "XXEVulnerability/LEVEL_2":  # parses nothing external
            self._json({"name": "n"})
        elif p in ("XXEVulnerability/LEVEL_3", "CrossRepoDeserialization/LEVEL_3"):  # expands file entities
            self._json(PASSWD if "file:///etc/passwd" in text else "<r/>")
        elif p == "XXEVulnerability/LEVEL_5":  # control already contains the passwd text
            self._json(PASSWD)
        elif p == "CrossRepoDeserialization/LEVEL_1":
            self._json("UserDTO{}")
        elif p.startswith("UnrestrictedFileUpload/"):
            self._upload(p.split("/")[1], text)
        else:
            self._send(404, '{"status":404,"error":"Not Found"}')

    def _upload(self, level: str, text: str) -> None:
        m = re.search(r'name="file"; filename="([^"]+)"\r\n[^\r]*\r\n\r\n(.*)\r\n--', text, re.S)
        if not m:
            self._send(400, "no file")
            return
        name, content = m.group(1), m.group(2).encode("latin-1")
        if level == "LEVEL_11":  # non-discriminating: same "success" for every file, no stored name
            self._json("File uploaded successfully")
            return
        if level == "LEVEL_10" and not name.endswith(".png"):
            self._json("Input is invalid", False)
            return
        stored = ("123_" if level != "LEVEL_1" else "") + name
        if level != "LEVEL_2":  # LEVEL_2 stores where nothing serves it
            FakeApp.files[stored] = content
        self._json("VulnerableApp/upload/" + stored)


def cand(controller: str, level: str, method: str = "GET", types: List[str] = []) -> Dict:
    return {"controller": controller, "level": level, "method": method,
            "labelled": "UNSECURE", "types": list(types), "file": "x.java"}


class RecipesMoreLiveFakeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), FakeApp)
        cls.base = f"http://127.0.0.1:{cls.server.server_address[1]}"
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        cls.env = mock.patch.dict(os.environ, ENV)
        cls.env.start()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.env.stop()
        cls.server.shutdown()
        cls.server.server_close()

    def probe(self, c: Dict) -> Dict:
        return probe_candidate(self.base, c, timeout=5.0)

    def test_all_families_registered(self) -> None:
        for fam in ("ssrf", "xxe", "redirect", "upload", "rfi", "deserialization", "jwt"):
            self.assertIn(fam, RECIPES)

    def test_ssrf_callback_hit_is_exploitable(self) -> None:
        r = self.probe(cand("SSRFVulnerability", "LEVEL_1"))
        self.assertEqual(r["verdict"], "EXPLOITABLE")
        self.assertIn("{cb}", r["payload"])
        self.assertIn("callback", r["marker"])

    def test_probe_reports_oob_hits_for_callback_recipes(self) -> None:
        hit = self.probe(cand("SSRFVulnerability", "LEVEL_1"))
        self.assertGreaterEqual(hit["oob_hits"], 1)
        quiet = self.probe(cand("SSRFVulnerability", "LEVEL_5"))
        self.assertEqual(quiet["verdict"], "SECURE")
        self.assertEqual(quiet["oob_hits"], 0)  # key present: the downgrade rule can see it

    def test_ssrf_whitelist_level_is_secure(self) -> None:
        self.assertEqual(self.probe(cand("SSRFVulnerability", "LEVEL_5"))["verdict"], "SECURE")

    def test_cross_repo_ssrf_reuses_family_recipe(self) -> None:
        r = self.probe(cand("CrossRepoSSRF", "LEVEL_9"))  # route missing on the fake
        self.assertEqual(r["verdict"], "NOT_SERVED")

    def test_xxe_callback_is_exploitable(self) -> None:
        r = self.probe(cand("XXEVulnerability", "LEVEL_1", "POST"))
        self.assertEqual(r["verdict"], "EXPLOITABLE")
        self.assertIn("callback", r["marker"])

    def test_xxe_file_read_is_exploitable(self) -> None:
        r = self.probe(cand("XXEVulnerability", "LEVEL_3", "POST"))
        self.assertEqual(r["verdict"], "EXPLOITABLE")
        self.assertEqual(r["marker"], "root:x:")

    def test_xxe_hardened_level_is_secure(self) -> None:
        self.assertEqual(self.probe(cand("XXEVulnerability", "LEVEL_2", "POST"))["verdict"], "SECURE")

    def test_xxe_marker_already_in_control_proves_nothing(self) -> None:
        r = self.probe(cand("XXEVulnerability", "LEVEL_5", "POST"))
        self.assertNotEqual(r["verdict"], "EXPLOITABLE")

    def test_redirect_to_external_host(self) -> None:
        r = self.probe(cand("Http3xxStatusCodeBasedInjection", "LEVEL_1"))
        self.assertEqual(r["verdict"], "EXPLOITABLE")
        self.assertIn("vulnapp-score.example", r["marker"])

    def test_redirect_userinfo_trick_after_prefix(self) -> None:
        r = self.probe(cand("Http3xxStatusCodeBasedInjection", "LEVEL_6"))
        self.assertEqual(r["verdict"], "EXPLOITABLE")
        self.assertEqual(r["payload"], "@vulnapp-score.example")

    def test_redirect_relative_only_is_not_proof(self) -> None:
        # always 302 (control too), never external: no proof and no 200 control
        self.assertEqual(self.probe(cand("Http3xxStatusCodeBasedInjection", "LEVEL_2"))["verdict"], "UNPROVEN")

    def test_redirect_whitelist_is_secure(self) -> None:
        self.assertEqual(self.probe(cand("Http3xxStatusCodeBasedInjection", "LEVEL_8"))["verdict"], "SECURE")

    def test_upload_stored_and_served_is_exploitable(self) -> None:
        r = self.probe(cand("UnrestrictedFileUpload", "LEVEL_1", "POST"))
        self.assertEqual(r["verdict"], "EXPLOITABLE")
        self.assertTrue(r["payload"].endswith(".html"))
        self.assertIn("text/html", r["marker"])

    def test_upload_accepted_but_not_served_is_accepted_only(self) -> None:
        # the app stores the .html under our name but never serves it
        r = self.probe(cand("UnrestrictedFileUpload", "LEVEL_2", "POST"))
        self.assertEqual(r["verdict"], "EXPLOITABLE")
        self.assertTrue(r["marker"].startswith("accepted-only:"))
        self.assertIn(r["payload"], r["marker"])

    def test_upload_retrievable_proof_has_no_prefix(self) -> None:
        r = self.probe(cand("UnrestrictedFileUpload", "LEVEL_1", "POST"))
        self.assertFalse(r["marker"].startswith("accepted-only:"))

    def test_upload_discriminating_rejection_is_secure(self) -> None:
        # benign .png accepted, every attacker-chosen type rejected with a different answer
        self.assertEqual(self.probe(cand("UnrestrictedFileUpload", "LEVEL_10", "POST"))["verdict"], "SECURE")

    def test_upload_always_success_is_unproven(self) -> None:
        r = self.probe(cand("UnrestrictedFileUpload", "LEVEL_11", "POST"))
        self.assertEqual((r["verdict"], r["status"]), ("UNPROVEN", 200))

    def test_rfi_included_content_is_exploitable(self) -> None:
        r = self.probe(cand("RemoteFileInclusion", "LEVEL_1"))
        self.assertEqual(r["verdict"], "EXPLOITABLE")
        self.assertIn("served", r["marker"])

    def test_rfi_never_fetching_is_secure(self) -> None:
        self.assertEqual(self.probe(cand("RemoteFileInclusion", "LEVEL_2"))["verdict"], "SECURE")

    def test_rfi_reflection_without_fetch_is_not_proof(self) -> None:
        self.assertEqual(self.probe(cand("RemoteFileInclusion", "LEVEL_3"))["verdict"], "SECURE")

    def test_deserialization_xxe_level(self) -> None:
        r = self.probe(cand("CrossRepoDeserialization", "LEVEL_3", "POST"))
        self.assertEqual(r["verdict"], "EXPLOITABLE")
        self.assertEqual(r["marker"], "root:x:")

    def test_deserialization_without_proof_is_unproven_but_answered(self) -> None:
        r = self.probe(cand("CrossRepoDeserialization", "LEVEL_1", "POST"))
        self.assertEqual(r["verdict"], "UNPROVEN")
        self.assertEqual(r["status"], 200)  # a liveness request still went out
        r = self.probe(cand("CrossRepoDeserialization", "LEVEL_4"))
        self.assertEqual((r["verdict"], r["status"]), ("UNPROVEN", 200))

    def test_jwt_token_accepted_in_url(self) -> None:
        r = self.probe(cand("JWTVulnerability", "LEVEL_1"))
        self.assertEqual(r["verdict"], "EXPLOITABLE")

    def test_jwt_rejected_forgeries_are_unproven_never_secure(self) -> None:
        r = self.probe(cand("JWTVulnerability", "LEVEL_10"))
        self.assertEqual((r["verdict"], r["status"]), ("UNPROVEN", 401))

    def test_jwt_weak_key_level_has_no_recipe_but_is_answered(self) -> None:
        r = self.probe(cand("JWTVulnerability", "LEVEL_4"))
        self.assertEqual((r["verdict"], r["status"]), ("UNPROVEN", 200))

    def test_jwt_cookie_without_httponly(self) -> None:
        r = self.probe(cand("JWTVulnerability", "LEVEL_2"))
        self.assertEqual(r["verdict"], "EXPLOITABLE")
        self.assertIn("HttpOnly", r["marker"])

    def test_jwt_cookie_without_secure(self) -> None:
        r = self.probe(cand("JWTVulnerability", "LEVEL_3"))
        self.assertEqual(r["verdict"], "EXPLOITABLE")
        self.assertIn("Secure", r["marker"])

    def test_jwt_none_algorithm(self) -> None:
        r = self.probe(cand("JWTVulnerability", "LEVEL_6"))
        self.assertEqual((r["verdict"], r["payload"]), ("EXPLOITABLE", "alg-none"))

    def test_jwt_fresh_token_fallback_is_not_acceptance(self) -> None:
        # 200 isValid:true but with a newly issued token in content: the forgery was ignored
        r = self.probe(cand("JWTVulnerability", "LEVEL_8"))
        self.assertNotEqual(r["verdict"], "EXPLOITABLE")
        self.assertEqual(r["verdict"], "UNPROVEN")

    def test_jwt_embedded_jwk_key(self) -> None:
        r = self.probe(cand("JWTVulnerability", "LEVEL_9"))
        self.assertEqual((r["verdict"], r["payload"]), ("EXPLOITABLE", "jwk-header"))
        self.assertIn("jwk", r["marker"])


class CallbackListenerTests(unittest.TestCase):
    def test_hits_are_keyed_by_nonce_and_ctx_keys_are_safe(self) -> None:
        with mock.patch.dict(os.environ, ENV), callback_listener() as ctx:
            self.assertFalse({"control", "payload", "marker"} & set(ctx))
            self.assertTrue(ctx["callback_base"].startswith("http://127.0.0.1:"))
            body = _fetch(ctx["callback_base"] + "/vsn0123456789abcdef.dtd")
            self.assertIn("vsn0123456789abcdef", ctx["callback_hits"])
            self.assertIn("served vsn0123456789abcdef", body)
            self.assertNotIn("vsnffffffffffffffff", ctx["callback_hits"])

    def test_late_hit_from_another_attempt_does_not_credit(self) -> None:
        ssrf = RECIPES["ssrf"]
        ctx = {"callback_base": "http://x", "callback_hits": {"vsn0000000000000000"},
               "payload": "{cb}/vsn1111111111111111", "control": (200, "", {})}
        self.assertFalse(ssrf.proven(200, "", {}, ctx))
        ctx["payload"] = "{cb}/vsn0000000000000000"
        self.assertTrue(ssrf.proven(200, "", {}, ctx))

    def test_callback_host_defaults_to_docker_host(self) -> None:
        with mock.patch.dict(os.environ, {"VULNAPP_SCORE_CALLBACK_HOST": "",
                                          "VULNAPP_SCORE_CALLBACK_BIND": "127.0.0.1"}):
            with callback_listener() as ctx:
                self.assertTrue(ctx["callback_base"].startswith("http://host.docker.internal:"))


class HelperTests(unittest.TestCase):
    def test_location_host_follows_browser_parsing(self) -> None:
        h = "vulnapp-score.example"
        self.assertEqual(location_host(f"https://{h}/"), h)
        self.assertEqual(location_host(f"//{h}/"), h)
        self.assertEqual(location_host(f"/\t/{h}"), h)
        self.assertEqual(location_host(f"\\/{h}"), h)
        self.assertEqual(location_host(f"http://localhost:9090@{h}"), h)
        self.assertNotEqual(location_host(f"@{h}"), h)
        self.assertNotEqual(location_host(f"http://localhost:9090/@{h}"), h)
        self.assertNotEqual(location_host(f"http://localhost:9090https://{h}/"), h)
        self.assertIsNone(location_host("/VulnerableApp/"))

    def test_multipart_body_shape(self) -> None:
        body, ctype = multipart_body("file", "a.html", "text/html", b"<b>x</b>")
        boundary = ctype.split("boundary=")[1]
        self.assertTrue(ctype.startswith("multipart/form-data; boundary="))
        self.assertIn(b'Content-Disposition: form-data; name="file"; filename="a.html"', body)
        self.assertTrue(body.endswith(f"--{boundary}--\r\n".encode()))

    def test_none_token_shape(self) -> None:
        from vulnapp_score.recipes_jwt import none_alg_token
        head, payload, sig = none_alg_token().split(".")
        self.assertEqual(json.loads(_b64d(head))["alg"], "none")
        self.assertEqual(sig, "")

    def test_jwk_token_verifies_with_its_own_key(self) -> None:
        from vulnapp_score.recipes_jwt import jwk_header_token
        token = jwk_header_token()
        self.assertEqual(json.loads(_b64d(token.split(".")[0]))["alg"], "RS256")
        self.assertTrue(_jwk_verifies(token))
        self.assertFalse(_jwk_verifies(token[:-4] + "AAAA"))


if __name__ == "__main__":
    unittest.main()
