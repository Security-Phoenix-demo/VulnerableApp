"""Prober framework tests against a fake http.server on 127.0.0.1 (no other network)."""
import json
import socket
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Dict, List
from urllib.parse import parse_qs, urlsplit

from vulnapp_score.keymap import FAMILIES
from vulnapp_score.probe import RECIPES, Recipe, Request, probe_candidate
from vulnapp_score.recipe import param_request

ROWS = ["row-1", "row-2", "row-3"]


def closed_port() -> int:
    """A port that was free a moment ago and has nothing listening."""
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


class FakeApp(BaseHTTPRequestHandler):
    stored: List[str] = []

    def log_message(self, *args: object) -> None:  # keep test output quiet
        pass

    def _send(self, status: int, body: str) -> None:
        data = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self) -> None:
        url = urlsplit(self.path)
        q = {k: v[0] for k, v in parse_qs(url.query).items()}
        ident = q.get("id", "")
        if url.path == "/VulnerableApp/Fake/LEVEL_1":  # injectable: "OR 1=1" returns every row
            rows = ROWS if "OR 1=1" in ident else [r for r in ROWS if r.endswith(ident)]
            self._send(200, json.dumps(rows))
        elif url.path == "/VulnerableApp/Fake/LEVEL_2":  # secure: payload ignored
            self._send(200, json.dumps(ROWS[:1]))
        elif url.path == "/VulnerableApp/Fake/LEVEL_4":  # renders stored comments
            self._send(200, "".join(f"<div>{c}</div>" for c in FakeApp.stored))
        elif url.path == "/VulnerableApp/Fake/LEVEL_5":  # always broken
            self._send(500, "boom")
        elif url.path == "/VulnerableApp/Fake/LEVEL_6":  # too slow
            time.sleep(1.0)
            self._send(200, "late")
        elif url.path == "/VulnerableApp/Fake/LEVEL_7":  # answers the control, stalls on payloads
            if ident != "1":
                time.sleep(1.0)
            self._send(200, json.dumps(ROWS[:1]))
        elif url.path == "/VulnerableApp/Fake/LEVEL_8":  # page fetch always fine, stores nothing
            self._send(200, "<div>hello</div>")
        elif url.path == "/VulnerableApp/Fake/LEVEL_9":  # Union LEVEL_3 style: payloads give 500
            self._send(200, json.dumps(ROWS[:1])) if ident == "1" else self._send(500, "System Error")
        else:  # LEVEL_3 and anything else: route missing, framework-style body
            self._send(404, '{"status":404,"error":"Not Found"}')

    def do_POST(self) -> None:
        url = urlsplit(self.path)
        length = int(self.headers.get("Content-Length", "0"))
        form = {k: v[0] for k, v in parse_qs(self.rfile.read(length).decode()).items()}
        if url.path == "/VulnerableApp/Fake/LEVEL_4":
            FakeApp.stored.append(form.get("comment", ""))
            self._send(200, "saved")
        elif url.path == "/VulnerableApp/Fake/LEVEL_5":
            self._send(500, "boom")
        elif url.path == "/VulnerableApp/Fake/LEVEL_8":  # store works for the control only
            self._send(200, "saved") if form.get("comment") == "hello" else self._send(500, "boom")
        else:
            self._send(404, "")


def _rows_steps(cand: Dict, ctx: Dict) -> List[Request]:
    return [param_request(cand, {"id": ctx["payload"]})]


def _more_rows(status: int, body: str, headers: Dict[str, str], ctx: Dict) -> bool:
    control = ctx.get("control")
    if status != 200 or control is None or control[0] != 200:
        return False
    if len(json.loads(body)) > len(json.loads(control[1])):
        ctx["marker"] = "more rows than control"
        return True
    return False


ROWS_RECIPE = Recipe(
    steps=_rows_steps,
    proven=_more_rows,
    payloads=lambda cand: ["1 AND 1=2", "1 OR 1=1"],
    control=lambda cand: "1",
)


def _stored_steps(cand: Dict, ctx: Dict) -> List[Request]:
    submit = param_request(dict(cand, method="POST"), {"comment": ctx["payload"]})
    return [submit, param_request(dict(cand, method="GET"), {})]


STORED_RECIPE = Recipe(
    steps=_stored_steps,
    proven=lambda status, body, headers, ctx: ctx["payload"] in body,
    payloads=lambda cand: ["<b>xss-probe</b>"],
    control=lambda cand: "hello",
)

TEST_RECIPES = {"fake-rows": ROWS_RECIPE, "fake-stored": STORED_RECIPE}


def cand(level: str, family: str = "fake-rows", controller: str = "Fake") -> Dict:
    return {
        "controller": controller,
        "level": level,
        "method": "GET",
        "labelled": "UNSECURE",
        "types": [],
        "file": "x.java",
        "family": family,
    }


class ProbeFrameworkTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), FakeApp)
        cls.base = f"http://127.0.0.1:{cls.server.server_address[1]}"
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.server.shutdown()
        cls.server.server_close()

    def probe(self, c: Dict, timeout: float = 5.0) -> Dict:
        return probe_candidate(self.base, c, TEST_RECIPES, timeout=timeout)

    def test_exploitable_level(self) -> None:
        r = self.probe(cand("LEVEL_1"))
        self.assertEqual(r["verdict"], "EXPLOITABLE")
        self.assertEqual(r["payload"], "1 OR 1=1")  # first payload fails, second proves
        self.assertEqual(r["marker"], "more rows than control")
        self.assertEqual(r["status"], 200)

    def test_secure_level(self) -> None:
        r = self.probe(cand("LEVEL_2"))
        self.assertEqual(r["verdict"], "SECURE")
        self.assertEqual(r["status"], 200)

    def test_route_missing_is_not_served(self) -> None:
        r = self.probe(cand("LEVEL_3"))
        self.assertEqual(r["verdict"], "NOT_SERVED")
        self.assertEqual(r["status"], 404)

    def test_two_step_recipe_judges_last_response(self) -> None:
        FakeApp.stored = []
        r = self.probe(cand("LEVEL_4", family="fake-stored"))
        self.assertEqual(r["verdict"], "EXPLOITABLE")
        self.assertEqual(r["payload"], "<b>xss-probe</b>")

    def test_family_without_recipe_is_unproven(self) -> None:
        r = self.probe(cand("LEVEL_1", family="ssrf"))
        self.assertEqual(r["verdict"], "UNPROVEN")

    def test_family_resolved_from_controller_when_absent(self) -> None:
        c = cand("LEVEL_1")
        del c["family"]
        c["controller"] = "SSRFVulnerability"
        self.assertEqual(self.probe(c)["verdict"], "UNPROVEN")  # ssrf has no test recipe

    def test_unknown_controller_is_unproven(self) -> None:
        c = cand("LEVEL_1")
        del c["family"]
        c["controller"] = "NoSuchController"
        self.assertEqual(self.probe(c)["verdict"], "UNPROVEN")

    def test_server_error_everywhere_is_unproven_never_secure(self) -> None:
        r = self.probe(cand("LEVEL_5"))
        self.assertEqual(r["verdict"], "UNPROVEN")
        self.assertEqual(r["status"], 500)
        r = self.probe(cand("LEVEL_5", family="fake-stored"))
        self.assertEqual(r["verdict"], "UNPROVEN")

    def test_timeout_is_unproven(self) -> None:
        r = self.probe(cand("LEVEL_6"), timeout=0.2)
        self.assertEqual(r["verdict"], "UNPROVEN")
        self.assertEqual(r["status"], 0)

    def test_payload_timeouts_after_good_control_are_unproven(self) -> None:
        r = self.probe(cand("LEVEL_7"), timeout=0.3)
        self.assertEqual(r["verdict"], "UNPROVEN")

    def test_failed_store_step_is_unproven(self) -> None:
        r = self.probe(cand("LEVEL_8", family="fake-stored"))
        self.assertEqual(r["verdict"], "UNPROVEN")

    def test_final_step_5xx_with_good_control_is_still_secure(self) -> None:
        r = self.probe(cand("LEVEL_9"))
        self.assertEqual(r["verdict"], "SECURE")
        self.assertEqual(r["status"], 200)

    def test_empty_payload_list_is_unproven(self) -> None:
        recipes = {"fake-rows": Recipe(steps=_rows_steps, proven=_more_rows,
                                       payloads=lambda c: [], control=lambda c: "1")}
        r = probe_candidate(self.base, cand("LEVEL_2"), recipes)
        self.assertEqual(r["verdict"], "UNPROVEN")

    def test_connection_refused_is_unproven(self) -> None:
        r = probe_candidate(f"http://127.0.0.1:{closed_port()}", cand("LEVEL_1"), TEST_RECIPES,
                            timeout=1.0)
        self.assertEqual(r["verdict"], "UNPROVEN")

    def test_context_manager_ctx_is_passed(self) -> None:
        from contextlib import contextmanager

        seen: List[Dict] = []

        @contextmanager
        def ctx_factory():  # type: ignore[no-untyped-def]
            yield {"hit": False}

        def steps(c: Dict, ctx: Dict) -> List[Request]:
            seen.append(ctx)
            return [param_request(c, {"id": ctx["payload"]})]

        recipes = {"fake-rows": Recipe(steps=steps, proven=_more_rows, context=ctx_factory,
                                       payloads=lambda c: ["1 OR 1=1"], control=lambda c: "1")}
        r = probe_candidate(self.base, cand("LEVEL_1"), recipes)
        self.assertEqual(r["verdict"], "EXPLOITABLE")
        self.assertTrue(all("hit" in s for s in seen))

    def test_deferred_step_is_built_from_previous_response(self) -> None:
        seen: List[int] = []

        def steps(c: Dict, ctx: Dict) -> List:
            def then(prev: tuple) -> Request:
                seen.append(prev[0])
                return param_request(c, {"id": ctx["payload"]})
            return [param_request(c, {"id": "1"}), then]

        recipes = {"fake-rows": Recipe(steps=steps, proven=_more_rows,
                                       payloads=lambda c: ["1 OR 1=1"], control=lambda c: "1")}
        r = probe_candidate(self.base, cand("LEVEL_1"), recipes)
        self.assertEqual(r["verdict"], "EXPLOITABLE")
        self.assertEqual(seen, [200, 200])  # control and payload attempt each saw step 1

    def test_not_served_is_judged_on_the_first_step(self) -> None:
        # the level route answers; only a later fetch (e.g. a stored file) 404s
        def steps(c: Dict, ctx: Dict) -> List[Request]:
            return [param_request(c, {"id": ctx["payload"]}), param_request(cand("LEVEL_3"), {})]

        recipes = {"fake-rows": Recipe(steps=steps, proven=lambda *a: False,
                                       payloads=lambda c: ["x"], control=lambda c: "1")}
        r = probe_candidate(self.base, cand("LEVEL_2"), recipes)
        self.assertEqual(r["verdict"], "UNPROVEN")
        self.assertEqual(r["status"], 404)


class RecipeTableTests(unittest.TestCase):
    MINE = ("sqli-error", "sqli-union", "sqli-blind", "command", "path-traversal",
            "xss-reflected", "xss-persistent")

    def test_injection_families_registered(self) -> None:
        for fam in self.MINE:
            self.assertIn(fam, RECIPES)
        for fam in RECIPES:
            self.assertIn(fam, FAMILIES)

    def test_param_request_get_encodes_query(self) -> None:
        method, path, body, headers = param_request(cand("LEVEL_2"), {"ipaddress": "1;id"})
        self.assertEqual((method, path, body), ("GET", "/VulnerableApp/Fake/LEVEL_2?ipaddress=1%3Bid", None))

    def test_param_request_post_uses_form_body(self) -> None:
        method, path, body, headers = param_request(dict(cand("LEVEL_2"), method="POST"), {"a": "b c"})
        self.assertEqual((method, path, body), ("POST", "/VulnerableApp/Fake/LEVEL_2", b"a=b+c"))
        self.assertEqual(headers["Content-Type"], "application/x-www-form-urlencoded")

    def test_command_steps_and_marker(self) -> None:
        r = RECIPES["command"]
        c = cand("LEVEL_1", family="command", controller="CommandInjection")
        (method, path, _, _), = r.steps(c, {"payload": "127.0.0.1|id"})
        self.assertEqual(path, "/VulnerableApp/CommandInjection/LEVEL_1?ipaddress=127.0.0.1%7Cid")
        ctx: Dict = {"control": (200, "PING 127.0.0.1", {})}
        self.assertTrue(r.proven(200, "uid=0(root) gid=0(root)", {}, ctx))
        self.assertFalse(r.proven(200, "PING 127.0.0.1", {}, ctx))

    def test_sql_markers(self) -> None:
        ctx: Dict = {"control": (200, '{ "isCarPresent": false}', {})}
        err = RECIPES["sqli-error"]
        self.assertTrue(err.proven(200, "nested exception is org.h2.jdbc.JdbcSQLException: Syntax", {}, ctx))
        self.assertFalse(err.proven(200, '{ "isCarPresent": false}', {}, ctx))
        union = RECIPES["sqli-union"]
        self.assertTrue(union.proven(200, '{"id":1,"name":"Karan Sasan","imagePath":"dummy@xyz.com"}', {}, ctx))
        self.assertFalse(union.proven(200, '{"id":1,"name":"Audi","imagePath":"/a.jpg"}', {}, ctx))
        blind = RECIPES["sqli-blind"]
        self.assertTrue(blind.proven(200, '{ "isCarPresent": true}', {}, ctx))
        present_ctx: Dict = {"control": (200, '{ "isCarPresent": true}', {})}
        self.assertFalse(blind.proven(200, '{ "isCarPresent": true}', {}, present_ctx))

    def test_path_traversal_raw_payload_not_reencoded(self) -> None:
        r = RECIPES["path-traversal"]
        c = cand("LEVEL_2", family="path-traversal", controller="PathTraversal")
        (_, path, _, _), = r.steps(c, {"payload": "..%2FSQLInjection%2Fdb%2Fschema.sql"})
        self.assertTrue(path.endswith("?fileName=..%2FSQLInjection%2Fdb%2Fschema.sql"))
        self.assertTrue(r.proven(200, '{"content":"DROP TABLE IF EXISTS USERS; CREATE TABLE USERS (', {}, {}))
        self.assertFalse(r.proven(200, '{"content":"[ {\\"Name\\":\\"NirraIshq\\"', {}, {}))

    def test_reflected_xss_context(self) -> None:
        r = RECIPES["xss-reflected"]
        img = cand("LEVEL_1", family="xss-reflected", controller="XSSInImgTagAttribute")
        (_, path, _, _), = r.steps(img, {"payload": "x"})
        self.assertIn("?src=x", path)
        p = "x onerror=alert`1`"
        self.assertTrue(r.proven(200, f'<img src={p} width="400"/>', {}, {"payload": p}))
        # same text inside a quoted attribute is not executable
        self.assertFalse(r.proven(200, f'<img src="{p}" width="400"/>', {}, {"payload": p}))
        self.assertFalse(r.proven(200, "<img src=x&quot; onerror=&quot;", {}, {"payload": 'x" onerror="alert(1)'}))
        # a payload carrying the same quote breaks out of the quoted value
        q = 'x" onerror="alert(1)'
        self.assertTrue(r.proven(200, f'<img src="{q}" width="400"/>', {}, {"payload": q}))
        # ...but a different quote does not
        sq = "x' onerror='alert(1)"
        self.assertFalse(r.proven(200, f'<img src="{sq}" width="400"/>', {}, {"payload": sq}))
        tag = "<details/open/ontoggle=confirm(1)>"
        self.assertTrue(r.proven(200, f"<div>{tag}<div>", {}, {"payload": tag}))
        self.assertFalse(r.proven(200, "<div>&lt;details/open/ontoggle=confirm(1)&gt;</div>", {}, {"payload": tag}))

    def test_reflected_payloads_follow_context(self) -> None:
        r = RECIPES["xss-reflected"]
        img = r.payloads(cand("LEVEL_1", controller="XSSInImgTagAttribute"))
        div = r.payloads(cand("LEVEL_1", controller="XSSWithHtmlTagInjection"))
        self.assertTrue(all(not p.startswith("<") for p in img))
        self.assertTrue(all(p.startswith("<") for p in div))

    def test_persistent_xss_submits_then_fetches(self) -> None:
        r = RECIPES["xss-persistent"]
        c = cand("LEVEL_1", family="xss-persistent", controller="PersistentXSSInHTMLTagVulnerability")
        submit, fetch = r.steps(c, {"payload": "<b>"})
        self.assertIn("comment=%3Cb%3E", submit[1])
        self.assertEqual(fetch[1], "/VulnerableApp/PersistentXSSInHTMLTagVulnerability/LEVEL_1")

    def test_persistent_payloads_carry_fresh_nonce(self) -> None:
        # stored comments survive between runs; a nonce ties the proof to this probe
        r = RECIPES["xss-persistent"]
        c = cand("LEVEL_1", controller="PersistentXSSInHTMLTagVulnerability")
        first, second = r.payloads(c), r.payloads(c)
        self.assertNotEqual(first, second)
        self.assertTrue(all("<details/open/ontoggle=confirm(" in p for p in first))



CAR_OK = '{ "isCarPresent": false}'
H2_CONVERSION = ('{"moreInfo":"nested exception is org.h2.jdbc.JdbcSQLException: Data conversion '
                 'error converting \'x\'; SQL statement: select * from cars where id=x"}')
H2_SYNTAX = ('{"moreInfo":"bad SQL grammar; JdbcSQLException: Syntax error in SQL statement '
             '\\"select * from cars where id=1\'\\"; SQL statement:"}')


class SqlApp(BaseHTTPRequestHandler):
    """LEVEL_1: quote breakout works. LEVEL_2: strips quotes, leaks a conversion error.
    LEVEL_3: error text only for #, syntax error only without the quote stripped away."""

    def log_message(self, *args: object) -> None:
        pass

    def do_GET(self) -> None:
        url = urlsplit(self.path)
        ident = {k: v[0] for k, v in parse_qs(url.query).items()}.get("id", "")
        level = url.path.rsplit("/", 1)[-1]
        if level == "LEVEL_1":
            body = H2_SYNTAX if "'" in ident else (H2_CONVERSION if ident != "1" else CAR_OK)
        elif level == "LEVEL_2":
            clean = ident.replace("'", "")
            body = CAR_OK if clean == "1" else H2_CONVERSION
        elif level == "LEVEL_3":  # numeric context, no quotes involved
            body = H2_SYNTAX if ident == "1+" else (CAR_OK if ident == "1" else H2_CONVERSION)
        else:
            body = CAR_OK
        data = body.encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


class SqlErrorTextTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), SqlApp)
        cls.base = f"http://127.0.0.1:{cls.server.server_address[1]}"
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.server.shutdown()
        cls.server.server_close()

    def probe(self, level: str) -> Dict:
        c = cand(level, family="sqli-error", controller="ErrorBasedSQLInjectionVulnerability")
        return probe_candidate(self.base, c)

    def test_quote_breakout_syntax_error_stays_exploitable(self) -> None:
        r = self.probe("LEVEL_1")
        self.assertEqual(r["verdict"], "EXPLOITABLE")
        self.assertEqual(r["payload"], "1'")  # earlier error-only payloads did not stop the search
        self.assertIn("syntax error", r["marker"])

    def test_conversion_error_only_is_unproven_not_exploitable_or_secure(self) -> None:
        r = self.probe("LEVEL_2")
        self.assertEqual(r["verdict"], "UNPROVEN")
        self.assertIn("error-text only", r["marker"])

    def test_syntax_error_without_a_quote_is_exploitable(self) -> None:
        r = self.probe("LEVEL_3")
        self.assertEqual(r["verdict"], "EXPLOITABLE")
        self.assertEqual(r["payload"], "1+")

    def test_error_text_flag_on_the_recipe(self) -> None:
        ctx: Dict = {"payload": "#"}
        self.assertTrue(RECIPES["sqli-error"].proven(200, H2_CONVERSION, {}, ctx))
        self.assertEqual(ctx["proof_kind"], "error-text")
        for payload in ("1'", "1+"):
            ctx = {"payload": payload}
            self.assertTrue(RECIPES["sqli-error"].proven(200, H2_SYNTAX, {}, ctx))
            self.assertNotIn("proof_kind", ctx)

    def test_users_row_beats_error_text(self) -> None:
        ctx: Dict = {"payload": "#"}
        body = H2_CONVERSION + " dummy@xyz.com"
        self.assertTrue(RECIPES["sqli-error"].proven(200, body, {}, ctx))
        self.assertNotIn("proof_kind", ctx)


class XssContextTests(unittest.TestCase):
    TAG = "<details/open/ontoggle=confirm(1)>"

    def proven(self, body: str, status: int = 200) -> bool:
        return RECIPES["xss-reflected"].proven(status, body, {}, {"payload": self.TAG})

    def test_executable_context_counts(self) -> None:
        self.assertTrue(self.proven(f"<div>{self.TAG}</div>"))

    def test_textarea_comment_and_error_do_not_count(self) -> None:
        self.assertFalse(self.proven(f"<textarea>{self.TAG}</textarea>"))
        self.assertFalse(self.proven(f"<TEXTAREA rows=2>\n{self.TAG}\n</TEXTAREA >"))
        self.assertFalse(self.proven(f"<!-- {self.TAG} -->"))
        self.assertFalse(self.proven(f"<div>{self.TAG}</div>", status=500))
        self.assertFalse(self.proven(f"<div>{self.TAG}</div>", status=404))

    def test_payload_after_an_inert_region_still_counts(self) -> None:
        self.assertTrue(self.proven(f"<!-- {self.TAG} --><p>{self.TAG}</p>"))


if __name__ == "__main__":
    unittest.main()
