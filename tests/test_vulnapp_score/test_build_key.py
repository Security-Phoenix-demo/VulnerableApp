"""build_key over a tiny fake source tree and a fake app on 127.0.0.1."""
import io
import json
import socket
import tempfile
import threading
import unittest
from contextlib import redirect_stderr, redirect_stdout
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from unittest import mock

from vulnapp_score.build_key import KeyBuildError, build_key, check_base_url, main

JAVA = """
package org.sasanlabs.service.vulnerability.openRedirect;
@VulnerableAppRestController(descriptionLabel = "R", value = "Http3xxStatusCodeBasedInjection")
public class Http3xxStatusCodeBasedInjection {
    @AttackVector(vulnerabilityExposed = {VulnerabilityType.OPEN_REDIRECT_3XX_STATUS_CODE}, description = "D")
    @VulnerableAppRequestMapping(value = LevelConstants.LEVEL_1, htmlTemplate = "T")
    public ResponseEntity<?> a(@RequestParam("returnTo") String u) { return null; }

    @VulnerableAppRequestMapping(value = LevelConstants.LEVEL_8, htmlTemplate = "T", variant = Variant.SECURE)
    public ResponseEntity<?> b(@RequestParam("returnTo") String u) { return null; }

    @AttackVector(vulnerabilityExposed = {VulnerabilityType.OPEN_REDIRECT_3XX_STATUS_CODE}, description = "D")
    @VulnerableAppRequestMapping(value = LevelConstants.LEVEL_9, htmlTemplate = "T")
    public ResponseEntity<?> c(@RequestParam("returnTo") String u) { return null; }
}
"""


def closed_port() -> int:
    """A port that was free a moment ago and has nothing listening."""
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


class FakeApp(BaseHTTPRequestHandler):
    dead = False

    def log_message(self, *args: object) -> None:
        pass

    def _send(self, status: int, body: str = "", location: str = "") -> None:
        data = body.encode()
        self.send_response(status)
        self.send_header("Content-Length", str(len(data)))
        if location:
            self.send_header("Location", location)
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self) -> None:
        if FakeApp.dead:
            self._send(500, "boom")
            return
        url = urlsplit(self.path)
        q = {k: v[0] for k, v in parse_qs(url.query).items()}
        if url.path == "/VulnerableApp/Http3xxStatusCodeBasedInjection/LEVEL_1":
            self._send(302, location=q["returnTo"])
        elif url.path == "/VulnerableApp/Http3xxStatusCodeBasedInjection/LEVEL_8":
            self._send(200)
        else:
            self._send(404, '{"status":404,"error":"Not Found"}')


class BuildKeyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), FakeApp)
        cls.base = f"http://127.0.0.1:{cls.server.server_address[1]}"
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.server.shutdown()
        cls.server.server_close()

    def setUp(self) -> None:
        FakeApp.dead = False
        self.tmp = tempfile.TemporaryDirectory()
        self.src = Path(self.tmp.name)
        d = self.src / "src/main/java/org/sasanlabs/service/vulnerability/openRedirect"
        d.mkdir(parents=True)
        (d / "Http3xxStatusCodeBasedInjection.java").write_text(JAVA, encoding="utf-8")

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def rows(self) -> dict:
        key = build_key(self.src, self.base, "abc1234", "2026-11-30")
        self.assertEqual((key["app_commit"], key["built"]), ("abc1234", "2026-11-30"))
        return {r["level"]: r for r in key["rows"]}

    def test_key_rows_have_verdicts_and_routes(self) -> None:
        rows = self.rows()
        self.assertEqual(rows["LEVEL_1"]["verdict"], "EXPLOITABLE")
        self.assertEqual(rows["LEVEL_8"]["verdict"], "SECURE")
        self.assertEqual(rows["LEVEL_9"]["verdict"], "NOT_SERVED")
        r = rows["LEVEL_1"]
        self.assertEqual(r["id"], "Http3xxStatusCodeBasedInjection/LEVEL_1/GET")
        self.assertEqual(r["route"], "/VulnerableApp/Http3xxStatusCodeBasedInjection/LEVEL_1")
        self.assertEqual((r["family"], r["cwe"], r["tier"], r["weight"]), ("redirect", "CWE-601", "easy", 1))
        self.assertEqual(r["labelled"], "UNSECURE")
        self.assertEqual(rows["LEVEL_8"]["labelled"], "SECURE")
        self.assertEqual(set(r["probe"]), {"payload", "marker"})
        self.assertTrue(r["probe"]["marker"])
        self.assertEqual(r["proven_at"]["date"], "2026-11-30")
        self.assertEqual(r["proven_at"]["commit"], "abc1234")
        self.assertIn("source tree", r["proven_at"]["commit_is"])
        self.assertNotIn("image", r["proven_at"])
        self.assertEqual(set(r), {"id", "controller", "level", "method", "route", "family", "cwe",
                                  "verdict", "tier", "weight", "labelled", "probe", "proven_at"})

    def test_unmapped_cwe_is_unproven_for_scoring(self) -> None:
        rows = self.rows()
        # no AttackVector type: the family default CWE applies (SECURE rows are traps)
        self.assertEqual(rows["LEVEL_8"]["cwe"], "CWE-601")
        self.assertEqual(rows["LEVEL_8"]["tier"], "hard")

    def test_refuses_dead_app(self) -> None:
        FakeApp.dead = True
        with self.assertRaises(KeyBuildError):
            build_key(self.src, self.base, "abc1234", "2026-11-30")
        out = self.src / "out" / "GROUND_TRUTH.json"
        with redirect_stderr(io.StringIO()), redirect_stdout(io.StringIO()):
            code = main(["--src", str(self.src), "--base-url", self.base, "--out", str(out)])
        self.assertNotEqual(code, 0)
        self.assertFalse(out.exists())

    def test_refuses_closed_port(self) -> None:
        with self.assertRaises(KeyBuildError):
            build_key(self.src, f"http://127.0.0.1:{closed_port()}", "abc1234", "2026-11-30")

    def test_cli_writes_key_and_summary(self) -> None:
        out = self.src / "nested" / "dir" / "GROUND_TRUTH.json"
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = main(["--src", str(self.src), "--base-url", self.base, "--out", str(out)])
        self.assertEqual(code, 0)
        key = json.loads(out.read_text(encoding="utf-8"))
        self.assertEqual(len(key["rows"]), 3)
        self.assertRegex(key["built"], r"^\d{4}-\d{2}-\d{2}$")
        self.assertEqual(buf.getvalue().strip(),
                         "rows=3 exploitable=1 secure=1 unproven=0 not_served=1")



def _cand(controller: str, level: str, types: list, labelled: str = "UNSECURE") -> dict:
    return {"controller": controller, "level": level, "method": "GET", "types": types,
            "labelled": labelled, "file": "x.java"}


def _res(verdict: str, status: int = 200, oob: object = None) -> dict:
    r = {"verdict": verdict, "payload": "p", "marker": "m", "status": status}
    if oob is not None:
        r["oob_hits"] = oob
    return r


class BuildKeySafetyTests(unittest.TestCase):
    def build(self, cands: list, results: dict, base: str = "http://127.0.0.1:9090", **kw) -> dict:
        def fake_probe(base_url: str, cand: dict, *a: object, **k: object) -> dict:
            return results[(cand["controller"], cand["level"])]

        with mock.patch("vulnapp_score.build_key.extract_candidates", return_value=cands), \
                mock.patch("vulnapp_score.build_key.probe_candidate", fake_probe):
            return build_key(Path("."), base, "abc1234", "2026-11-30", **kw)

    CMD = _cand("CommandInjection", "LEVEL_1", ["COMMAND_INJECTION"])
    SSRF_A = _cand("SSRFVulnerability", "LEVEL_1", ["SIMPLE_SSRF"])
    SSRF_B = _cand("SSRFVulnerability", "LEVEL_8", [], "SECURE")

    def test_non_loopback_host_refused_without_probing(self) -> None:
        with mock.patch("vulnapp_score.build_key.probe_candidate") as probe:
            for base in ("http://example.com:9090", "http://10.0.0.5:9090",
                         "http://vulnapp.lab.example"):
                with self.assertRaises(KeyBuildError, msg=base):
                    build_key(Path("."), base, "abc", "2026-11-30")
            probe.assert_not_called()

    def test_loopback_hosts_and_allow_remote(self) -> None:
        for base in ("http://127.0.0.1:1", "http://localhost:1", "http://[::1]:1", "http://127.0.0.2"):
            check_base_url(base)
        check_base_url("http://example.com", allow_remote=True)
        with self.assertRaises(KeyBuildError):
            check_base_url("not a url")

    def test_all_not_served_is_a_dead_app(self) -> None:
        results = {("CommandInjection", "LEVEL_1"): _res("NOT_SERVED", 404)}
        with self.assertRaises(KeyBuildError):
            self.build([self.CMD], results)

    def test_not_served_rows_do_not_count_as_answered(self) -> None:
        # 1 served 5xx + 2 not served: 404s used to be counted as answers (2/3 and 3/3)
        results = {("CommandInjection", "LEVEL_1"): _res("UNPROVEN", 500),
                   ("SSRFVulnerability", "LEVEL_1"): _res("NOT_SERVED", 404),
                   ("SSRFVulnerability", "LEVEL_8"): _res("NOT_SERVED", 404)}
        with self.assertRaises(KeyBuildError):
            self.build([self.CMD, self.SSRF_A, self.SSRF_B], results)

    def test_key_without_scorable_rows_raises(self) -> None:
        results = {("CommandInjection", "LEVEL_1"): _res("SECURE")}
        with self.assertRaises(KeyBuildError) as cm:
            self.build([self.CMD], results)
        self.assertIn("EXPLOITABLE", str(cm.exception))

    def test_oob_family_without_any_hit_downgrades_secure(self) -> None:
        results = {("CommandInjection", "LEVEL_1"): _res("EXPLOITABLE"),
                   ("SSRFVulnerability", "LEVEL_1"): _res("UNPROVEN", oob=0),
                   ("SSRFVulnerability", "LEVEL_8"): _res("SECURE", oob=0)}
        key = self.build([self.CMD, self.SSRF_A, self.SSRF_B], results)
        by = {r["id"]: r for r in key["rows"]}
        self.assertEqual(by["SSRFVulnerability/LEVEL_8/GET"]["verdict"], "UNPROVEN")
        self.assertEqual(len(key["meta"]["warnings"]), 1)
        self.assertIn("ssrf", key["meta"]["warnings"][0])
        self.assertNotIn("_oob", by["SSRFVulnerability/LEVEL_8/GET"])

    def test_xxe_without_any_hit_downgrades_secure(self) -> None:
        xxe_a = _cand("XXEVulnerability", "LEVEL_1", ["XXE"])
        xxe_b = _cand("XXEVulnerability", "LEVEL_8", [], "SECURE")
        results = {("CommandInjection", "LEVEL_1"): _res("EXPLOITABLE"),
                   ("XXEVulnerability", "LEVEL_1"): _res("UNPROVEN", oob=0),
                   ("XXEVulnerability", "LEVEL_8"): _res("SECURE", oob=0)}
        key = self.build([self.CMD, xxe_a, xxe_b], results)
        by = {r["id"]: r for r in key["rows"]}
        self.assertEqual(by["XXEVulnerability/LEVEL_8/GET"]["verdict"], "UNPROVEN")
        self.assertIn("xxe", key["meta"]["warnings"][0])

    def test_oob_family_with_a_hit_keeps_secure(self) -> None:
        results = {("CommandInjection", "LEVEL_1"): _res("EXPLOITABLE"),
                   ("SSRFVulnerability", "LEVEL_1"): _res("EXPLOITABLE", oob=1),
                   ("SSRFVulnerability", "LEVEL_8"): _res("SECURE", oob=0)}
        key = self.build([self.CMD, self.SSRF_A, self.SSRF_B], results)
        by = {r["id"]: r for r in key["rows"]}
        self.assertEqual(by["SSRFVulnerability/LEVEL_8/GET"]["verdict"], "SECURE")
        self.assertEqual(key["meta"]["warnings"], [])

    def test_non_oob_secure_rows_are_untouched(self) -> None:
        results = {("CommandInjection", "LEVEL_1"): _res("EXPLOITABLE"),
                   ("SSRFVulnerability", "LEVEL_1"): _res("EXPLOITABLE", oob=1),
                   ("SSRFVulnerability", "LEVEL_8"): _res("SECURE", oob=0)}
        sec_cmd = _cand("CommandInjection", "LEVEL_8", [], "SECURE")
        results[("CommandInjection", "LEVEL_8")] = _res("SECURE")
        key = self.build([self.CMD, sec_cmd, self.SSRF_A, self.SSRF_B], results)
        by = {r["id"]: r for r in key["rows"]}
        self.assertEqual(by["CommandInjection/LEVEL_8/GET"]["verdict"], "SECURE")

    def test_image_id_recorded_only_when_given(self) -> None:
        results = {("CommandInjection", "LEVEL_1"): _res("EXPLOITABLE")}
        key = self.build([self.CMD], results, image_id="sha256:abc")
        self.assertEqual(key["rows"][0]["proven_at"]["image"], "sha256:abc")


class BuildKeyCliSafetyTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)
        self.out = self.dir / "key.json"

    def run_cli(self, *args: str) -> tuple:
        o, e = io.StringIO(), io.StringIO()
        with redirect_stdout(o), redirect_stderr(e):
            code = main(["--src", str(self.dir), "--out", str(self.out), *args])
        return code, o.getvalue(), e.getvalue()

    GOOD = {"app_commit": "x", "built": "d", "meta": {"warnings": ["w1"]},
            "rows": [{"verdict": "EXPLOITABLE"}]}

    def test_remote_base_url_refused(self) -> None:
        code, _, err = self.run_cli("--base-url", "http://example.com")
        self.assertEqual(code, 1)
        self.assertIn("--allow-remote", err)
        self.assertFalse(self.out.exists())

    def test_existing_out_refused_before_probing_then_forced(self) -> None:
        self.out.write_text("old")
        with mock.patch("vulnapp_score.build_key.build_key") as bk:
            code, _, err = self.run_cli("--base-url", "http://127.0.0.1:1")
            bk.assert_not_called()
        self.assertEqual(code, 1)
        self.assertIn("--force", err)
        self.assertEqual(self.out.read_text(), "old")
        with mock.patch("vulnapp_score.build_key.build_key", return_value=self.GOOD):
            code, out, err = self.run_cli("--base-url", "http://127.0.0.1:1", "--force")
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(self.out.read_text())["app_commit"], "x")
        self.assertIn("warning: w1", err)

    def test_write_is_atomic(self) -> None:
        self.out.write_text("old")
        with mock.patch("vulnapp_score.build_key.build_key", return_value=self.GOOD), \
                mock.patch("vulnapp_score.build_key.os.replace", side_effect=OSError("boom")):
            code, _, _ = self.run_cli("--base-url", "http://127.0.0.1:1", "--force")
        self.assertEqual(code, 1)
        self.assertEqual(self.out.read_text(), "old")
        self.assertEqual([p.name for p in self.dir.iterdir()], ["key.json"])

    def test_image_id_and_allow_remote_flags_are_passed(self) -> None:
        with mock.patch("vulnapp_score.build_key.build_key", return_value=self.GOOD) as bk:
            code, _, _ = self.run_cli("--base-url", "http://example.com", "--allow-remote",
                                      "--image-id", "img1")
        self.assertEqual(code, 0)
        args = bk.call_args[0]
        self.assertEqual(args[4:], ("img1", True))


if __name__ == "__main__":
    unittest.main()
