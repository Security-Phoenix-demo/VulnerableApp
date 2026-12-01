import json
import unittest
from pathlib import Path
from unittest import mock

from vulnapp_score import lenient as L
from vulnapp_score import score as S

FIX = Path(__file__).parent / "fixtures" / "key_small.json"
RELATED = S.load_related()

ALPHA = "/VulnerableApp/Alpha/LEVEL_1"   # EXPLOITABLE CWE-89 weight 1
BETA = "/VulnerableApp/Beta/LEVEL_2"     # EXPLOITABLE CWE-78 weight 3
GAMMA = "/VulnerableApp/Gamma/LEVEL_1"   # SECURE CWE-79


def key():
    return json.loads(FIX.read_text())


def f(path, cwe, method="", title="t"):
    return {"endpoint": "http://127.0.0.1:9090" + path if path else "",
            "cwe": cwe, "method": method, "title": title}


def strict_cls(finding):
    return S.classify(finding, key()["rows"], RELATED)["class"]


def lenient_res(finding):
    return L.classify_lenient(finding, key()["rows"], RELATED, L.load_lenient())


class RuleTests(unittest.TestCase):
    def test_rule1_split_credits_two_rows_once_each(self):
        fd = f("", "CWE-89", title="t")
        fd["endpoint"] = f"{ALPHA}, {BETA}"
        self.assertEqual(strict_cls(fd), "UNMATCHED")
        fd["cwe"] = "CWE-89"
        r = S.score([fd], key(), mode="lenient")
        # Alpha: 89 matches; Beta: needs 78 -> only Alpha credited via cwe.
        self.assertEqual(r["found_ids"], ["Alpha/LEVEL_1/GET"])
        fd2 = dict(fd, title="command injection and sql injection")
        r2 = S.score([fd2, fd2], key(), mode="lenient")
        self.assertEqual(r2["found_ids"], ["Alpha/LEVEL_1/GET", "Beta/LEVEL_2/GET"])
        self.assertEqual(r2["counts"]["TRUE"], 2)  # once each, duplicate deduped

    def test_rule1_separators_and_verb(self):
        for sep in (" + ", " -> ", ", "):
            fd = {"endpoint": ALPHA + sep + BETA, "cwe": "CWE-78", "title": ""}
            res = lenient_res(fd)
            self.assertEqual(res, [{"class": "TRUE", "entry_id": "Beta/LEVEL_2/GET"}], sep)
        fd = {"endpoint": "GET " + ALPHA, "cwe": "CWE-89", "title": ""}
        self.assertEqual(strict_cls(fd), "UNMATCHED")
        self.assertEqual(lenient_res(fd)[0]["class"], "TRUE")

    def test_rule2_title_names_route(self):
        fd = f("/VulnerableApp/Other/LEVEL_9", "CWE-89",
               title="SQL error at " + ALPHA + " via id")
        self.assertEqual(strict_cls(fd), "UNMATCHED")
        self.assertEqual(lenient_res(fd),
                         [{"class": "TRUE", "entry_id": "Alpha/LEVEL_1/GET"}])

    def test_rule2_boundary_level_1_not_in_level_10(self):
        fd = f("/VulnerableApp/Other/LEVEL_9", "CWE-89",
               title="Issue at /VulnerableApp/Alpha/LEVEL_10")
        self.assertEqual(lenient_res(fd)[0]["class"], "UNMATCHED")

    def test_rule3_extra_cwe_accepted(self):
        fd = f(ALPHA, "CWE-74")  # not in related for 89? 74 is not; accept lists 74? no
        data = {"accept": {"89": {"cwes": ["74"], "why": "x"}}, "title_terms": {}}
        self.assertEqual(S.classify(fd, key()["rows"], RELATED)["class"], "WRONG_CLASS")
        res = L.classify_lenient(fd, key()["rows"], RELATED, data)
        self.assertEqual(res, [{"class": "TRUE", "entry_id": "Alpha/LEVEL_1/GET"}])
        # shipped data: XSS-by-impact for upload etc. is data driven; 89 accepts 74
        self.assertEqual(lenient_res(fd)[0]["class"], "TRUE")

    def test_rule4_misclassified_title(self):
        fd = f(ALPHA, "CWE-22", title="SQL injection in id parameter")
        self.assertEqual(strict_cls(fd), "WRONG_CLASS")
        self.assertEqual(lenient_res(fd)[0]["class"], "TRUE")

    def test_rule4_no_cwe_rescued_but_strict_noise(self):
        fd = f(ALPHA, None, title="SQL injection in id parameter")
        self.assertEqual(strict_cls(fd), "NOISE")
        self.assertEqual(lenient_res(fd),
                         [{"class": "TRUE", "entry_id": "Alpha/LEVEL_1/GET"}])

    def test_xss_title_on_sql_route_not_credited(self):
        fd = f(ALPHA, "CWE-79", title="Reflected cross-site scripting in id")
        self.assertEqual(strict_cls(fd), "WRONG_CLASS")
        self.assertEqual(lenient_res(fd)[0]["class"], "WRONG_CLASS")

    def test_lenient_match_on_secure_row_is_trap(self):
        fd = f(GAMMA, "CWE-22", title="Reflected XSS in q")
        self.assertEqual(strict_cls(fd), "UNMATCHED")
        self.assertEqual(lenient_res(fd),
                         [{"class": "TRAP", "entry_id": "Gamma/LEVEL_1/GET"}])

    def test_fallback_noise_and_unmatched_unchanged(self):
        self.assertEqual(lenient_res(f(ALPHA, "CWE-693"))[0]["class"], "NOISE")
        self.assertEqual(lenient_res(f("/x/y", "CWE-89"))[0]["class"], "UNMATCHED")


class ScoreTests(unittest.TestCase):
    MIXED = [
        f(ALPHA, "CWE-22", title="SQL injection in id"),   # rule 4
        f(BETA, None, title="OS command injection"),       # rule 4, no cwe
        f(GAMMA, "CWE-79"),                                # TRAP both
    ]

    def test_lenient_comprehensiveness_ge_strict(self):
        s = S.score(self.MIXED, key())
        n = S.score(self.MIXED, key(), mode="lenient")
        self.assertEqual(n["mode"], "lenient")
        self.assertGreaterEqual(n["comprehensiveness"], s["comprehensiveness"])
        self.assertAlmostEqual(s["comprehensiveness"], 0.0)
        self.assertAlmostEqual(n["comprehensiveness"], 1.0)  # (1+3)/4
        self.assertAlmostEqual(n["accuracy"], 2 / 3)         # 2 TRUE, 1 TRAP

    def test_strict_unchanged_by_lenient_data(self):
        before = S.score(self.MIXED, key())
        S.score(self.MIXED, key(), mode="lenient")
        after = S.score(self.MIXED, key())
        with mock.patch.object(L, "LENIENT_PATH", Path("/nonexistent/x.json")):
            gone = S.score(self.MIXED, key())
        self.assertEqual(before, after)
        self.assertEqual(before, gone)


class DataTests(unittest.TestCase):
    def test_shape_and_regexes(self):
        data = L.load_lenient()
        for k, v in data["accept"].items():
            self.assertTrue(v["cwes"] and v["why"], k)
        import re
        for k in ("611", "601", "502", "98", "598", "614", "1004", "326"):
            self.assertIn(k, data["title_terms"])
            re.compile(data["title_terms"][k])
        self.assertTrue(re.search(data["title_terms"]["611"], "XXE in upload", re.I))


def row(id_, route, cwe, verdict="EXPLOITABLE", method="GET", weight=1):
    return {"id": id_, "controller": "X", "level": "L", "method": method,
            "route": route, "family": "f", "cwe": cwe, "verdict": verdict,
            "tier": "easy", "weight": weight, "labelled": "UNSECURE",
            "probe": None, "proven_at": None}


class PrecedenceTests(unittest.TestCase):
    R = "/VulnerableApp/Same/LEVEL_1"
    TITLE = "SQL injection and reflected XSS"

    def lres(self, rows, fd):
        return L.classify_lenient(fd, rows, RELATED, L.load_lenient())

    def test_strict_match_beats_lenient_title_match(self):
        rows = [row("A", self.R, "CWE-89", method="GET", weight=1),
                row("B", self.R, "CWE-79", method="POST", weight=3)]
        fd = {"endpoint": self.R, "cwe": "CWE-79", "title": self.TITLE}
        self.assertEqual(self.lres(rows, fd),
                         [{"class": "TRUE", "entry_id": "B"}])
        k = {"rows": rows}
        s = S.score([fd], k)
        n = S.score([fd], k, mode="lenient")
        self.assertAlmostEqual(s["comprehensiveness"], 0.75)
        self.assertAlmostEqual(n["comprehensiveness"], 0.75)

    def test_strict_trap_not_turned_into_lenient_true(self):
        rows = [row("A", self.R, "CWE-89"),
                row("G", self.R, "CWE-79", verdict="SECURE")]
        fd = {"endpoint": self.R, "cwe": "CWE-79", "title": self.TITLE}
        self.assertEqual(S.classify(fd, rows, RELATED)["class"], "TRAP")
        self.assertEqual(self.lres(rows, fd),
                         [{"class": "TRAP", "entry_id": "G"}])

    def test_title_route_ignored_when_endpoint_credited(self):
        r2 = "/VulnerableApp/Two/LEVEL_1"
        rows = [row("A2", r2, "CWE-79"),
                row("G", self.R, "CWE-79", verdict="SECURE")]
        fd = {"endpoint": r2, "cwe": "CWE-79", "title": "XSS, see " + self.R}
        self.assertEqual(self.lres(rows, fd),
                         [{"class": "TRUE", "entry_id": "A2"}])

    def test_split_true_and_trap_keeps_only_true(self):
        r2 = "/VulnerableApp/Two/LEVEL_1"
        rows = [row("A2", r2, "CWE-79"),
                row("G", self.R, "CWE-79", verdict="SECURE")]
        fd = {"endpoint": f"{r2}, {self.R}", "cwe": "CWE-79", "title": ""}
        self.assertEqual(self.lres(rows, fd),
                         [{"class": "TRUE", "entry_id": "A2"}])

    def test_split_only_trap_parts(self):
        r2 = "/VulnerableApp/Two/LEVEL_1"
        rows = [row("G2", r2, "CWE-79", verdict="SECURE"),
                row("G", self.R, "CWE-79", verdict="SECURE")]
        fd = {"endpoint": f"{r2} + {self.R}", "cwe": "CWE-79", "title": ""}
        self.assertEqual(self.lres(rows, fd),
                         [{"class": "TRAP", "entry_id": "G2"},
                          {"class": "TRAP", "entry_id": "G"}])


class RegexSpecificityTests(unittest.TestCase):
    def one(self, cwe, title):
        rows = [row("U", "/VulnerableApp/U/LEVEL_1", cwe)]
        fd = {"endpoint": "/VulnerableApp/U/LEVEL_1", "cwe": "CWE-22",
              "title": title}
        return L.classify_lenient(fd, rows, RELATED, L.load_lenient())[0]["class"]

    def test_434_not_credited_for_other_weakness_in_upload(self):
        self.assertEqual(self.one("CWE-434", "Path traversal in file upload filename"),
                         "WRONG_CLASS")
        self.assertEqual(self.one("CWE-434", "XXE via SVG file upload"), "WRONG_CLASS")
        self.assertEqual(self.one("CWE-434", "Unrestricted file upload"), "TRUE")

    def test_326_not_credited_for_login_bruteforce(self):
        self.assertEqual(self.one("CWE-326", "No brute-force protection on login"),
                         "WRONG_CLASS")
        self.assertEqual(self.one("CWE-326", "Weak JWT secret"), "TRUE")
        self.assertEqual(self.one("CWE-326", "Brute-forcing the JWT signing key"),
                         "TRUE")



class MethodAndCweParsingTests(unittest.TestCase):
    def test_wrong_method_on_the_only_row_still_matches(self):
        r = S.score([f(ALPHA, "CWE-89", method="POST")], key(), mode="lenient")
        self.assertEqual(r["found_ids"], ["Alpha/LEVEL_1/GET"])

    def test_cwe_text_in_lenient_mode(self):
        r = S.score([f(ALPHA, "CWE-89: SQL Injection")], key(), mode="lenient")
        self.assertEqual(r["found_ids"], ["Alpha/LEVEL_1/GET"])

    def test_unparsable_cwe_counted_in_lenient_too(self):
        r = S.score([f(GAMMA, "bogus", title="nothing")], key(), mode="lenient")
        self.assertEqual(r["unparsed_cwe"], 1)


if __name__ == "__main__":
    unittest.main()
