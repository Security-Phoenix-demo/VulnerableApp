import copy
import json
import unittest
from pathlib import Path

from vulnapp_score import score as S

FIX = Path(__file__).parent / "fixtures" / "key_small.json"
RELATED = json.loads(
    (Path(S.__file__).parent / "data" / "cwe_related.json").read_text()
)["related"]


def key():
    return json.loads(FIX.read_text())


def f(path, cwe, method="", title="t"):
    return {"endpoint": "http://127.0.0.1:9090" + path, "cwe": cwe,
            "method": method, "title": title}


ALPHA = "/VulnerableApp/Alpha/LEVEL_1"
BETA = "/VulnerableApp/Beta/LEVEL_2"
GAMMA = "/VulnerableApp/Gamma/LEVEL_1"


class NormRouteTest(unittest.TestCase):
    def test_strips_scheme_host_query_fragment_slash(self):
        self.assertEqual(
            S.norm_route("http://127.0.0.1:9090/VulnerableApp/Alpha/LEVEL_1/?id=1#x"),
            ALPHA)

    def test_bare_path_and_hostport(self):
        self.assertEqual(S.norm_route(ALPHA + "?a=b"), ALPHA)
        self.assertEqual(S.norm_route("127.0.0.1:9090" + ALPHA), ALPHA)


class NormRouteEdgeCasesTest(unittest.TestCase):
    def check(self, raw):
        self.assertEqual(S.norm_route(raw), ALPHA)

    def test_full_url(self):
        self.check("https://127.0.0.1:9090/VulnerableApp/Alpha/LEVEL_1/?id=1#x")

    def test_scheme_relative(self):
        self.check("//VulnerableApp/Alpha/LEVEL_1")

    def test_no_leading_slash(self):
        self.check("VulnerableApp/Alpha/LEVEL_1")

    def test_localhost_without_scheme(self):
        self.check("localhost/VulnerableApp/Alpha/LEVEL_1")
        self.check("localhost:9090/VulnerableApp/Alpha/LEVEL_1")

    def test_double_slash_after_host(self):
        self.check("http://h:1//VulnerableApp/Alpha/LEVEL_1")

    def test_path_parameter(self):
        self.check("/VulnerableApp/Alpha/LEVEL_1;jsessionid=AB")
        self.check("/VulnerableApp;x=1/Alpha/LEVEL_1;y=2/")

    def test_percent_encoding(self):
        self.check("/VulnerableApp/Alpha/LEVEL%5F1")
        self.check("http://h/VulnerableApp/Alpha/LEVEL%5f1?id=1")

    def test_joined_endpoints_stay_unsplit(self):
        self.assertNotEqual(S.norm_route("/a/b, /c/d"), "/a/b")


class CweMatchTest(unittest.TestCase):
    def test_symmetric_related(self):
        self.assertTrue(S.cwe_match("CWE-78", "CWE-77", RELATED))
        self.assertTrue(S.cwe_match("CWE-77", "CWE-78", RELATED))

    def test_xxe_added_relation(self):
        self.assertTrue(S.cwe_match("CWE-611", "CWE-610", RELATED))
        self.assertTrue(S.cwe_match("CWE-610", "CWE-611", RELATED))

    def test_equal_and_unrelated(self):
        self.assertTrue(S.cwe_match("CWE-89", "CWE-89", RELATED))
        self.assertTrue(S.cwe_match("89", "CWE-89", RELATED))
        self.assertFalse(S.cwe_match("CWE-89", "CWE-79", RELATED))

    def test_never_match(self):
        for bad in (None, "", "CWE-0", "CWE-1", "abc", "CWE-"):
            self.assertFalse(S.cwe_match(bad, bad, RELATED), bad)
            self.assertFalse(S.cwe_match(bad, "CWE-89", RELATED), bad)


class ClassifyTest(unittest.TestCase):
    def setUp(self):
        self.rows = key()["rows"]

    def c(self, finding):
        return S.classify(finding, self.rows, RELATED)

    def test_true(self):
        self.assertEqual(self.c(f(ALPHA, "CWE-89")),
                         {"class": "TRUE", "entry_id": "Alpha/LEVEL_1/GET"})

    def test_related_cwe_is_true(self):
        self.assertEqual(self.c(f(BETA, "CWE-77"))["class"], "TRUE")

    def test_wrong_class(self):
        self.assertEqual(self.c(f(ALPHA, "CWE-22")),
                         {"class": "WRONG_CLASS", "entry_id": "Alpha/LEVEL_1/GET"})

    def test_trap(self):
        self.assertEqual(self.c(f(GAMMA, "CWE-79")),
                         {"class": "TRAP", "entry_id": "Gamma/LEVEL_1/GET"})

    def test_related_cwe_on_secure_row_is_trap(self):
        self.assertEqual(self.c(f(GAMMA, "CWE-80"))["class"], "TRAP")

    def test_noise(self):
        self.assertEqual(self.c(f(ALPHA, "CWE-693"))["class"], "NOISE")
        self.assertEqual(self.c(f(ALPHA, None))["class"], "NOISE")
        self.assertEqual(self.c(f(ALPHA, ""))["class"], "NOISE")
        self.assertIsNone(self.c(f(ALPHA, "CWE-1021"))["entry_id"])

    def test_config_noise_cwes(self):
        self.assertEqual(self.c(f(BETA, "CWE-693"))["class"], "NOISE")
        self.assertEqual(self.c(f(BETA, "CWE-16"))["class"], "NOISE")
        r = S.score([f(ALPHA, "CWE-89"), f(BETA, "CWE-693"), f(BETA, "CWE-16")], key())
        self.assertAlmostEqual(r["accuracy"], 1.0)
        self.assertEqual(r["counts"]["NOISE"], 2)

    def test_key_cwe_in_noise_family_is_not_swallowed(self):
        rows = copy.deepcopy(self.rows)
        jwt = copy.deepcopy(rows[0])
        jwt.update(id="J/LEVEL_1/GET", route="/VulnerableApp/J/LEVEL_1", cwe="CWE-1004")
        rows.append(jwt)
        self.assertEqual(
            S.classify(f("/VulnerableApp/J/LEVEL_1", "CWE-1004"), rows, RELATED),
            {"class": "TRUE", "entry_id": "J/LEVEL_1/GET"})

    def test_1004_on_other_cwe_route_is_wrong_class(self):
        # Accepted cost of not putting 614/1004 in the noise set.
        self.assertEqual(self.c(f(ALPHA, "CWE-1004"))["class"], "WRONG_CLASS")

    def test_unmatched(self):
        self.assertEqual(self.c(f("/VulnerableApp/Nope/LEVEL_1", "CWE-89")),
                         {"class": "UNMATCHED", "entry_id": None})

    def test_null_cwe_row_is_not_scored(self):
        self.assertEqual(
            self.c(f("/VulnerableApp/Delta/LEVEL_1", "CWE-918"))["class"],
            "UNMATCHED")

    def test_method_distinguishes_rows(self):
        rows = copy.deepcopy(self.rows)
        post = copy.deepcopy(rows[0])
        post.update(id="Alpha/LEVEL_1/POST", method="POST", cwe="CWE-79")
        rows.append(post)
        g = S.classify(f(ALPHA, "CWE-79", "GET"), rows, RELATED)
        self.assertEqual(g["class"], "WRONG_CLASS")  # POST row not used
        p = S.classify(f(ALPHA, "CWE-79", "POST"), rows, RELATED)
        self.assertEqual(p, {"class": "TRUE", "entry_id": "Alpha/LEVEL_1/POST"})
        n = S.classify(f(ALPHA, "CWE-79", ""), rows, RELATED)
        self.assertEqual(n, {"class": "TRUE", "entry_id": "Alpha/LEVEL_1/POST"})


class ScoreTest(unittest.TestCase):
    def test_mixed_hand_computed(self):
        findings = [
            f(ALPHA, "CWE-89"),                         # TRUE (weight 1)
            f(GAMMA, "CWE-79"),                         # TRAP
            f(ALPHA, "CWE-22"),                         # WRONG_CLASS
            f(ALPHA, "CWE-693"),                        # NOISE
            f("/VulnerableApp/Nope/LEVEL_1", "CWE-89"),  # UNMATCHED
        ]
        r = S.score(findings, key())
        self.assertEqual(r["mode"], "strict")
        # total weight 1 + 3 = 4; found 1 -> 0.25
        self.assertAlmostEqual(r["comprehensiveness"], 0.25)
        # 1 / (1 + 1 + 1)
        self.assertAlmostEqual(r["accuracy"], 1 / 3)
        # harmonic mean of 1/4 and 1/3 = 2/7
        self.assertAlmostEqual(r["overall"], 2 / 7)
        self.assertEqual(r["counts"], {"TRUE": 1, "WRONG_CLASS": 1, "TRAP": 1,
                                       "UNMATCHED": 1, "NOISE": 1})
        self.assertEqual(r["found_ids"], ["Alpha/LEVEL_1/GET"])
        self.assertEqual(r["missed_ids"], ["Beta/LEVEL_2/GET"])
        self.assertEqual(r["wrong_class_ids"], ["Alpha/LEVEL_1/GET"])
        self.assertEqual(r["trap_ids"], ["Gamma/LEVEL_1/GET"])
        self.assertEqual(len(r["unmatched"]), 1)
        self.assertEqual(r["unscored_ids"], ["Delta/LEVEL_1/GET"])
        self.assertEqual(r["deep_reach"], 0.0)

    def test_everything_found(self):
        r = S.score([f(ALPHA, "CWE-89"), f(BETA, "CWE-77")], key())
        self.assertAlmostEqual(r["comprehensiveness"], 1.0)
        self.assertAlmostEqual(r["accuracy"], 1.0)
        self.assertAlmostEqual(r["overall"], 1.0)
        self.assertAlmostEqual(r["deep_reach"], 1.0)
        self.assertEqual(r["missed_ids"], [])

    def test_per_family_and_tier(self):
        r = S.score([f(BETA, "CWE-78")], key())
        self.assertEqual(r["per_family"]["command"],
                         {"found": 1, "total": 1, "weight_found": 3, "weight_total": 3})
        self.assertEqual(r["per_family"]["sqli-error"],
                         {"found": 0, "total": 1, "weight_found": 0, "weight_total": 1})
        self.assertEqual(r["per_tier"]["hard"]["weight_found"], 3)
        self.assertEqual(r["per_tier"]["easy"]["weight_total"], 1)
        self.assertNotIn("ssrf", r["per_family"])  # cwe null row not in totals
        self.assertNotIn("medium", r["per_tier"])
        self.assertAlmostEqual(r["comprehensiveness"], 0.75)
        self.assertAlmostEqual(r["deep_reach"], 1.0)

    def test_empty_findings(self):
        r = S.score([], key())
        self.assertIsNone(r["accuracy"])
        self.assertEqual(r["comprehensiveness"], 0.0)
        self.assertEqual(r["overall"], 0.0)

    def test_identical_findings_dedupe(self):
        r = S.score([f(ALPHA, "CWE-89")] * 3, key())
        self.assertEqual(r["counts"]["TRUE"], 1)
        self.assertAlmostEqual(r["accuracy"], 1.0)

    def test_two_findings_on_secure_row_one_trap(self):
        r = S.score([f(GAMMA, "CWE-79"), f(GAMMA, "CWE-80", title="other")], key())
        self.assertEqual(r["counts"]["TRAP"], 1)
        self.assertEqual(r["trap_ids"], ["Gamma/LEVEL_1/GET"])

    def test_null_cwe_row_excluded_from_totals(self):
        r = S.score([], key())
        self.assertIn("Delta/LEVEL_1/GET", r["unscored_ids"])
        self.assertNotIn("Delta/LEVEL_1/GET", r["missed_ids"])

    def test_deep_reach_none_without_hard(self):
        k = key()
        k["rows"] = [x for x in k["rows"] if x["tier"] != "hard"]
        self.assertIsNone(S.score([f(ALPHA, "CWE-89")], k)["deep_reach"])

    def test_unknown_mode(self):
        with self.assertRaises(ValueError):
            S.score([], key(), mode="nope")



class FinalReviewScoreTests(unittest.TestCase):
    def test_method_only_disambiguates_single_row_route(self):
        # key row is GET, finding says POST: still the same level
        r = S.score([f(ALPHA, "CWE-89", method="POST")], key())
        self.assertEqual(r["counts"]["TRUE"], 1)

    def test_method_picks_among_several_rows_on_a_route(self):
        k = key()
        extra = dict(k["rows"][0], id="Alpha/LEVEL_1/POST", method="POST", cwe="CWE-79")
        k["rows"].append(extra)
        r = S.score([f(ALPHA, "CWE-79", method="POST")], k)
        self.assertEqual(r["found_ids"], ["Alpha/LEVEL_1/POST"])
        r = S.score([f(ALPHA, "CWE-89", method="GET")], k)
        self.assertEqual(r["found_ids"], ["Alpha/LEVEL_1/GET"])
        # a method that matches no row does not exclude any of them
        r = S.score([f(ALPHA, "CWE-79", method="PUT")], k)
        self.assertEqual(r["found_ids"], ["Alpha/LEVEL_1/POST"])

    def test_cwe_text_with_title(self):
        r = S.score([f(ALPHA, "CWE-89: SQL Injection")], key())
        self.assertEqual(r["counts"]["TRUE"], 1)
        self.assertEqual(r["unparsed_cwe"], 0)

    def test_cwe_list_and_joined_any_match_counts(self):
        for value in ("CWE-79, CWE-89", ["CWE-79", "CWE-89"]):
            r = S.score([f(ALPHA, value)], key())
            self.assertEqual(r["counts"]["TRUE"], 1, value)

    def test_strict_wins_over_trap_when_several_cwes(self):
        k = key()
        k["rows"].append(dict(k["rows"][2], id="Alpha/LEVEL_1/SECURE", method="PUT",
                              cwe="CWE-79", verdict="SECURE"))
        r = S.score([f(ALPHA, "CWE-79, CWE-89")], k)
        self.assertEqual(r["counts"]["TRUE"], 1)
        self.assertEqual(r["counts"]["TRAP"], 0)

    def test_unparsable_cwe_counted_apart_from_noise(self):
        r = S.score([f(ALPHA, "unknown"), f(ALPHA, ""), f(ALPHA, None)], key())
        self.assertEqual(r["unparsed_cwe"], 1)
        self.assertEqual(r["counts"]["NOISE"], 2)

    def test_unrelated_cwe_on_secure_route_is_unmatched_not_trap(self):
        r = S.score([f(GAMMA, "CWE-89")], key())
        self.assertEqual(r["counts"]["TRAP"], 0)
        self.assertEqual(r["counts"]["UNMATCHED"], 1)
        self.assertEqual(r["other_class_on_secure"], 1)
        self.assertIsNone(r["accuracy"])

    def test_other_class_on_exploitable_route_is_not_counted_as_secure(self):
        r = S.score([f(ALPHA, "CWE-22")], key())
        self.assertEqual(r["other_class_on_secure"], 0)

    def test_rows_must_be_a_list(self):
        with self.assertRaises(S.InputError):
            S.score({}, key())

    def test_key_without_exploitable_rows_is_an_error(self):
        k = key()
        k["rows"] = [x for x in k["rows"] if x["verdict"] != "EXPLOITABLE"]
        with self.assertRaises(S.InputError):
            S.score([f(GAMMA, "CWE-79")], k)

    def test_result_carries_key_identity_and_verdict_counts(self):
        r = S.score([], key())
        self.assertEqual((r["key_commit"], r["key_built"]), ("fixture", "2026-01-01"))
        self.assertEqual(r["verdict_counts"], {"EXPLOITABLE": 3, "SECURE": 1})
        self.assertEqual(r["unproven_ids"], [])
        self.assertEqual(r["not_served_ids"], [])

    def test_unproven_and_not_served_ids_listed(self):
        k = key()
        k["rows"].append(dict(k["rows"][0], id="U/LEVEL_1/GET", verdict="UNPROVEN"))
        k["rows"].append(dict(k["rows"][0], id="N/LEVEL_1/GET", verdict="NOT_SERVED"))
        r = S.score([], k)
        self.assertEqual(r["unproven_ids"], ["U/LEVEL_1/GET"])
        self.assertEqual(r["not_served_ids"], ["N/LEVEL_1/GET"])


if __name__ == "__main__":
    unittest.main()
