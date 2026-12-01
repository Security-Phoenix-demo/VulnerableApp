import unittest
from pathlib import Path

from vulnapp_score.extract import extract_candidates
from vulnapp_score.keymap import (
    FAMILIES,
    cwe_for,
    family_for,
    tier_for,
    weight_for,
)

REPO_ROOT = Path(__file__).resolve().parent.parents[1]


class CweTests(unittest.TestCase):
    def test_type_cwes(self) -> None:
        cases = {
            "ERROR_BASED_SQL_INJECTION": "CWE-89",
            "BLIND_SQL_INJECTION": "CWE-89",
            "UNION_BASED_SQL_INJECTION": "CWE-89",
            "COMMAND_INJECTION": "CWE-78",
            "REFLECTED_XSS": "CWE-79",
            "PERSISTENT_XSS": "CWE-79",
            "PATH_TRAVERSAL": "CWE-22",
            "UNRESTRICTED_FILE_UPLOAD": "CWE-434",
            "SIMPLE_SSRF": "CWE-918",
            "XXE": "CWE-611",
            "OPEN_REDIRECT_3XX_STATUS_CODE": "CWE-601",
        }
        for t, cwe in cases.items():
            self.assertEqual(cwe_for([t], "X", "LEVEL_1"), cwe, t)

    def test_rfi_override(self) -> None:
        self.assertEqual(cwe_for([], "RemoteFileInclusion", "LEVEL_1"), "CWE-98")

    def test_upload_override_beats_extra_types(self) -> None:
        self.assertEqual(
            cwe_for(
                ["REFLECTED_XSS", "UNRESTRICTED_FILE_UPLOAD"],
                "UnrestrictedFileUpload",
                "LEVEL_1",
            ),
            "CWE-434",
        )

    def test_jwt_levels(self) -> None:
        t = ["SERVER_SIDE_VULNERABLE_JWT"]
        got = [cwe_for(t, "JWTVulnerability", f"LEVEL_{i}") for i in range(1, 11)]
        # From JWTVulnerability.java, not the README: L5's null-byte validator cannot
        # actually be bypassed, so it keeps no CWE.
        self.assertEqual(got, ["CWE-598", "CWE-1004", "CWE-614", "CWE-326", None,
                               "CWE-347", "CWE-347", "CWE-347", "CWE-347", "CWE-347"])

    def test_crossrepo_deserialization(self) -> None:
        def f(lv: str) -> "str | None":
            return cwe_for(["REFLECTED_XSS"], "CrossRepoDeserialization", lv)

        self.assertEqual((f("LEVEL_1"), f("LEVEL_2")), ("CWE-502", "CWE-502"))
        self.assertEqual(cwe_for(["XXE"], "CrossRepoDeserialization", "LEVEL_3"), "CWE-611")
        self.assertIsNone(f("LEVEL_4"))

    def test_secure_rows_get_family_default(self) -> None:
        cases = [
            ("UnionBasedSQLInjectionVulnerability", "LEVEL_5", "CWE-89"),
            ("CommandInjection", "LEVEL_6", "CWE-78"),
            ("PersistentXSSInHTMLTagVulnerability", "LEVEL_7", "CWE-79"),
            ("XXEVulnerability", "LEVEL_4", "CWE-611"),
            ("Http3xxStatusCodeBasedInjection", "LEVEL_8", "CWE-601"),
        ]
        for c, lv, cwe in cases:
            self.assertEqual(cwe_for([], c, lv), cwe, c)
        self.assertIsNone(cwe_for([], "JWTVulnerability", "LEVEL_5"))
        self.assertIsNone(cwe_for([], "CrossRepoDeserialization", "LEVEL_4"))

    def test_typed_rows_keep_annotation_cwe(self) -> None:
        self.assertEqual(
            cwe_for(["UNION_BASED_SQL_INJECTION"], "UnionBasedSQLInjectionVulnerability", "LEVEL_1"),
            "CWE-89",
        )
        self.assertEqual(cwe_for(["PATH_TRAVERSAL"], "PathTraversal", "LEVEL_1"), "CWE-22")

    def test_typed_but_unmapped_stays_none(self) -> None:
        self.assertIsNone(cwe_for(["DENIAL_OF_SERVICE"], "CommandInjection", "LEVEL_1"))

    def test_real_repo_cwe_coverage(self) -> None:
        rows = extract_candidates(REPO_ROOT)
        for r in rows:
            fam = family_for(r["types"], r["controller"])
            if fam in ("jwt", "deserialization"):
                continue
            self.assertIsNotNone(
                cwe_for(r["types"], r["controller"], r["level"]),
                (r["controller"], r["level"]),
            )

    def test_unknown_returns_none(self) -> None:
        self.assertIsNone(cwe_for([], "Nope", "LEVEL_1"))


class FamilyTests(unittest.TestCase):
    def test_controller_overrides(self) -> None:
        cases = {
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
        for c, fam in cases.items():
            self.assertEqual(family_for(["REFLECTED_XSS"], c), fam, c)
            self.assertIn(fam, FAMILIES)

    def test_type_fallback(self) -> None:
        self.assertEqual(family_for(["PERSISTENT_XSS"], "Unknown"), "xss-persistent")
        self.assertEqual(family_for(["SIMPLE_SSRF"], "Unknown"), "ssrf")

    def test_unknown_raises(self) -> None:
        with self.assertRaises(KeyError):
            family_for([], "Unknown")

    def test_every_real_controller_has_family(self) -> None:
        rows = extract_candidates(REPO_ROOT)
        self.assertTrue(rows)
        for r in rows:
            self.assertIn(family_for(r["types"], r["controller"]), FAMILIES, r["controller"])


class TierTests(unittest.TestCase):
    def test_tiers_and_weights(self) -> None:
        self.assertEqual(tier_for("LEVEL_1"), "easy")
        self.assertEqual(tier_for("LEVEL_2"), "easy")
        self.assertEqual(tier_for("LEVEL_3"), "medium")
        self.assertEqual(tier_for("LEVEL_4"), "medium")
        self.assertEqual(tier_for("LEVEL_10"), "hard")
        self.assertEqual(tier_for("LEVEL_5"), "hard")
        self.assertEqual(tier_for("LEVEL_11"), "hard")
        self.assertEqual([weight_for(t) for t in ("easy", "medium", "hard")], [1, 2, 3])


if __name__ == "__main__":
    unittest.main()
