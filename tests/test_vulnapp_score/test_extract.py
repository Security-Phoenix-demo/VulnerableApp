import tempfile
import unittest
from pathlib import Path

from vulnapp_score.extract import ExtractError, extract_candidates

HERE = Path(__file__).resolve().parent
FIXTURES = HERE / "fixtures" / "java"
REPO_ROOT = HERE.parents[1]


class ExtractFixtureTests(unittest.TestCase):
    def setUp(self) -> None:
        self.rows = extract_candidates(FIXTURES)
        self.by_key = {(r["controller"], r["level"], r["method"]): r for r in self.rows}

    def test_alpha_level_2_is_post_secure(self) -> None:
        r = self.by_key[("Alpha", "LEVEL_2", "POST")]
        self.assertEqual((r["method"], r["labelled"]), ("POST", "SECURE"))

    def test_alpha_level_1_defaults(self) -> None:
        r = self.by_key[("Alpha", "LEVEL_1", "GET")]
        self.assertEqual((r["method"], r["labelled"]), ("GET", "UNSECURE"))

    def test_attack_vector_types(self) -> None:
        self.assertEqual(
            sorted(self.by_key[("Alpha", "LEVEL_1", "GET")]["types"]),
            ["BLIND_SQL_INJECTION", "SQL_INJECTION"],
        )
        self.assertEqual(self.by_key[("Alpha", "LEVEL_2", "POST")]["types"], [])

    def test_commented_mappings_ignored(self) -> None:
        levels = {r["level"] for r in self.rows if r["controller"] == "Alpha"}
        self.assertEqual(levels, {"LEVEL_1", "LEVEL_2"})

    def test_constant_controller_resolves(self) -> None:
        self.assertIn(("BetaPath", "LEVEL_3", "GET"), self.by_key)
        self.assertEqual(self.by_key[("BetaPath", "LEVEL_3", "GET")]["types"], ["XSS_REFLECTED"])

    def test_commented_controller_yields_nothing(self) -> None:
        self.assertFalse([r for r in self.rows if r["file"].endswith("Gamma.java")])
        self.assertNotIn("Gamma", {r["controller"] for r in self.rows})

    def test_same_level_get_and_post_both_returned(self) -> None:
        self.assertIn(("Delta", "LEVEL_1", "GET"), self.by_key)
        self.assertIn(("Delta", "LEVEL_1", "POST"), self.by_key)

    def test_keys(self) -> None:
        self.assertEqual(
            set(self.rows[0]),
            {"controller", "level", "method", "labelled", "types", "file"},
        )


class ExtractErrorTests(unittest.TestCase):
    def _run(self, annotation: str) -> None:
        with tempfile.TemporaryDirectory() as d:
            pkg = Path(d) / "src/main/java/org/sasanlabs/service/vulnerability/x"
            pkg.mkdir(parents=True)
            (pkg / "X.java").write_text(
                annotation + "\npublic class X {\n"
                "@VulnerableAppRequestMapping(value = LevelConstants.LEVEL_1)\n"
                "void a() {}\n}\n"
            )
            extract_candidates(Path(d))

    def test_external_constant_raises(self) -> None:
        with self.assertRaises(ExtractError) as cm:
            self._run("@VulnerableAppRestController(value = Other.PATH)")
        self.assertIn("X.java", str(cm.exception))
        self.assertIn("Other.PATH", str(cm.exception))

    def test_commented_annotation_is_silent(self) -> None:
        self._run("// @VulnerableAppRestController(value = Other.PATH)")


class ExtractRealRepoTests(unittest.TestCase):
    def test_real_repo(self) -> None:
        rows = extract_candidates(REPO_ROOT)
        controllers = [r["controller"] for r in rows]
        self.assertNotIn("MetaTagBasedInjection", controllers)
        self.assertFalse([r for r in rows if r["file"].endswith("MetaTagBasedInjection.java")])
        self.assertGreater(controllers.count("UnionBasedSQLInjectionVulnerability"), 5)
        self.assertGreaterEqual(len(rows), 100)
        self.assertGreaterEqual(len(set(controllers)), 20)
        for r in rows:
            self.assertRegex(r["level"], r"^LEVEL_\d+$")
            self.assertIn(r["method"], {"GET", "POST"})


if __name__ == "__main__":
    unittest.main()
