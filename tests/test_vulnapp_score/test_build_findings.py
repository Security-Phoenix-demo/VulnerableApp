"""build_rows / CLI over a small synthetic Purple export."""
import copy
import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from vulnapp_score.build_findings import ExportMismatch, build_rows, main

FIXTURE = Path(__file__).parent / "fixtures" / "export_small.json"
A = "aaaa1111"


class BuildRowsTests(unittest.TestCase):
    def setUp(self) -> None:
        self.export = json.loads(FIXTURE.read_text())
        self.rows = build_rows(self.export, A)

    def find(self, endpoint: str, method: str) -> dict:
        hits = [r for r in self.rows if r["endpoint"] == endpoint and r["method"] == method]
        self.assertEqual(len(hits), 1, hits)
        return hits[0]

    def test_rows_carry_family_cwe_and_title(self) -> None:
        r = self.find("/VulnerableApp/SQLInjection/LEVEL_1", "GET")
        self.assertEqual(r["cwe"], "CWE-89")
        self.assertEqual(r["title"], "SQL Injection")

    def test_full_url_becomes_path(self) -> None:
        for r in self.rows:
            self.assertNotIn("127.0.0.1", r["endpoint"])
        self.find("/VulnerableApp/SQLInjection/LEVEL_1", "GET")

    def test_joined_endpoint_kept_as_written(self) -> None:
        r = self.find("/VulnerableApp/XSS/LEVEL_1, /VulnerableApp/XSS/LEVEL_2", "POST")
        self.assertEqual(r["cwe"], "CWE-79")

    def test_family_endpoint_has_empty_method(self) -> None:
        r = self.find("/VulnerableApp/SQLInjection/LEVEL_2", "")
        self.assertEqual(r["title"], "SQL Injection")

    def test_duplicates_collapse(self) -> None:
        hits = [r for r in self.rows
                if r["endpoint"] == "/VulnerableApp/SQLInjection/LEVEL_1" and r["method"] == "GET"]
        self.assertEqual(len(hits), 1)
        self.assertEqual(len(self.rows), len({json.dumps(r, sort_keys=True) for r in self.rows}))

    def test_missing_family_gives_none_cwe_empty_title(self) -> None:
        r = self.find("/VulnerableApp/Orphan/LEVEL_1", "GET")
        self.assertIsNone(r["cwe"])
        self.assertEqual(r["title"], "")

    def test_output_is_stable(self) -> None:
        self.assertEqual(self.rows, build_rows(copy.deepcopy(self.export), A))

    def test_zero_findings_gives_only_family_rows(self) -> None:
        self.export["targets"][0]["findings"] = []
        rows = build_rows(self.export, A)
        self.assertTrue(rows)
        self.assertTrue(all(r["method"] == "" for r in rows))

    def test_zero_findings_zero_families(self) -> None:
        self.assertEqual(build_rows(self.export, "bbbb2222"), [])

    def test_wrong_scan_is_refused(self) -> None:
        with self.assertRaises(ExportMismatch):
            build_rows(self.export, "zzzz")

    def test_mismatch_is_value_error(self) -> None:
        self.assertTrue(issubclass(ExportMismatch, ValueError))

    def test_ambiguous_prefix_raises(self) -> None:
        self.export["targets"][1]["scan"]["assessmentId"] = "aaaa1111-ffff-0000-0000-000000000002"
        with self.assertRaises(ExportMismatch) as cm:
            build_rows(self.export, "aaaa1111")
        self.assertIn("ambiguous", str(cm.exception))
        self.assertIn("aaaa1111-0000", str(cm.exception))
        self.assertIn("aaaa1111-ffff", str(cm.exception))

    def single_target(self) -> dict:
        self.export["targets"] = self.export["targets"][:1]
        return self.export

    def test_empty_prefix_refused_even_with_one_target(self) -> None:
        with self.assertRaises(ExportMismatch) as cm:
            build_rows(self.single_target(), "")
        self.assertIn("6", str(cm.exception))

    def test_whitespace_prefix_refused(self) -> None:
        with self.assertRaises(ExportMismatch):
            build_rows(self.single_target(), "   ")

    def test_short_prefix_refused_though_it_matches(self) -> None:
        with self.assertRaises(ExportMismatch) as cm:
            build_rows(self.single_target(), "aaaa1")
        self.assertIn("'aaaa1'", str(cm.exception))

    def test_six_char_prefix_accepted(self) -> None:
        self.assertTrue(build_rows(self.single_target(), "aaaa11"))

    def test_padded_prefix_is_stripped(self) -> None:
        self.assertTrue(build_rows(self.single_target(), "  aaaa1111\n"))


class FinalReviewBuildRowsTests(unittest.TestCase):
    def setUp(self) -> None:
        self.export = json.loads(FIXTURE.read_text())

    def test_no_matching_target_message(self) -> None:
        with self.assertRaises(ExportMismatch) as cm:
            build_rows(self.export, "cccc3333")
        self.assertIn("no target with assessmentId starting 'cccc3333'", str(cm.exception))

    def test_families_without_id_do_not_collide_and_findings_do_not_inherit(self) -> None:
        t = self.export["targets"][0]
        t["report"]["families"] = [
            {"cwe": "CWE-89", "weakness": "SQL Injection", "endpoints": ["/a/LEVEL_1"]},
            {"cwe": "CWE-79", "weakness": "XSS", "endpoints": ["/b/LEVEL_1"]}]
        t["findings"] = [{"endpoint": "/c/LEVEL_1", "method": "GET"}]  # no familyId
        rows = {r["endpoint"]: r for r in build_rows(self.export, A)}
        self.assertEqual(rows["/a/LEVEL_1"]["cwe"], "CWE-89")
        self.assertEqual(rows["/b/LEVEL_1"]["cwe"], "CWE-79")
        self.assertIsNone(rows["/c/LEVEL_1"]["cwe"])
        self.assertEqual(rows["/c/LEVEL_1"]["title"], "")

    def test_string_endpoints_are_ignored_not_iterated(self) -> None:
        t = self.export["targets"][0]
        t["report"]["families"] = [{"familyId": "f1", "cwe": "CWE-89", "weakness": "S",
                                    "endpoints": "/VulnerableApp/X/LEVEL_1"}]
        t["findings"] = []
        self.assertEqual(build_rows(self.export, A), [])

    def test_select_target_requires_scan_on_cumulative_export(self) -> None:
        from vulnapp_score.build_findings import select_target
        with self.assertRaises(ExportMismatch):
            select_target(self.export)
        self.assertEqual(select_target(self.export, "bbbb2222")["scan"]["assessmentId"][:8], "bbbb2222")
        self.export["targets"] = self.export["targets"][:1]
        self.assertEqual(select_target(self.export)["scan"]["assessmentId"][:8], "aaaa1111")


class CliTests(unittest.TestCase):
    def run_cli(self, *args: str) -> tuple:
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = main(list(args))
        return code, out.getvalue(), err.getvalue()

    def test_success_writes_rows(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            dst = Path(d) / "rows.json"
            code, out, _ = self.run_cli(str(FIXTURE), A, str(dst))
            rows = json.loads(dst.read_text())
        self.assertEqual(code, 0)
        self.assertEqual(out.strip(), f"rows={len(rows)} scan=aaaa1111-0000-0000-0000-000000000001")

    def test_wrong_scan_writes_no_file(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            dst = Path(d) / "rows.json"
            code, _, err = self.run_cli(str(FIXTURE), "zzzz", str(dst))
            self.assertFalse(dst.exists())
        self.assertEqual(code, 1)
        self.assertTrue(err.strip())

    def test_bad_prefixes_exit_1_without_file(self) -> None:
        for bad in ("", "   ", "aaaa1"):
            with self.subTest(prefix=bad), tempfile.TemporaryDirectory() as d:
                dst = Path(d) / "rows.json"
                code, _, err = self.run_cli(str(FIXTURE), bad, str(dst))
                self.assertFalse(dst.exists())
                self.assertEqual(code, 1)
                self.assertTrue(err.strip())

    def test_padded_prefix_accepted_by_cli(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            dst = Path(d) / "rows.json"
            code, _, _ = self.run_cli(str(FIXTURE), " aaaa1111 ", str(dst))
            self.assertEqual(code, 0)
            self.assertTrue(dst.exists())

    def test_write_failure_exits_1_and_leaves_no_temp_file(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            dst = Path(d) / "missing-dir" / "rows.json"
            code, _, _ = self.run_cli(str(FIXTURE), A, str(dst))
            self.assertEqual(code, 1)
            code, _, _ = self.run_cli(str(FIXTURE), A, d)  # a directory, not a file
            self.assertEqual(code, 1)
            self.assertEqual([p.name for p in Path(d).iterdir()], [])

    def test_unreadable_file_exits_1(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            dst = Path(d) / "rows.json"
            code, _, _ = self.run_cli(str(Path(d) / "nope.json"), A, str(dst))
            self.assertFalse(dst.exists())
        self.assertEqual(code, 1)

    def test_invalid_json_exits_1(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            bad = Path(d) / "bad.json"
            bad.write_text("{not json")
            dst = Path(d) / "rows.json"
            code, _, _ = self.run_cli(str(bad), A, str(dst))
            self.assertFalse(dst.exists())
        self.assertEqual(code, 1)


if __name__ == "__main__":
    unittest.main()
