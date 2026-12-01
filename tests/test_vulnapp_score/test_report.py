"""performance_block, render_markdown and the score CLI on synthetic data."""
import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from vulnapp_score.__main__ import main
from vulnapp_score.report import performance_block, render_markdown

FIX = Path(__file__).parent / "fixtures"


def export_with(started: str, finished: str) -> dict:
    return {"targets": [{"scan": {"assessmentId": "aaaa1111-x", "startedAt": started,
                                  "finishedAt": finished}}]}


def result(mode: str = "strict", **over: object) -> dict:
    base = {
        "mode": mode, "comprehensiveness": 0.25, "accuracy": 0.5, "overall": 1 / 3,
        "counts": {"TRUE": 1, "WRONG_CLASS": 1, "TRAP": 0, "UNMATCHED": 2, "NOISE": 3},
        "found_ids": ["A"], "missed_ids": ["B"], "wrong_class_ids": ["W"],
        "trap_ids": ["Gamma/LEVEL_1/GET"], "unmatched": [],
        "per_family": {"sqli-error": {"found": 1, "total": 2, "weight_found": 1, "weight_total": 4}},
        "per_tier": {"hard": {"found": 0, "total": 1, "weight_found": 0, "weight_total": 3}},
        "deep_reach": 0.125, "unscored_ids": [],
    }
    base.update(over)
    return base


EMPTY_PERF = performance_block(None)


class PerformanceTests(unittest.TestCase):
    def test_minutes_three_digits(self) -> None:
        p = performance_block(export_with("2026-11-30T10:00:00.000Z", "2026-11-30T10:42:30.000Z"))
        self.assertEqual(p["minutes"], 42.5)
        self.assertEqual(p["started"], "2026-11-30T10:00:00.000Z")
        self.assertEqual(p["finished"], "2026-11-30T10:42:30.000Z")

    def test_minutes_nine_fractional_digits(self) -> None:
        p = performance_block(export_with("2026-11-30T10:00:00.123456789Z",
                                          "2026-11-30T11:30:00.123456789Z"))
        self.assertEqual(p["minutes"], 90.0)

    def test_minutes_six_digits_and_no_fraction(self) -> None:
        p = performance_block(export_with("2026-11-30T10:00:00.000001Z", "2026-11-30T10:03:00Z"))
        self.assertEqual(p["minutes"], 3.0)

    def test_no_inputs_all_none(self) -> None:
        self.assertEqual(set(EMPTY_PERF.values()), {None})
        self.assertEqual(len(EMPTY_PERF), 10)

    def test_unparseable_time_gives_none_minutes(self) -> None:
        p = performance_block(export_with("garbage", "2026-11-30T10:00:00Z"))
        self.assertIsNone(p["minutes"])

    def test_ledger_and_cache_share(self) -> None:
        led = {"calls": 10, "input_tokens": 1000, "output_tokens": 50,
               "cache_read_tokens": 250, "cost_usd": 1.5}
        p = performance_block(None, led)
        self.assertEqual(p["calls"], 10)
        self.assertEqual(p["cache_read_share"], 0.25)
        self.assertEqual(p["cost_usd"], 1.5)

    def test_zero_or_missing_input_tokens_no_share(self) -> None:
        self.assertIsNone(performance_block(None, {"input_tokens": 0, "cache_read_tokens": 5})["cache_read_share"])
        self.assertIsNone(performance_block(None, {"cache_read_tokens": 5})["cache_read_share"])

    def test_partial_ledger_leaves_rest_none(self) -> None:
        p = performance_block(None, {"calls": 3})
        self.assertEqual(p["calls"], 3)
        self.assertIsNone(p["output_tokens"])


class MarkdownTests(unittest.TestCase):
    def setUp(self) -> None:
        self.md = render_markdown(result("strict"), result("lenient", comprehensiveness=0.5,
                                  accuracy=0.75, overall=0.6, deep_reach=0.25), EMPTY_PERF, "aaaa1111")

    def test_private_notice_first_content_line(self) -> None:
        lines = [ln for ln in self.md.splitlines() if ln.strip()]
        self.assertEqual(lines[0], "Private: this report names answer-key entries; keep it out of public repositories.")

    def test_heading_names_scan(self) -> None:
        self.assertIn("# Purple Deep score: aaaa1111", self.md)

    def test_headline_numbers_both_modes(self) -> None:
        for s in ("25.0%", "50.0%", "33.3%", "12.5%", "75.0%", "60.0%"):
            self.assertIn(s, self.md)

    def test_counts_present(self) -> None:
        for name in ("TRUE", "WRONG_CLASS", "TRAP", "UNMATCHED", "NOISE"):
            self.assertIn(name, self.md)

    def test_family_and_tier_tables(self) -> None:
        self.assertIn("| sqli-error | 1 / 2 | 1 / 4 |", self.md)
        self.assertIn("| hard | 0 / 1 | 0 / 3 |", self.md)

    def test_lists_present(self) -> None:
        self.assertIn("Gamma/LEVEL_1/GET", self.md)
        self.assertIn("W", self.md)

    def test_never_prints_none(self) -> None:
        self.assertNotIn("None", self.md)
        self.assertIn("n/a", self.md)

    def test_accuracy_none_text(self) -> None:
        md = render_markdown(result(accuracy=None, overall=0.0, deep_reach=None), result("lenient"),
                             EMPTY_PERF, "x")
        self.assertIn("n/a (no findings on the key's routes)", md)
        self.assertNotIn("None", md)

    def test_long_missed_list_truncated(self) -> None:
        ids = [f"M{i:03d}" for i in range(55)]
        md = render_markdown(result(missed_ids=ids), result("lenient"), EMPTY_PERF, "x")
        self.assertIn("M039", md)
        self.assertNotIn("M040", md)
        self.assertIn("55", md)

    def test_performance_values_render(self) -> None:
        perf = performance_block(export_with("2026-11-30T10:00:00Z", "2026-11-30T10:10:00Z"),
                                 {"calls": 7, "input_tokens": 100, "cache_read_tokens": 50})
        md = render_markdown(result(), result("lenient"), perf, "x")
        self.assertIn("10.0", md)
        self.assertIn("50.0%", md)


class CliTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)
        self.rows = self.dir / "rows.json"
        self.rows.write_text(json.dumps([
            {"endpoint": "/VulnerableApp/Alpha/LEVEL_1", "cwe": "CWE-89", "method": "GET", "title": "SQLi"}]))
        self.out = self.dir / "out"

    def run_cli(self, *args: str) -> tuple:
        o, e = io.StringIO(), io.StringIO()
        with redirect_stdout(o), redirect_stderr(e):
            code = main(list(args))
        return code, o.getvalue(), e.getvalue()

    def base(self) -> list:
        return ["score", str(self.rows), "--key", str(FIX / "key_small.json"), "--out-dir", str(self.out)]

    def test_writes_three_files_and_two_headlines(self) -> None:
        code, out, _ = self.run_cli(*self.base(), "--export", str(FIX / "export_small.json"),
                                    "--scan", "aaaa1111")
        self.assertEqual(code, 0)
        self.assertEqual(sorted(p.name for p in self.out.iterdir()),
                         ["aaaa1111.lenient.json", "aaaa1111.md", "aaaa1111.strict.json"])
        lines = out.strip().splitlines()
        self.assertEqual(len(lines), 2)
        self.assertTrue(lines[0].startswith("strict: comprehensiveness="))
        self.assertTrue(lines[1].startswith("lenient: comprehensiveness="))
        self.assertIn("accuracy=100.0%", lines[0])
        self.assertEqual(json.loads((self.out / "aaaa1111.strict.json").read_text())["mode"], "strict")

    def test_label_flag_names_files(self) -> None:
        code, _, _ = self.run_cli(*self.base(), "--label", "mine")
        self.assertEqual(code, 0)
        self.assertTrue((self.out / "mine.md").exists())

    def test_accuracy_na_in_headline(self) -> None:
        self.rows.write_text("[]")
        code, out, _ = self.run_cli(*self.base(), "--label", "z")
        self.assertEqual(code, 0)
        self.assertIn("accuracy=n/a", out)

    def test_no_label_no_export_exits_2(self) -> None:
        code, _, err = self.run_cli(*self.base())
        self.assertEqual(code, 2)
        self.assertIn("label", err)
        self.assertFalse(self.out.exists())

    def test_missing_key_exits_1(self) -> None:
        args = ["score", str(self.rows), "--key", str(self.dir / "nope.json"),
                "--out-dir", str(self.out), "--label", "z"]
        code, _, err = self.run_cli(*args)
        self.assertEqual(code, 1)
        self.assertEqual(len(err.strip().splitlines()), 1)
        self.assertFalse(self.out.exists())

    def test_ledger_flows_into_report(self) -> None:
        led = self.dir / "led.json"
        led.write_text(json.dumps({"calls": 42}))
        self.run_cli(*self.base(), "--label", "z", "--ledger", str(led))
        self.assertIn("42", (self.out / "z.md").read_text())

    def test_bad_labels_exit_2_and_create_nothing(self) -> None:
        before = sorted(p.name for p in self.dir.iterdir())
        for bad in ("../x", "/tmp/x", "a/b", "a\\b", "..", ".", "", "a" * 65, "ab\n"):
            code, _, err = self.run_cli(*self.base(), "--label", bad)
            self.assertEqual(code, 2, repr(bad))
            self.assertEqual(len(err.strip().splitlines()), 1, repr(bad))
            self.assertFalse(self.out.exists(), repr(bad))
            self.assertEqual(sorted(p.name for p in self.dir.iterdir()), before, repr(bad))
        self.assertFalse(Path("/tmp/x.strict.json").exists())

    def test_bad_export_derived_label_exits_2(self) -> None:
        exp = self.dir / "exp.json"
        exp.write_text(json.dumps({"targets": [{"scan": {"assessmentId": "../abc12345"}}]}))
        before = sorted(p.name for p in self.dir.iterdir())
        code, _, err = self.run_cli(*self.base(), "--export", str(exp))
        self.assertEqual(code, 2)
        self.assertEqual(len(err.strip().splitlines()), 1)
        self.assertFalse(self.out.exists())
        self.assertEqual(sorted(p.name for p in self.dir.iterdir()), before)

    def test_valid_labels_work(self) -> None:
        for label in ("a" * 64, "a.b_c-1"):
            code, _, _ = self.run_cli(*self.base(), "--label", label)
            self.assertEqual(code, 0, label)
            self.assertTrue((self.out / f"{label}.md").exists())

    def test_existing_output_refused_then_forced(self) -> None:
        self.run_cli(*self.base(), "--label", "z")
        target = self.out / "z.md"
        target.write_text("old")
        code, _, err = self.run_cli(*self.base(), "--label", "z")
        self.assertEqual(code, 1)
        self.assertEqual(len(err.strip().splitlines()), 1)
        self.assertIn("--force", err)
        self.assertEqual(target.read_text(), "old")
        code, _, _ = self.run_cli(*self.base(), "--label", "z", "--force")
        self.assertEqual(code, 0)
        self.assertNotEqual(target.read_text(), "old")

    def test_failure_on_second_replace_leaves_nothing(self) -> None:
        import os as real_os
        calls = []
        real = real_os.replace

        def flaky(src, dst):  # type: ignore[no-untyped-def]
            calls.append(dst)
            if len(calls) == 2:
                raise OSError("boom")
            return real(src, dst)

        from unittest import mock
        with mock.patch("vulnapp_score.__main__.os.replace", flaky):
            code, _, err = self.run_cli(*self.base(), "--label", "z")
        self.assertEqual(code, 1)
        self.assertEqual(len(calls), 2)
        self.assertEqual(list(self.out.iterdir()) if self.out.exists() else [], [])



def two_scan_export() -> dict:
    return {"targets": [
        {"scan": {"assessmentId": "aaaa1111-x", "startedAt": "2026-11-30T10:00:00Z",
                  "finishedAt": "2026-11-30T10:10:00Z"}},
        {"scan": {"assessmentId": "bbbb2222-y", "startedAt": "2026-11-30T12:00:00Z",
                  "finishedAt": "2026-11-30T13:00:00Z", "agentMinutes": 55}}]}


class ScanSelectionTests(unittest.TestCase):
    def test_performance_uses_the_selected_scan(self) -> None:
        p = performance_block(two_scan_export(), None, "bbbb2222")
        self.assertEqual(p["minutes"], 60.0)
        self.assertEqual(p["assessment_id"], "bbbb2222-y")
        self.assertEqual(p["started"], "2026-11-30T12:00:00Z")
        self.assertEqual(p["agent_minutes"], 55)

    def test_cumulative_export_without_scan_is_refused(self) -> None:
        with self.assertRaises(ValueError):
            performance_block(two_scan_export())

    def test_agent_minutes_n_a_when_absent(self) -> None:
        self.assertIsNone(performance_block(two_scan_export(), None, "aaaa1111")["agent_minutes"])
        md = render_markdown(result(), result("lenient"),
                             performance_block(two_scan_export(), None, "aaaa1111"), "x")
        self.assertIn("| Agent minutes | n/a |", md)

    def test_negative_minutes_is_none(self) -> None:
        p = performance_block(export_with("2026-11-30T11:00:00Z", "2026-11-30T10:00:00Z"))
        self.assertIsNone(p["minutes"])

    def test_fraction_digits_normalised_for_old_pythons(self) -> None:
        for frac in (".1", ".12", ".1234", ".12345", ".1234567"):
            p = performance_block(export_with(f"2026-11-30T10:00:00{frac}Z",
                                              f"2026-11-30T10:01:00{frac}Z"))
            self.assertEqual(p["minutes"], 1.0, frac)


class ScanCliTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)
        self.rows = self.dir / "rows.json"
        self.rows.write_text("[]")
        self.export = self.dir / "exp.json"
        self.export.write_text(json.dumps(two_scan_export()))
        self.out = self.dir / "out"

    def run_cli(self, *extra: str) -> tuple:
        args = ["score", str(self.rows), "--key", str(FIX / "key_small.json"),
                "--out-dir", str(self.out), "--export", str(self.export), *extra]
        o, e = io.StringIO(), io.StringIO()
        with redirect_stdout(o), redirect_stderr(e):
            code = main(args)
        return code, o.getvalue(), e.getvalue()

    def test_two_targets_without_scan_refused(self) -> None:
        code, _, err = self.run_cli()
        self.assertEqual(code, 1)
        self.assertIn("--scan", err)
        self.assertFalse(self.out.exists())

    def test_scan_selects_target_for_label_and_report(self) -> None:
        code, _, _ = self.run_cli("--scan", "bbbb2222")
        self.assertEqual(code, 0)
        self.assertTrue((self.out / "bbbb2222.md").exists())
        md = (self.out / "bbbb2222.md").read_text()
        self.assertIn("# Purple Deep score: bbbb2222", md)
        self.assertIn("2026-11-30T12:00:00Z", md)
        self.assertIn("60.0", md)
        self.assertNotIn("10:10:00", md)

    def test_unknown_or_short_scan_refused(self) -> None:
        for bad in ("zzzzzz", "bbbb"):
            code, _, _ = self.run_cli("--scan", bad)
            self.assertEqual(code, 1, bad)
        self.assertFalse(self.out.exists())

    def test_scan_without_export_is_error(self) -> None:
        o, e = io.StringIO(), io.StringIO()
        with redirect_stdout(o), redirect_stderr(e):
            code = main(["score", str(self.rows), "--key", str(FIX / "key_small.json"),
                         "--out-dir", str(self.out), "--label", "z", "--scan", "aaaa1111"])
        self.assertEqual(code, 2)

    def test_rows_object_is_exit_2(self) -> None:
        self.rows.write_text("{}")
        code, _, err = self.run_cli("--scan", "aaaa1111")
        self.assertEqual(code, 2)
        self.assertFalse(self.out.exists())

    def test_key_without_exploitable_rows_is_exit_2(self) -> None:
        key = json.loads((FIX / "key_small.json").read_text())
        key["rows"] = [r for r in key["rows"] if r["verdict"] != "EXPLOITABLE"]
        kp = self.dir / "k.json"
        kp.write_text(json.dumps(key))
        o, e = io.StringIO(), io.StringIO()
        with redirect_stdout(o), redirect_stderr(e):
            code = main(["score", str(self.rows), "--key", str(kp), "--out-dir", str(self.out),
                         "--label", "z"])
        self.assertEqual(code, 2)
        self.assertFalse(self.out.exists())

    def test_headline_shows_key_commit_and_excluded_rows(self) -> None:
        code, out, _ = self.run_cli("--scan", "aaaa1111")
        self.assertEqual(code, 0)
        for line in out.strip().splitlines():
            self.assertIn("key=fixture", line)
            self.assertIn("excluded_rows=1", line)  # Delta: exploitable without a CWE


class DisclosureTests(unittest.TestCase):
    def setUp(self) -> None:
        self.s = result(key_commit="abc1234", key_built="2026-11-30",
                        verdict_counts={"EXPLOITABLE": 5, "SECURE": 2, "UNPROVEN": 1, "NOT_SERVED": 1},
                        unproven_ids=["U/LEVEL_1/GET"], not_served_ids=["N/LEVEL_1/GET"],
                        unscored_ids=["X/LEVEL_1/GET"], unparsed_cwe=2, other_class_on_secure=3,
                        unmatched=[{"endpoint": "/a|b", "cwe": "CWE-22", "method": "GET",
                                    "title": "line\nbreak"}])
        self.md = render_markdown(self.s, result("lenient"), EMPTY_PERF, "x")

    def test_weights_and_headline_policy(self) -> None:
        self.assertIn("easy 1, medium 2, hard 3", self.md)
        self.assertIn("weight-based", self.md)
        self.assertIn("Strict is the headline", self.md)

    def test_key_identity_and_verdict_counts(self) -> None:
        self.assertIn("abc1234", self.md)
        self.assertIn("2026-11-30", self.md)
        self.assertIn("EXPLOITABLE 5", self.md)
        self.assertIn("UNPROVEN 1", self.md)
        self.assertIn("NOT_SERVED 1", self.md)

    def test_excluded_lists_and_noise_disclosed(self) -> None:
        for text in ("U/LEVEL_1/GET", "N/LEVEL_1/GET", "X/LEVEL_1/GET", "unscored_ids",
                     "Noise not penalised: 3", "Unreadable CWE (counted apart, not penalised): 2",
                     "SECURE levels (unmatched, not a trap): 3", "Unmatched, not penalised (1)"):
            self.assertIn(text, self.md)
        self.assertIn("Rows excluded from scoring: 3", self.md)

    def test_unmatched_entries_are_escaped(self) -> None:
        self.assertIn("/a\\|b", self.md)
        self.assertNotIn("line\nbreak", self.md)

    def test_raw_unparsed_times_never_printed(self) -> None:
        perf = performance_block(export_with("evil | text\n# heading", "also bad"))
        md = render_markdown(result(), result("lenient"), perf, "x")
        self.assertNotIn("evil", md)
        self.assertIn("| Started | n/a |", md)



class HelpTests(unittest.TestCase):
    def help_text(self, *args: str) -> str:
        o = io.StringIO()
        with redirect_stdout(o), self.assertRaises(SystemExit) as cm:
            main(list(args) + ["--help"])
        self.assertEqual(cm.exception.code, 0)
        return o.getvalue()

    def test_epilog_holds_the_single_run_sequence(self) -> None:
        for text in (self.help_text(), self.help_text("score")):
            for needle in ("PYTHONPATH=scripts", "vulnapp_score.build_key", "--base-url",
                           "VULNAPP_SCORE_CALLBACK_HOST", "vulnapp_score.build_findings",
                           '"input_tokens"', "--scan", "THROWAWAY"):
                self.assertIn(needle, text)

    def test_score_help_describes_each_argument(self) -> None:
        text = self.help_text("score")
        for needle in ("rows JSON list", "answer key JSON", "needs --scan", "output file stem",
                       "folder for the three result files", "assessmentId prefix"):
            self.assertIn(needle, text)


if __name__ == "__main__":
    unittest.main()
