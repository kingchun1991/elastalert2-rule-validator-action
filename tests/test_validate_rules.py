"""Unit tests for validator/validate_rules.py (stdlib unittest).

Tests that need PyYAML are skipped when it is missing; inside the ElastAlert2
image everything runs:  python3 -m unittest discover -s tests -v
"""

import json
import os
import sys
import tempfile
import textwrap
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
# validator/ in the action repository; scripts/ where the files are vendored
# (for example a GitLab repository that keeps them in scripts/).
VALIDATOR = ROOT / "validator" if (ROOT / "validator" / "validate_rules.py").is_file() else ROOT / "scripts"
sys.path.insert(0, str(VALIDATOR))

import validate_rules as v  # noqa: E402

try:
    import yaml  # noqa: F401

    HAVE_YAML = True
except ImportError:
    HAVE_YAML = False

LOG_ALERTER = {
    "module": "custom_filters.file_log_alerter",
    "classes": ["FileLogAlerter"],
    "log_path_env": "FILE_ALERT_LOG_PATH",
    "log_dir_env": "",
}


def filter_findings(filters):
    errors, warnings = [], []
    v.collect_filter_issues(filters, "filter", errors, warnings)
    return errors, warnings


class AlertEntryTests(unittest.TestCase):
    CLASS = "custom_filters.file_log_alerter.FileLogAlerter"

    def test_names_and_options(self):
        alerts = [{self.CLASS: {"log_severity": "CRITICAL"}}, "email", None, {}]
        self.assertEqual(
            [(name, options) for name, options, _entry in v.alert_entries(alerts)],
            [(self.CLASS, {"log_severity": "CRITICAL"}), ("email", {})],
        )
        self.assertEqual([name for name, _o, _e in v.alert_entries("email")], ["email"])
        self.assertEqual(v.alert_entries(None), [])

    def test_alerter_is_selected_by_its_full_name(self):
        for alerts in ([{self.CLASS: {}}, "email"], [self.CLASS], self.CLASS, {self.CLASS: None}):
            selected = v.select_custom_alerters(alerts, [LOG_ALERTER])
            self.assertEqual([a["matched_class"] for a in selected], ["FileLogAlerter"], alerts)
        # Another module with the same class name; a bare name, which ElastAlert cannot import.
        for alerts in ([{"custom_filters.other_log_alerter.FileLogAlerter": {}}], ["FileLogAlerter"], [], None):
            self.assertEqual(v.select_custom_alerters(alerts, [LOG_ALERTER]), [], alerts)

    def test_log_variable_named_in_the_options(self):
        tmp = Path(tempfile.mkdtemp())
        self.addCleanup(lambda: __import__("shutil").rmtree(tmp, ignore_errors=True))
        env, paths, dirs = v.build_capture_env(
            [LOG_ALERTER], [{self.CLASS: {"file_log_path_env": "OTHER_LOG", "x_log_dir_env": "OTHER_DIR"}}], tmp
        )
        self.assertEqual(set(env), {"FILE_ALERT_LOG_PATH", "OTHER_LOG", "OTHER_DIR"})
        self.assertEqual((len(paths), len(dirs)), (2, 1))


class CustomModuleTests(unittest.TestCase):
    """Alerters in a package: re-exported, renamed, or with another base class name."""

    def setUp(self):
        self.root = Path(tempfile.mkdtemp())
        self.addCleanup(lambda: __import__("shutil").rmtree(self.root, ignore_errors=True))
        self.package = self.root / "team_alerts"
        (self.package / "sub").mkdir(parents=True)
        for name, source in {
            "file_log.py": "from elastalert.alerts import Alerter\nLOG_PATH_ENV = 'TEAM_LOG'\nclass FileLogAlerter(Alerter):\n    pass\n",
            "notify.py": "from elastalert.alerts import Alerter as Base\nclass TeamNotifier(Base):\n    pass\nRenamed = TeamNotifier\n",
            "plain_log.py": "TEAM_LOG_DIR_ENV = 'TEAM_DIR'\ntry:\n    from x import Base\nexcept ImportError:\n    Base = object\nclass Writer(Base):\n    pass\n",
            "__init__.py": "from .file_log import FileLogAlerter\nfrom team_alerts.file_log import FileLogAlerter as TeamLog\n",
            "sub/__init__.py": "from ..file_log import *\n",
            "broken.py": "class X(:\n",
        }.items():
            (self.package / name).write_text(source)
        self.alerters = v.discover_custom_alerters(self.package)

    def test_log_alerters_are_found_under_every_name(self):
        for name, variable in {
            "team_alerts.file_log.FileLogAlerter": "TEAM_LOG",
            "team_alerts.FileLogAlerter": "TEAM_LOG",
            "team_alerts.TeamLog": "TEAM_LOG",
            "team_alerts.sub.FileLogAlerter": "TEAM_LOG",
            "team_alerts.plain_log.Writer": "TEAM_DIR",
        }.items():
            selected = v.select_custom_alerters([name], self.alerters)
            self.assertEqual([a["log_path_env"] or a["log_dir_env"] for a in selected], [variable], name)

    def test_only_an_absent_class_is_missing(self):
        elsewhere = Path(tempfile.gettempdir())
        for name, found in {
            "team_alerts.notify.TeamNotifier": True,
            "team_alerts.notify.Renamed": True,
            "team_alerts.TeamLog": True,
            "team_alerts.broken.X": True,  # the load check reports the syntax error
            "team_alerts.notify.Missing": False,
            "team_alerts.nope.TeamNotifier": False,
            "no_such_package.x.Y": False,
        }.items():
            self.assertEqual(v._custom_alerter_available(name, self.alerters, elsewhere), found, name)


class FilterPolicyTests(unittest.TestCase):
    """B1: special characters are judged per Elasticsearch query type."""

    def test_literal_and_pattern_queries_are_not_flagged(self):
        for f in (
            [{"wildcard": {"host": "web-*"}}],
            [{"term": {"addr": "10.0.0.1:8080"}}],
            [{"terms": {"path": ["/var/log/a.log", "user@example.com"]}}],
            [{"range": {"@timestamp": {"gte": "now-1h/h"}}}],
            [{"regexp": {"msg": "err(or)?[0-9]+"}}],
        ):
            self.assertEqual(filter_findings(f), ([], []), f)

    def test_valid_query_string_syntax_is_not_flagged(self):
        for query in (
            "level:ERROR AND (host:web-1 OR host:web-2)",
            "path:\\/var\\/log\\/app.log",
            'msg:"disk full: /data"',
        ):
            self.assertEqual(filter_findings([{"query_string": {"query": query}}]), ([], []), query)

    def test_query_string_syntax_errors_fail(self):
        for query, reason in (
            ("path:/var/log/app.log", "path:"),
            ("path:/var", "never closed"),
            ('msg:"disk full', "unbalanced '\"'"),
            ("(a OR b", "'(' without matching ')'"),
            ("a OR b)", "')' without matching '('"),
            ("x:[1 TO 5", "unbalanced range brackets"),
            ("x:[1 5]", "needs 'TO'"),
            ("level:error AND", "nothing after 'AND'"),
            ("AND level:error", "no search term before 'AND'"),
            ("level:", "no value after 'level:'"),
            ("time:12:30", "escape it as '\\:'"),
            ("()", "empty parentheses"),
            ("a^", "must be followed by a number"),
        ):
            errors, _ = filter_findings([{"query": {"query_string": {"query": query}}}])
            self.assertTrue(errors, query)
            if reason != "path:":
                self.assertIn(reason, errors[0], query)

    def test_match_on_a_keyword_field_is_literal(self):
        for f in (
            [{"match": {"path.keyword": "/var/log/app"}}],
            [{"match_phrase": {"path.raw": {"query": "a|b"}}}],
            [{"multi_match": {"query": "a|b", "fields": ["x.keyword^2", "y.raw"]}}],
        ):
            self.assertEqual(filter_findings(f), ([], []), f)
        self.assertTrue(filter_findings([{"multi_match": {"query": "a|b", "fields": ["x.keyword", "y"]}}])[1])

    def test_query_string_regex_warns(self):
        errors, warnings = filter_findings([{"query_string": {"query": "name:/joh?n/"}}])
        self.assertEqual(errors, [])
        self.assertTrue(warnings)

    def test_full_text_punctuation_warns(self):
        errors, warnings = filter_findings(
            [{"bool": {"must": [{"match_phrase": {"CONTENT": "pipe|quote: x"}}]}}]
        )
        self.assertEqual(errors, [])
        self.assertIn("bool.must[0].match_phrase", warnings[0])

    def test_full_text_plain_and_unicode_ok(self):
        self.assertEqual(filter_findings([{"match_phrase": {"m": "測試 disk_full v1.2"}}]), ([], []))

    def test_simple_query_string_operators_warn(self):
        _, warnings = filter_findings([{"simple_query_string": {"query": "foo|bar -baz"}}])
        self.assertEqual(len(warnings), 2)


class PairingTests(unittest.TestCase):
    def test_stem_match_wins_over_aggregation(self):
        pairing, leftovers = v.pair_expectations(
            [Path("s/a.json"), Path("s/b.json")], [Path("e/a.json")]
        )
        self.assertEqual(pairing, {Path("s/a.json"): Path("e/a.json")})
        self.assertEqual(leftovers, [])

    def test_single_unmatched_expect_aggregates(self):
        pairing, _ = v.pair_expectations([Path("s/a.json"), Path("s/b.json")], [Path("e/all.json")])
        self.assertEqual(pairing[Path("s/a.json")], [Path("e/all.json")])
        self.assertEqual(pairing[Path("s/b.json")], [Path("e/all.json")])

    def test_sorted_pairing_when_counts_match(self):
        pairing, _ = v.pair_expectations([Path("s/1.json"), Path("s/2.json")], [Path("e/x.json"), Path("e/y.json")])
        self.assertEqual(pairing[Path("s/2.json")], Path("e/y.json"))


class OutputCompareTests(unittest.TestCase):
    def test_volatile_fields_ignored(self):
        actual = json.dumps(
            {
                "writeback": {
                    "elastalert_status": {"rule_name": "r", "hits": 3, "matches": 1, "@timestamp": "x", "time_taken": 0.1},
                    "silence": {"rule_name": "r", "exponent": 0, "until": "2026-12-18 10:00:00+00:00", "@timestamp": "y"},
                }
            }
        )
        expected = json.dumps(
            {
                "writeback": {
                    "elastalert_status": {"rule_name": "r", "hits": 3, "matches": 1},
                    "silence": {"rule_name": "r", "exponent": 0},
                }
            }
        )
        self.assertTrue(v.outputs_match("Successfully loaded r\n" + actual, expected))

    def test_captured_log_ts_placeholder(self):
        self.assertTrue(
            v.captured_logs_match(
                "[CRITICAL] TS=2026-12-18T10:00:00Z | RULE=r | host=web-1\n",
                '["[CRITICAL] TS=<DETECTED_TS> | RULE=r | host=web-1"]',
            )
        )


class SampleDataTests(unittest.TestCase):
    def _sample(self, docs):
        handle = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False)
        json.dump(docs, handle)
        handle.close()
        self.addCleanup(os.unlink, handle.name)
        return Path(handle.name)

    def test_future_timestamp_reported(self):
        future = (datetime.now(timezone.utc) + timedelta(days=2)).strftime("%Y-%m-%dT%H:%M:%SZ")
        self.assertIn("future", v.sample_data_problem(self._sample([{"@timestamp": future}]), "@timestamp"))

    def test_missing_timestamp_and_empty(self):
        self.assertIn("no '@timestamp'", v.sample_data_problem(self._sample([{"a": 1}]), "@timestamp"))
        self.assertIn("non-empty", v.sample_data_problem(self._sample([]), "@timestamp"))

    def test_good_sample(self):
        self.assertEqual(v.sample_data_problem(self._sample([{"ts": "2026-01-01T00:00:00Z"}]), "ts"), "")


class ReportTests(unittest.TestCase):
    def test_self_tests_are_in_markdown(self):
        summary = {"total": 0, "pass": 0, "error": 0, "warn": 0, "schema_tests_total": 1, "schema_tests_pass": 0, "schema_tests_fail": 1}
        md = v.render_markdown([], summary, [{"no": 1, "rule_name": "case", "expected_output": "FAIL", "actual_output": "PASS", "status": "FAIL", "notes": "x"}])
        self.assertIn("## Schema Self-Tests", md)
        self.assertIn("0/1 passed", md)

    def test_no_self_tests_column_when_self_tests_did_not_run(self):
        summary = {"total": 0, "pass": 0, "error": 0, "warn": 0, "schema_tests_total": 0, "schema_tests_pass": 0, "schema_tests_fail": 0}
        for md in (v.render_markdown([], summary, []), v.render_summary_markdown([], summary, [])):
            self.assertNotIn("self-tests", md.lower())
            self.assertIn("| ERROR | WARN | PASS | Rules checked |\n| --- | --- | --- | --- |", md)
            self.assertIn("**How this check works.**", md)
            self.assertIn("`run_every` at least 60 s", md)

    def test_gate_line_keeps_rule_errors_and_self_tests_apart(self):
        line = v._gate_line({"error": 15, "schema_tests_fail": 1, "deploy_allowed": False})
        self.assertIn("15 ERROR, 1 failed self-test(s)", line)  # not "16 ERROR"
        self.assertIn("- 15 ERROR;", v._gate_line({"error": 15, "deploy_allowed": False}))

    def test_overview_counts_match(self):
        rows = [{"rule_name": "a", "status": "ERROR", "test_level": "Static"},
                {"rule_name": "b", "status": "WARN", "test_level": "Count"},
                {"rule_name": "c", "status": "PASS", "test_level": "Count"},
                {"rule_name": "(no rule) old", "status": "WARN", "test_level": "-"}]
        summary = {"error": 1, "warn": 2, "pass": 1, "total": 4}
        md = "\n".join(v._overview_lines(rows, summary, []))
        self.assertIn("| 1 | 2 | 1 | 3 (+1 test folder(s) with no rule) |", md)
        self.assertIn("| Count | 2 | 67% |", md)
        self.assertIn("| Static | 1 | 33% |", md)

    def test_alert_missing_is_fail_in_catalog(self):
        self.assertEqual(v.ERROR_BY_CODE["ALERT_MISSING"]["status"], "ERROR")
        self.assertEqual(v.ERROR_BY_CODE["FILTER_SPECIAL_CHAR"]["status"], "WARN")
        self.assertEqual(v.ERROR_BY_CODE["FILTER_QUERY_SYNTAX"]["status"], "ERROR")
        self.assertNotIn("FAIL", {e["status"] for e in v.ERROR_CATALOG})


class TestDataFormatTests(unittest.TestCase):
    def _file(self, text, suffix=".json"):
        handle = tempfile.NamedTemporaryFile("w", suffix=suffix, delete=False)
        handle.write(text)
        handle.close()
        self.addCleanup(os.unlink, handle.name)
        return Path(handle.name)

    def test_search_response_sample(self):
        response = {"hits": {"total": {"value": 1}, "hits": [{"_id": "abc", "_source": {"@timestamp": "2026-01-01T00:00:00Z", "m": "x"}}]}}
        docs, fmt, problem = v.load_sample_documents(self._file(json.dumps(response)))
        self.assertEqual((fmt, problem), ("search response", ""))
        self.assertEqual(docs, [{"@timestamp": "2026-01-01T00:00:00Z", "m": "x", "_id": "abc"}])

    def test_ndjson_sample(self):
        docs, fmt, _ = v.load_sample_documents(self._file('{"a": 1}\n\n{"a": 2}\n', ".ndjson"))
        self.assertEqual((fmt, len(docs)), ("ndjson", 2))

    def test_nested_timestamp_is_copied_flat(self):
        tmp = Path(tempfile.mkdtemp())
        self.addCleanup(lambda: __import__("shutil").rmtree(tmp, ignore_errors=True))
        sample = self._file(json.dumps([{"event": {"created": "2026-01-01T00:00:00Z"}}]))
        info = v.prepare_sample(sample, "event.created", tmp)
        self.assertEqual(info["problem"], "")
        self.assertEqual(json.loads(info["path"].read_text())[0]["event.created"], "2026-01-01T00:00:00Z")

    def test_expectation_forms(self):
        self.assertEqual(v.parse_expectation('{"alerts": 2}')["alerts"], 2)
        both = v.parse_expectation('{"alerts": 1, "matches": 3, "log": ["a <*>"]}')
        self.assertEqual((both["alerts"], both["matches"], both["log"]), (1, 3, ["a <*>"]))
        self.assertEqual(v.parse_expectation('["x", "y"]')["log"], ["x", "y"])
        self.assertIsNotNone(v.parse_expectation('{"writeback": {}}')["summary"])
        self.assertTrue(v.parse_expectation('{"alerts": "one"}')["error"])

    def test_log_patterns(self):
        self.assertEqual(v.log_lines_diff("[CRITICAL] TS=2026-01-01T00:00:00Z | m=disk full on /data", ["[CRITICAL] TS=<DETECTED_TS> | m=<*>"]), "")
        self.assertEqual(v.log_lines_diff("id=42", ["re:id=\\d+"]), "")
        self.assertIn("differs", v.log_lines_diff("a | b", ["a | c"]))
        self.assertIn("expected 2 log line(s), got 1", v.log_lines_diff("a", ["a", "b"]))

    def test_alert_count_from_debug_output(self):
        stderr = ("INFO:elastalert:Alert for r1 at 2026-01-01T00:00:10Z:\n"
                  "INFO:elastalert:Ignoring match for silenced rule r1\n"
                  "INFO:elastalert:Alert for r1, web-1 at 2026-01-01T00:02:00Z:\n"
                  "INFO:elastalert:Alert for r10 at 2026-01-01T00:00:10Z:\n")
        self.assertEqual(v.count_debug_alerts(stderr, "r1"), 2)
        self.assertEqual(v.matches_from_summary('{"writeback": {"elastalert_status": {"matches": 2}}}'), 2)

    def test_count_check(self):
        exp = v.parse_expectation('{"alerts": 1}')
        _, invalid, mismatches = v.check_expectation(exp, {"alerts": 2, "matches": 2, "log": "", "summary": ""}, False)
        self.assertEqual(invalid, [])
        self.assertEqual(mismatches, ["alerts: expected 1, got 2"])
        _, invalid, _ = v.check_expectation(v.parse_expectation('["line"]'), {"alerts": 0, "matches": 0, "log": "", "summary": ""}, False)
        self.assertTrue(invalid)  # log patterns need a file-log alerter

    def test_test_level_labels(self):
        self.assertEqual(v.test_level(False, set()), "Static")
        self.assertEqual(v.test_level(True, set()), "Run (no expect)")
        self.assertEqual(v.test_level(True, {"count", "log"}), "Log pattern + Count")


class CrossRuleTests(unittest.TestCase):
    def row(self, name, file, status="PASS"):
        return {"rule_name": name, "rule_file": file, "status": status, "notes": "", "notes_detail": ""}

    def test_duplicate_names_fail(self):
        rows = [self.row("a", "a.yml"), self.row("a", "copy_of_a.yml"), self.row("b", "b.yml")]
        v.add_cross_rule_issues(rows)
        self.assertEqual([r["status"] for r in rows], ["ERROR", "ERROR", "PASS"])
        self.assertIn("copy_of_a.yml", rows[0]["notes_detail"])

    def test_orphan_test_data_warns(self):
        root = Path(tempfile.mkdtemp())
        self.addCleanup(lambda: __import__("shutil").rmtree(root, ignore_errors=True))
        (root / "validate" / "kept").mkdir(parents=True)
        (root / "validate" / "deleted_rule").mkdir()
        rows = v.orphan_test_data_rows(root / "validate", [root / "rules" / "kept.yml"], root)
        self.assertEqual([(r["rule_name"], r["status"]) for r in rows], [("(no rule) deleted_rule", "WARN")])

    def _report_rows(self):
        rows = v.sort_report_rows([self.row("p", "p.yml", "PASS"), self.row("w", "w.yml", "WARN"), self.row("f", "f.yml", "ERROR")])
        rows[0]["notes"] = v.error_note("EXPECT_MISMATCH")
        rows[1]["notes"] = v.error_note("FILTER_SPECIAL_CHAR")
        for r in rows:
            r.update(test_level="Count", expected_output="", actual_output="")
        return rows

    def test_report_order_gate_and_error_types(self):
        rows = self._report_rows()
        summary = {"total": 3, "error": 1, "warn": 1, "pass": 1, "deploy_allowed": False}
        md = v.render_markdown(rows, summary)
        self.assertEqual([r["status"] for r in rows], ["ERROR", "WARN", "PASS"])
        self.assertIn("Gate: BLOCKED", md)
        self.assertLess(md.index("| f |"), md.index("## Error Types"))
        error_rows = [l for l in md.split("## Error Types")[1].splitlines() if l.startswith("| ") and not l.startswith("| Error Code") and not l.startswith("| ---")]
        self.assertTrue(error_rows[0].startswith("| EXPECT_MISMATCH | ERROR | 1 |"), error_rows[0])

    def test_summary_lists_only_actions_and_seen_definitions(self):
        rows = self._report_rows()
        summary = {"total": 3, "error": 1, "warn": 1, "pass": 1, "deploy_allowed": False}
        md = v.render_summary_markdown(rows, summary)
        actions = md.split("### Rules needing action")[1].split("###")[0]
        self.assertIn("| f |", actions.replace("| 1 | ERROR | f |", "| f |"))
        self.assertNotIn("| p |", md)  # PASS rules are only counted in the summary
        self.assertIn("| ERROR | EXPECT_MISMATCH | 1 |", md)
        definitions = md.split("### Error types in this run")[1]
        self.assertIn("EXPECT_MISMATCH", definitions)
        self.assertNotIn("ALERT_EMPTY", definitions)  # unseen codes stay in the full report

    def test_summary_caps_action_rows(self):
        rows = [dict(self.row(f"r{i}", f"r{i}.yml", "ERROR"), test_level="Static", actual_output="", expected_output="") for i in range(5)]
        old = v.SUMMARY_MAX_ACTION_ROWS
        v.SUMMARY_MAX_ACTION_ROWS = 2
        self.addCleanup(setattr, v, "SUMMARY_MAX_ACTION_ROWS", old)
        md = v.render_summary_markdown(rows, {"total": 5, "error": 5, "warn": 0, "pass": 0, "deploy_allowed": False})
        self.assertIn("... and 3 more (3 ERROR): see the attached", md)

    def test_csv_report(self):
        rows = self._report_rows()
        path = Path(tempfile.mkdtemp()) / "r.csv"
        v.write_csv_report(rows, path)
        lines = path.read_text().splitlines()
        self.assertEqual(lines[0].split(",")[:3], ["No.", "Status", "Rule Name"])
        self.assertEqual(len(lines), 4)


class LoadCheckTests(unittest.TestCase):
    def filter_load(self, filters):
        errors, warnings = [], []
        v.collect_load_issues(filters, "filter", errors, warnings)
        return errors, warnings

    def test_leading_wildcards_are_errors(self):
        self.assertTrue(self.filter_load([{"wildcard": {"message": "*timeout*"}}])[0])
        self.assertTrue(self.filter_load([{"wildcard": {"message": {"value": "?rror"}}}])[0])
        self.assertTrue(self.filter_load([{"query_string": {"query": "host:*web AND level:ERROR"}}])[0])
        self.assertTrue(self.filter_load([{"query_string": {"query": "*timeout*"}}])[0])
        self.assertTrue(self.filter_load([{"query_string": {"query": "level:error -*timeout"}}])[0])
        self.assertTrue(self.filter_load([{"query_string": {"query": "level:(?rror OR warn)"}}])[0])

    def test_trailing_wildcard_exists_and_quoted_are_fine(self):
        for filters in (
            [{"wildcard": {"host": "web-*"}}],
            [{"query_string": {"query": "host:web-* AND _exists_:user AND field:*"}}],
            [{"query_string": {"query": 'msg:"*literal*"'}}],
            [{"query_string": {"query": "*:*"}}],
            [{"query_string": {"query": "host:web-*.example.com AND pod:app-*-prod"}}],
            [{"query_string": {"query": "path:a\\/*b"}}],
            [{"prefix": {"host": "w"}}],
        ):
            self.assertEqual(self.filter_load(filters), ([], []), filters)

    def test_regexp_and_scripts(self):
        self.assertTrue(self.filter_load([{"regexp": {"m": ".*timeout"}}])[0])
        self.assertTrue(self.filter_load([{"query_string": {"query": "m:/.*timeout/"}}])[0])
        errors, warnings = self.filter_load([{"regexp": {"m": "err[0-9]+"}}])
        self.assertEqual((errors, len(warnings)), ([], 1))
        self.assertTrue(self.filter_load([{"bool": {"filter": [{"script": {"script": "doc['a'].value > 1"}}]}}])[0])
        self.assertTrue(self.filter_load([{"has_child": {"type": "c", "query": {"match_all": {}}}}])[0])

    def codes(self, data):
        return {code for code, _ in v.rule_load_issues(data)}

    def test_rule_settings(self):
        base = {"type": "any", "index": "app-logs-*", "filter": [{"term": {"a": 1}}]}
        self.assertEqual(self.codes(base), set())
        self.assertEqual(self.codes({**base, "filter": []}), {"RULE_NO_FILTER"})
        self.assertEqual(self.codes({**base, "filter": [], "use_count_query": True}), set())
        self.assertEqual(self.codes({**base, "filter": [], "type": "metric_aggregation"}), set())
        # ElastAlert adds a filter from `blacklist`; one from `whitelist` excludes only its values.
        self.assertEqual(self.codes({**base, "filter": [], "type": "blacklist", "blacklist": ["root"]}), set())
        listed = {**base, "filter": [], "type": "blacklist", "blacklist": ["root"], "filter_by_list": False}
        self.assertEqual(self.codes(listed), {"RULE_NO_FILTER"})
        self.assertEqual(self.codes({**base, "filter": [], "type": "whitelist", "whitelist": ["root"]}), {"RULE_NO_FILTER"})
        self.assertEqual(self.codes({**base, "index": "*"}), {"RULE_INDEX_TOO_BROAD"})
        self.assertEqual(self.codes({**base, "index": "*logs*"}), {"RULE_INDEX_TOO_BROAD"})
        self.assertEqual(self.codes({**base, "index": "app-logs-*,*:app-logs-*,-app-logs-old"}), set())
        self.assertEqual(self.codes({**base, "run_every": {"seconds": 30}}), {"RULE_RUN_TOO_OFTEN"})
        self.assertEqual(self.codes({**base, "run_every": {"minutes": 1}}), set())
        self.assertEqual(self.codes({**base, "buffer_time": {"hours": 2}}), {"RULE_QUERY_WINDOW_TOO_LARGE"})
        self.assertEqual(self.codes({**base, "buffer_time": {"hours": 2}, "use_count_query": True}), set())
        self.assertEqual(self.codes({**base, "max_query_size": 20000}), {"RULE_QUERY_SIZE_TOO_LARGE"})


class FilterSimulationTests(unittest.TestCase):
    """Verified gap: a wrong filter field or value used to pass offline."""

    def run_filter(self, filters, doc):
        missing = set()
        return v.evaluate_query(filters, doc, missing), missing

    def test_typo_field_is_certain_no_match(self):
        result, missing = self.run_filter([{"term": {"levle": "ERROR"}}], {"level": "ERROR"})
        self.assertEqual((result, missing), (v.NO_MATCH, {"levle"}))

    def test_term_is_lenient_on_case_and_text_tokens(self):
        for doc in ({"level": "ERROR"}, {"level": ["INFO", "ERROR"]}):
            self.assertEqual(self.run_filter([{"term": {"level": "ERROR"}}], doc)[0], v.MATCH, doc)
        # It depends on the mapping: the document is kept.
        for doc in ({"level": "error"}, {"level": "db ERROR timeout"}):
            self.assertEqual(self.run_filter([{"term": {"level": "ERROR"}}], doc)[0], v.UNKNOWN, doc)
        self.assertEqual(self.run_filter([{"term": {"level": "ERROR"}}], {"level": "INFO"})[0], v.NO_MATCH)
        self.assertEqual(self.run_filter([{"term": {"code": {"value": 500}}}], {"code": 500})[0], v.MATCH)

    def test_text_and_other_queries(self):
        doc = {"message": "Connection refused: db-1 timeout", "status": 503, "@timestamp": "2026-01-01T00:00:10Z", "host": {"name": "web-01"}}
        cases = [
            ({"match_phrase": {"message": "connection refused"}}, v.MATCH),
            ({"match_phrase": {"message": "refused connection"}}, v.NO_MATCH),
            ({"match": {"message": {"query": "timeout disk", "operator": "and"}}}, v.NO_MATCH),
            ({"match": {"message": "timeout disk"}}, v.MATCH),
            ({"range": {"status": {"gte": 500}}}, v.MATCH),
            ({"range": {"status": {"lt": 500}}}, v.NO_MATCH),
            ({"range": {"@timestamp": {"gte": "now-1h"}}}, v.UNKNOWN),
            ({"exists": {"field": "user"}}, v.NO_MATCH),
            ({"prefix": {"host.name": "web"}}, v.MATCH),
            ({"wildcard": {"host.name": "db-*"}}, v.NO_MATCH),
            ({"terms": {"status": [500, 503]}}, v.MATCH),
            ({"query_string": {"query": "status:503"}}, v.UNKNOWN),
            ({"query": {"query_string": {"query": "anything"}}}, v.UNKNOWN),
        ]
        for query, expected in cases:
            self.assertEqual(self.run_filter([query], doc)[0], expected, query)

    def test_bool_is_conservative(self):
        doc = {"level": "ERROR", "env": "prod"}
        self.assertEqual(self.run_filter([{"bool": {"must_not": [{"term": {"env": "dev"}}]}}], doc)[0], v.MATCH)
        # must_not of a match removes the document; of an undecided clause it stays
        self.assertEqual(self.run_filter([{"bool": {"must_not": [{"term": {"env": "prod"}}]}}], doc)[0], v.NO_MATCH)
        self.assertEqual(self.run_filter([{"bool": {"must_not": [{"query_string": {"query": "prod"}}]}}], doc)[0], v.UNKNOWN)
        self.assertEqual(self.run_filter([{"bool": {"must_not": [{"exists": {"field": "user"}}]}}], doc), (v.MATCH, set()))
        self.assertEqual(self.run_filter([{"bool": {"should": [{"term": {"env": "dev"}}, {"term": {"env": "uat"}}]}}], doc)[0], v.NO_MATCH)
        self.assertEqual(self.run_filter([{"bool": {"must": [{"term": {"level": "ERROR"}}], "should": [{"term": {"env": "dev"}}]}}], doc)[0], v.MATCH)

    def test_field_lookup(self):
        """Fields are found the way Elasticsearch flattens a document."""
        doc = {
            "level": "error", "status": 500, "none": None, "long": "x" * 300, "items": [{"name": "disk"}, {"name": "cpu"}],
            "k8s": {"labels.app": "web"}, "host.name": "db-1", "empty": {}, "when": "2026-01-02T00:00:00Z",
        }
        for field, expected in {
            "items.name": (["disk", "cpu"], "field"), "k8s.labels.app": (["web"], "field"), "host": ([{"name": "db-1"}], "field"),
            "level.keyword": (["error"], "keyword"), "level.english": (["error"], "other"), "none": ([], "field"),
            "_index": ([], "meta"), "nope": ([], "missing"), "nope.keyword": ([], "missing"), "k8s.keyword": ([], "missing"),
        }.items():
            self.assertEqual(v.lookup_field(doc, field), expected, field)
        for query, expected in (
            ({"term": {"level.keyword": "error"}}, v.MATCH), ({"term": {"level.keyword": "ERROR"}}, v.NO_MATCH),
            ({"term": {"items.name.keyword": "cpu"}}, v.MATCH), ({"exists": {"field": "none"}}, v.NO_MATCH),
            ({"exists": {"field": "empty"}}, v.NO_MATCH), ({"exists": {"field": "host"}}, v.MATCH),
            ({"exists": {"field": "level.keyword"}}, v.MATCH), ({"exists": {"field": "long.keyword"}}, v.UNKNOWN),
            ({"term": {"status.keyword": "500"}}, v.UNKNOWN), ({"term": {"_index": "app-1"}}, v.UNKNOWN),
            ({"term": {"when.keyword": "2026-01-02T00:00:00Z"}}, v.UNKNOWN),
        ):
            self.assertEqual(self.run_filter([query], doc)[0], expected, query)

    def test_values_depend_on_the_type(self):
        cases = [
            ({"term": {"a": "true"}}, True, v.MATCH), ({"term": {"a": "true"}}, False, v.NO_MATCH),
            ({"term": {"a": "1"}}, 1.0, v.MATCH), ({"term": {"a": "10.0.0.0/8"}}, "10.1.2.3", v.MATCH),
            ({"term": {"a": "10.0.0.0/8"}}, "192.168.1.1", v.NO_MATCH), ({"exists": {"field": "a"}}, "", v.MATCH),
            ({"wildcard": {"a": "a\\*b*"}}, "a*bcd", v.MATCH), ({"wildcard": {"a": "a\\*b*"}}, "axbcd", v.NO_MATCH),
            ({"regexp": {"a": "^error"}}, "error", v.NO_MATCH), ({"regexp": {"a": "err(or)?"}}, "error", v.MATCH),
            ({"match": {"a": "失敗"}}, "數據庫連接失敗", v.MATCH), ({"match_phrase": {"a": "連接 失敗"}}, "數據庫連接失敗", v.MATCH),
            ({"match": {"a": "成功"}}, "數據庫連接失敗", v.NO_MATCH), ({"match": {"a": {"query": "timeot", "fuzziness": "AUTO"}}}, "timeout", v.UNKNOWN),
            ({"match": {"a": {"query": "disk full", "operator": "and"}}}, ["disk", "full"], v.MATCH),
            ({"range": {"a": {"gt": "2026-01-02"}}}, "2026-01-03T00:00:00Z", v.MATCH), ({"range": {"a": {"lt": 5}}}, 5, v.NO_MATCH),
            ({"range": {"a": {"gte": "10.0.0.0", "lte": "10.255.255.255"}}}, "10.9.9.9", v.MATCH),
        ]
        for query, value, expected in cases:
            self.assertEqual(self.run_filter([query], {"a": value})[0], expected, (query, value))

    def test_minimum_should_match(self):
        doc = {"level": "error", "env": "prod"}
        yes, no = {"term": {"level": "error"}}, {"term": {"level": "warn"}}
        for body, expected in (
            ({"should": [yes, no], "minimum_should_match": 1}, v.MATCH), ({"should": [yes, no], "minimum_should_match": 2}, v.NO_MATCH),
            ({"should": [yes, no], "minimum_should_match": -1}, v.MATCH), ({"should": [yes, no], "minimum_should_match": "50%"}, v.UNKNOWN),
            ({"filter": [yes], "should": [no]}, v.MATCH), ({"filter": [yes], "should": [no], "minimum_should_match": 1}, v.NO_MATCH),
            ({}, v.MATCH),
        ):
            self.assertEqual(self.run_filter([{"bool": body}], doc)[0], expected, body)

    def test_kept_documents_are_explained_in_a_mismatch(self):
        info = v.filter_documents([{"level": "error"}], [{"query_string": {"query": "level:warn"}}])
        self.assertEqual(v.describe_filter_result(info), "")
        self.assertIn("1 of 1 sample document(s) kept", v.describe_filter_result(info, explain_kept=True))
        other = v.filter_documents([{"level": "error"}], [{"term": {"levle": "error"}}])
        self.assertEqual(
            v.combine_filter_info([info, other, None]),
            {"excluded": 1, "uncertain": 1, "total": 2, "fields_not_in_sample": []},
        )

    def test_filter_documents_summary(self):
        docs = [{"level": "ERROR"}, {"level": "INFO"}]
        info = v.filter_documents(docs, [{"term": {"levle": "ERROR"}}])
        self.assertEqual((len(info["kept"]), info["excluded"], info["fields_not_in_sample"]), (0, 2, ["levle"]))
        info = v.filter_documents(docs, [{"term": {"level": "ERROR"}}])
        self.assertEqual((len(info["kept"]), info["excluded"], info["fields_not_in_sample"]), (1, 1, []))
        self.assertIn("levle", v.describe_filter_result(v.filter_documents(docs, [{"term": {"levle": "x"}}])))


class VerifiedGapTests(unittest.TestCase):
    def test_secrets_reported_without_value(self):
        rule = {"name": "r", "slack_webhook_url": "https://hooks.example/T0/B0/abcdef", "smtp_auth_file": "/etc/auth.yaml",
                "alert": [{"post": {"http_post_headers": {"Authorization-Token": "s3cr3t"}}}], "query_key": "token"}
        findings = v.secret_findings(rule)
        self.assertEqual(len(findings), 2)
        self.assertTrue(all("abcdef" not in f and "s3cr3t" not in f for f in findings))
        self.assertEqual(v.secret_findings({"slack_webhook_url": "${SLACK_WEBHOOK_URL}", "jira_password": "$JIRA_PW"}), [])

    def test_words_are_not_secrets_but_dollar_signs_do_not_hide_them(self):
        for rule in (
            {"name": "Token validation failures", "description": "Bearer authentication problems"},
            {"alert_subject": "Basic monitoring alert", "alert_text": "Splunk forwarder is down"},
            {"alert_text": "Bearer abcdef0123456789"},  # a text shown to people, not a header
            {"category": "Token expired-sessions"},
            {"http_post_headers": {"X-Auth": "Bearer ${TOKEN}", "X-Other": "Bearer $token"}},
            {"jira_password": "$JIRA_PW", "smtp_password": "${A}-$B1", "x_token": "prefix-$token"},
        ):
            self.assertEqual(v.secret_findings(rule), [], rule)
        for rule in (
            {"http_post_headers": {"X-Auth": "Bearer abcdef0123456789"}},
            {"http_post_headers": {"X-Auth": "Basic dXNlcjpwYXNzd29yZA=="}},
            {"kibana_password": "S3cr$et!pass"},
            {"kibana_password": "Pa$$word"},
        ):
            self.assertEqual(len(v.secret_findings(rule)), 1, rule)

    def test_aggregation_rules_cannot_assert_alerts(self):
        actual = {"alerts": 0, "matches": 1, "log": "", "summary": ""}
        _, invalid, _ = v.check_expectation(v.parse_expectation('{"alerts": 1}'), actual, False, aggregation_rule=True)
        self.assertTrue(invalid)
        _, invalid, mismatches = v.check_expectation(v.parse_expectation('{"matches": 1}'), actual, False, aggregation_rule=True)
        self.assertEqual((invalid, mismatches), ([], []))

    def test_duplicate_logic(self):
        a = {"name": "a", "index": "app-*,x-*", "type": "any", "filter": [{"term": {"level": "ERROR"}}], "alert": ["email"]}
        b = dict(a, name="b", index="x-*, app-*", alert=["slack"])
        c = dict(a, name="c", filter=[{"term": {"level": "WARN"}}])
        self.assertEqual(v.logic_fingerprint(a), v.logic_fingerprint(b))
        self.assertNotEqual(v.logic_fingerprint(a), v.logic_fingerprint(c))
        self.assertIsNone(v.logic_fingerprint(dict(a, is_enabled=False)))  # never queried
        for key, value in {"es_host": "other", "min_percentage": 10, "query_delay": {"minutes": 1}, "bucket_interval": {"minutes": 1}}.items():
            self.assertNotEqual(v.logic_fingerprint(a), v.logic_fingerprint({**a, key: value}), key)
        # Any option can matter to a custom rule type, and keys may be numbers.
        custom = dict(a, type="my.rules.Custom")
        self.assertEqual(v.logic_fingerprint(custom), v.logic_fingerprint(dict(custom, name="x", alert=["email"])))
        self.assertNotEqual(v.logic_fingerprint(custom), v.logic_fingerprint(dict(custom, my_option=5)))
        self.assertTrue(v.logic_fingerprint(dict(a, filter=[{"bool": {1: "x", "must": []}}])))
        rows = [{"rule_name": n, "rule_file": f"{n}.yml", "path": f"rules/{n}.yml", "status": "PASS", "notes": "", "notes_detail": ""} for n in "abc"]
        v.add_duplicate_logic_issues(rows, {f"rules/{n}.yml": v.logic_fingerprint(d) for n, d in zip("abc", (a, b, c))})
        self.assertEqual([r["status"] for r in rows], ["WARN", "WARN", "PASS"])
        self.assertIn("b.yml", rows[0]["notes_detail"])


class ReviewFixTests(unittest.TestCase):
    """Gaps found in the pre-release review (each was reproduced first)."""

    def run_main(self, env: dict, *args: str):
        import subprocess

        full_env = {k: val for k, val in os.environ.items() if not k.startswith("VALIDATE_")}
        full_env.update(env)
        return subprocess.run(
            [sys.executable, str(VALIDATOR / "validate_rules.py"), *args],
            env=full_env, capture_output=True, text=True, timeout=60, check=False,
        )

    def test_secrets_inside_values(self):
        rule = {
            "http_post2_url": "https://hooks.example/x?access_token=abcd1234",
            "http_post2_headers": {"Authorization": "Bearer abcdefghijkl"},
            "datadog_app_key": "abcdef0123",
            "telegram_proxy": "http://user:pa55word@proxy:8080",
            "telegram_proxy_pass": "pa55word",
            "chat_urls": ["https://chat.example/a", "https://chat.example/b?key=AIzaFake&token=t0ken"],
        }
        findings = v.secret_findings(rule)
        self.assertEqual(len(findings), 6, findings)
        self.assertTrue(all(secret not in f for f in findings for secret in ("abcd1234", "pa55word", "AIzaFake", "t0ken")))
        self.assertEqual(
            v.secret_findings({
                "http_post2_url": "https://hooks.example/x?access_token=${TOKEN}",
                "telegram_proxy": "http://user:${PROXY_PASS}@proxy:8080",
                "kibana_discover_app_url": "https://kibana.example/app/discover#/?_g=(time:x)&_a=y",
                "http_post2_headers": {"Content-Type": "application/json"},
                "alert_text": "Login failed for {0}",
            }),
            [],
        )

    def test_invalid_setting_stops_before_checking(self):
        with tempfile.TemporaryDirectory() as tmp:
            proc = self.run_main({"VALIDATE_RULE_NAME_CHARS": "warning"}, "--rules-dir", tmp, "--report-dir", tmp)
        self.assertEqual(proc.returncode, 2, proc.stderr)
        self.assertIn("VALIDATE_RULE_NAME_CHARS='warning' is not one of: error, warn, off", proc.stderr)
        with tempfile.TemporaryDirectory() as tmp:
            proc = self.run_main({"VALIDATE_MAX_QUERY_SIZE": "10k"}, "--rules-dir", tmp, "--report-dir", tmp)
        self.assertEqual(proc.returncode, 2, proc.stderr)
        self.assertIn("VALIDATE_MAX_QUERY_SIZE='10k' is not a whole number", proc.stderr)
        self.assertNotIn("Traceback", proc.stderr)

    def test_report_from_an_earlier_run_is_removed(self):
        with tempfile.TemporaryDirectory() as tmp:
            stale = Path(tmp) / "validation-report.json"
            stale.write_text('{"summary": {"deploy_allowed": true}}', encoding="utf-8")
            proc = self.run_main({}, "--rules-dir", str(Path(tmp) / "missing"), "--report-dir", tmp)
            self.assertEqual(proc.returncode, 2)
            self.assertFalse(stale.exists())

    def test_offline_guard_blocks_network(self):
        import subprocess

        code = v.OFFLINE_GUARD + textwrap.dedent(
            """
            import socket
            for target in (("127.0.0.1", 9), ("10.0.0.1", 9200)):
                try:
                    socket.create_connection(target, timeout=1)
                except OSError as exc:
                    print("blocked", exc)
            try:
                socket.getaddrinfo("es.example.com", 9200)
            except OSError as exc:
                print("blocked", exc)
            datagram = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            for send in (lambda: datagram.sendto(b"x", ("127.0.0.1", 9)), lambda: datagram.sendmsg([b"x"], [], 0, ("127.0.0.1", 9))):
                try:
                    send()
                except OSError as exc:
                    print("blocked", exc)
            a, b = socket.socketpair()
            a.sendmsg([b"y"])
            print("unix sockets", a.family == getattr(socket, "AF_UNIX", None))
            """
        )
        proc = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, timeout=30, check=False)
        self.assertEqual(proc.stdout.count("blocked network access is disabled during offline rule validation"), 5, proc.stdout + proc.stderr)
        self.assertIn("unix sockets True", proc.stdout)
        self.assertEqual(v.extract_error_detail(
            "ERROR:elastalert:Traceback (most recent call last):\n"
            "urllib.error.URLError: <urlopen error network access is disabled during offline rule validation>"
        )[:40], "the rule, its config or a custom module ")

    def test_aggregation_query_rules(self):
        self.assertTrue(v.uses_aggregation_query({"type": "metric_aggregation"}, None))
        self.assertTrue(v.uses_aggregation_query({"type": "elastalert.ruletypes.PercentageMatchRule"}, None))
        self.assertTrue(v.uses_aggregation_query({"type": "my.rules.Custom"}, {"aggregation_query": True}))
        self.assertFalse(v.uses_aggregation_query({"type": "frequency"}, {"aggregation_query": False}))
        self.assertTrue(v.is_new_term_rule({"type": "new_term"}, None))
        self.assertIn("SAMPLE_NOT_SUPPORTED", v.ERROR_BY_CODE)
        self.assertEqual(v.ERROR_BY_CODE["SAMPLE_NOT_SUPPORTED"]["status"], "WARN")

    def test_github_annotations_are_capped_with_a_notice(self):
        import contextlib
        import io

        rows = [{"status": "ERROR", "rule_name": f"r{i}", "path": f"rules/r{i}.yml", "notes": "[X] x"} for i in range(12)]
        rows.append({"status": "WARN", "rule_name": "w", "path": "rules/w.yml", "notes": "[Y] y"})
        out = io.StringIO()
        with mock_env({"GITHUB_ACTIONS": "true"}), contextlib.redirect_stdout(out):
            v.emit_github_annotations(rows, Path("rules"), Path("."))
        lines = out.getvalue().splitlines()
        self.assertEqual(sum(line.startswith("::error ") for line in lines), 10)
        self.assertEqual(sum(line.startswith("::warning ") for line in lines), 1)
        self.assertIn("2 more ERROR and 0 more WARN", lines[-1])


class OddDataTests(unittest.TestCase):
    """One odd rule or sample must not stop the report or break a report file."""

    def test_unprintable_characters_are_escaped(self):
        self.assertEqual(
            v.printable({"a": ["x\x07\ud800y\n", 1, None]}), {"a": ["x\\x07\\ud800y\n", 1, None]}
        )

    def test_unexpected_error_becomes_a_row(self):
        rules = Path(tempfile.mkdtemp())
        self.addCleanup(lambda: __import__("shutil").rmtree(rules, ignore_errors=True))
        (rules / "r.yml").write_text("name: odd\n")
        row = v.unchecked_rule_row(rules / "r.yml", 1, rules, rules, ValueError("boom\nx"))
        self.assertEqual((row["status"], v.issue_codes(row)), ("ERROR", ["RULE_NOT_CHECKED"]))
        self.assertIn("ValueError: boom x", row["notes_detail"])
        self.assertIn("RULE_NOT_CHECKED", v.ERROR_BY_CODE)

    def test_source_that_is_not_an_object(self):
        sample = Path(tempfile.mkdtemp()) / "s.json"
        self.addCleanup(lambda: __import__("shutil").rmtree(sample.parent, ignore_errors=True))
        sample.write_text('{"hits": {"hits": [{"_source": [1]}]}}')
        self.assertIn("not a JSON object", v.load_sample_documents(sample)[2])

    def test_rules_without_a_name_are_not_duplicates(self):
        rows = [
            {"rule_name": "x", "rule_file": f"{d}/x.yml", "path": f"rules/{d}/x.yml", "status": "PASS", "notes": "", "notes_detail": ""}
            for d in "ab"
        ]
        v.add_cross_rule_issues(rows, {"rules/a/x.yml", "rules/b/x.yml"})
        self.assertEqual([r["status"] for r in rows], ["PASS", "PASS"])
        v.add_cross_rule_issues(rows)
        self.assertEqual([r["status"] for r in rows], ["ERROR", "ERROR"])


def mock_env(values: dict):
    from unittest import mock

    return mock.patch.dict(os.environ, values)


@unittest.skipUnless(HAVE_YAML, "PyYAML not installed (runs inside the ElastAlert2 image)")
class YamlTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(lambda: __import__("shutil").rmtree(self.tmp, ignore_errors=True))

    def write(self, name, text):
        path = self.tmp / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(textwrap.dedent(text), encoding="utf-8")
        return path

    def codes(self, path):
        return {code for _s, code, _d in v.check_rule_preflight(path.read_text(), [], self.tmp, rule_path=path)}

    def test_missing_alert_is_error(self):
        rule = self.write("r.yml", "name: r\ntype: any\nindex: x\n")
        issues = v.check_rule_preflight(rule.read_text(), [], self.tmp, rule_path=rule)
        self.assertIn(("error", "ALERT_MISSING"), {(s, c) for s, c, _ in issues})

    def test_import_provides_alert_and_filters_are_merged(self):
        self.write("base/common.yaml", "alert:\n  - debug\nfilter:\n  - match_phrase: {m: 'a|b'}\n")
        rule = self.write("r.yml", "import: base/common.yaml\nname: r\ntype: any\nindex: x\nfilter:\n  - term: {level: ERROR}\n")
        codes = self.codes(rule)
        self.assertNotIn("ALERT_MISSING", codes)
        self.assertIn("FILTER_SPECIAL_CHAR", codes)  # filter from the imported file is checked

    def test_missing_import_is_load_error(self):
        rule = self.write("r.yml", "import: nope.yaml\nname: r\ntype: any\nindex: x\nalert: [debug]\n")
        self.assertEqual(self.codes(rule), {"LOAD_ERROR"})

    def test_alert_only_copy_keeps_only_log_alerter(self):
        rule = self.write(
            "rules/r.yml",
            """\
            name: r
            type: any
            index: x
            alert:
            - custom_filters.file_log_alerter.FileLogAlerter:
                log_severity: CRITICAL
            - email
            - slack
            email: ["ops@example.com"]
            """,
        )
        selected = v.select_custom_alerters(v.load_rule_data(rule)["alert"], [LOG_ALERTER])
        copy, error = v.write_rule_copy(rule, selected)
        self.addCleanup(lambda: copy and copy.exists() and copy.unlink())
        self.assertEqual(error, "")
        data = __import__("yaml").safe_load(copy.read_text())
        self.assertEqual(
            data["alert"],
            [{"custom_filters.file_log_alerter.FileLogAlerter": {"log_severity": "CRITICAL"}}],
        )
        self.assertEqual(data["name"], "r")

    def test_copy_uses_imported_alerts_and_is_enabled(self):
        self.write("shared.config", "alert:\n- custom_filters.file_log_alerter.FileLogAlerter\n- email\nname: From import\n")
        rule = self.write("rules/r.yml", "import: ../shared.config\ntype: any\nindex: x\nis_enabled: false\n")
        data = v.load_rule_data(rule)
        self.assertEqual(v.rule_display_name(data, rule.read_text(), "r"), "From import")
        self.assertTrue(v.is_disabled(data))
        for alerters, kept in ((v.select_custom_alerters(data["alert"], [LOG_ALERTER]), 1), (None, 2)):
            copy, error = v.write_rule_copy(rule, alerters)
            self.addCleanup(copy.unlink)
            merged = v.load_rule_data(copy)
            self.assertEqual((error, merged["is_enabled"], len(merged["alert"])), ("", True, kept))

    def test_read_only_rules_folder(self):
        from unittest import mock

        rule = self.write("rules/r.yml", "name: r\ntype: any\nindex: x\nis_enabled: false\nalert: [debug]\n")
        with mock.patch.object(Path, "write_text", side_effect=OSError(30, "Read-only file system")):
            copy, error = v.write_rule_copy(rule, None)
        self.assertIsNone(copy)
        self.assertIn("Read-only file system", error)
        self.assertIn("must be writable", error)

    def test_names(self):
        for text, name in (
            ("name: ' a b '\n", "a b"), ("name: 5\n", "5"), ("type: any\nx:\n  name: nested\n", "stem"),
            ("name: 'broken yaml' # c\nx: [\n", "'broken yaml' # c".split(" #")[0]), ("x: [\n", "stem"),
        ):
            rule = self.write("stem.yml", text)
            self.assertEqual(v.rule_display_name(v.load_rule_data(rule), text, "stem"), name, text)

    def test_config_settings_are_rule_defaults(self):
        config = self.write("config.yaml", "timestamp_field: event_time\naggregation: {minutes: 5}\n")
        self.assertEqual(v.config_defaults(config)["timestamp_field"], "event_time")
        self.assertEqual(v.config_defaults(self.write("bad.yaml", "a: [\n")), {})
        self.assertEqual(v.config_defaults(self.write("list.yaml", "- a\n")), {})

    def test_validate_rule_never_runs_full_alert_list(self):
        """End to end with a stub elastalert-test-rule that records what it ran."""
        repo = self.tmp
        filters = repo / "custom_filters"
        filters.mkdir()
        (filters / "file_log_alerter.py").write_text(
            "from elastalert.alerts import Alerter\n"
            "DEFAULT_LOG_PATH_ENV = 'FILE_ALERT_LOG_PATH'\n"
            "class FileLogAlerter(Alerter):\n    pass\n"
        )
        rule = self.write(
            "rules/r.yml",
            """\
            name: r
            type: any
            index: x
            filter:
            - term: {level: CRITICAL}
            alert:
            - custom_filters.file_log_alerter.FileLogAlerter: {log_severity: CRITICAL}
            - email
            email: ["ops@example.com"]
            """,
        )
        self.write("validate/r/sample/one.json", '[{"@timestamp": "2026-01-01T00:00:00Z", "level": "CRITICAL"}]')
        self.write("validate/r/expect/one.json", '["[CRITICAL] RULE=r"]')
        record = repo / "calls.jsonl"
        stub = self.write(
            "stub_test_rule.py",
            f"""\
            import json, os, sys, yaml
            rule_file = sys.argv[-1]
            with open({str(record)!r}, "a") as fh:
                fh.write(json.dumps({{"argv": sys.argv[1:], "alert": yaml.safe_load(open(rule_file)).get("alert")}}) + "\\n")
            if "--alert" in sys.argv:
                with open(os.environ["FILE_ALERT_LOG_PATH"], "a") as log:
                    log.write("[CRITICAL] RULE=r\\n")
            """,
        )
        wrapper = repo / "elastalert-test-rule"
        wrapper.write_text(f"#!/bin/sh\nexec {sys.executable} {stub} \"$@\"\n")
        wrapper.chmod(0o755)
        old_bin = v.TEST_RULE_BIN
        v.TEST_RULE_BIN = str(wrapper)
        self.addCleanup(setattr, v, "TEST_RULE_BIN", old_bin)

        alerters = v.discover_custom_alerters(filters)
        config = v.prepare_offline_config(repo, repo)
        result = v.validate_rule(rule, 1, repo / "rules", repo / "validate", repo, 60, config, alerters)

        calls = [json.loads(line) for line in record.read_text().splitlines()]
        alert_runs = [c for c in calls if "--alert" in c["argv"]]
        self.assertEqual(len(alert_runs), 1)
        self.assertNotIn("email", json.dumps(alert_runs[0]["alert"]))
        self.assertIn("--stop-error", alert_runs[0]["argv"])
        self.assertEqual(result["status"], "PASS", result)
        self.assertEqual(list((repo / "rules").glob(v.ALERT_ONLY_PREFIX + "*")), [])


if __name__ == "__main__":
    unittest.main()
