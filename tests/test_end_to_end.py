"""The whole validator on small rule repositories, with the real ElastAlert.

Skipped where ElastAlert is not installed; inside the ElastAlert2 image
everything runs. PROBES: rules whose right status is known. ODD_RULES: files
that must not stop the run or break a report file.
"""

import importlib.util
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
VALIDATOR = ROOT / "validator" if (ROOT / "validator" / "validate_rules.py").is_file() else ROOT / "scripts"
TS = "2026-01-05T10:00:00Z"
LOG_ALERTER = "custom_filters.file_log_alerter.FileLogAlerter"

MODULES = {
    "file_log_alerter.py": """
import os
from elastalert.alerts import Alerter
DEFAULT_LOG_PATH_ENV = "FILE_ALERT_LOG_PATH"


class FileLogAlerter(Alerter):
    required_options = frozenset(["file_log_severity"])

    def alert(self, matches):
        with open(os.environ[DEFAULT_LOG_PATH_ENV], "a") as handle:
            for match in matches:
                handle.write("[%s] RULE=%s | host=%s\\n" % (self.rule["file_log_severity"], self.rule["name"], match["host"]))

    def get_info(self):
        return {}
""",
    "__init__.py": "from custom_filters.file_log_alerter import FileLogAlerter\n",
    "team_log.py": """
import os
from elastalert.alerts import Alerter as Base
TEAM_LOG_PATH_ENV = "TEAM_LOG"


class TeamLog(Base):
    def alert(self, matches):
        with open(os.environ[self.rule.get("team_log_path_env", TEAM_LOG_PATH_ENV)], "a") as handle:
            handle.write("team %s\\n" % self.rule["name"])

    def get_info(self):
        return {}
""",
    "broken.py": "import not_installed_here\n\n\nclass BrokenAlerter(object):\n    pass\n",
}


def doc(**fields):
    return [{"@timestamp": TS, **fields}]


def rule(filters="  - term: {level: error}", alert="alert: [debug]", extra="", name="name: {stem}\n", rtype="any"):
    return f"{name}type: {rtype}\nindex: {{stem}}-*\n{extra}filter:\n{filters}\n{alert}\n"


def alerter(name):
    return f"alert:\n  - {name}"


ERROR_DOC = doc(level="error", host="h1")
ONE = {"alerts": 1}
NONE = {"alerts": 0}
SEVERITY = "file_log_severity: MAJOR\n"

# stem: (status, rule text, {sample name: (documents, expect)})
PROBES = {
    # Filters: correct rules, checked on documents the engine returns.
    "keyword_term": ("PASS", rule("  - term: {level.keyword: error}"), {"s": (doc(level="error"), ONE)}),
    "keyword_terms": ("PASS", rule("  - terms: {level.keyword: [error, fatal]}"), {"s": (doc(level="error"), ONE)}),
    "object_array": ("PASS", rule("  - term: {items.name: disk}"), {"s": (doc(items=[{"name": "disk"}, {"name": "cpu"}]), ONE)}),
    "dotted_key": ("PASS", rule("  - term: {k8s.labels.app: web}"), {"s": (doc(k8s={"labels.app": "web"}), ONE)}),
    "boolean_text": ("PASS", rule('  - term: {active: "true"}'), {"s": (doc(active=True), ONE)}),
    "wildcard_word": ("PASS", rule('  - wildcard: {message: "timeo*"}'), {"s": (doc(message="connection timeout now"), ONE)}),
    "prefix_word": ("PASS", rule("  - prefix: {message: timeo}"), {"s": (doc(message="connection timeout now"), ONE)}),
    "exists_empty": ("PASS", rule("  - exists: {field: user}"), {"s": (doc(user=""), ONE)}),
    "match_fuzzy": ("PASS", rule("  - match: {message: {query: timeot, fuzziness: AUTO}}"), {"s": (doc(message="timeout"), ONE)}),
    "ip_range": ("PASS", rule("  - term: {src_ip: 10.0.0.0/8}"), {"s": (doc(src_ip="10.1.2.3"), ONE)}),
    "index_name": ("PASS", rule("  - term: {_index: app-1}"), {"s": (doc(message="x"), ONE)}),
    "number_range": ("PASS", rule("  - range: {status: {gte: 500}}"), {"hi": (doc(status=503), ONE), "lo": (doc(status=200), NONE)}),
    "must_not": (
        "PASS",
        rule("  - bool:\n      must: [{{term: {{level: error}}}}]\n      must_not: [{{term: {{env: test}}}}, {{match_phrase: {{message: health check}}}}]".replace("{{", "{").replace("}}", "}")),
        {"prod": (doc(level="error", env="prod", message="disk failed"), ONE), "test": (doc(level="error", env="test"), NONE),
         "noise": (doc(level="error", env="prod", message="health check failed"), NONE)},
    ),
    "wrong_field": ("ERROR", rule("  - term: {levle: error}"), {"s": (doc(level="error"), ONE)}),
    "wrong_field_keyword": ("ERROR", rule("  - term: {levle.keyword: error}"), {"s": (doc(level="error"), ONE)}),
    "wrong_value": ("ERROR", rule("  - term: {level.keyword: fatal}"), {"s": (doc(level="error"), ONE)}),
    # query_string
    "wildcard_inside": ("PASS", rule("  - query_string: {query: 'host:web-*.example.com OR pod:app-*-prod'}"), {}),
    "wildcard_leading": ("ERROR", rule("  - query_string: {query: 'level:error -*timeout'}"), {}),
    "operator_at_end": ("ERROR", rule("  - query_string: {query: 'level:error AND'}"), {}),
    "two_colons": ("ERROR", rule("  - query_string: {query: 'time:12:30'}"), {}),
    # Secrets
    "secret_words": ("PASS", rule(extra='description: "Bearer authentication problems"\nalert_subject: "Basic monitoring alert"\n', name="name: Token validation failures\n"), {}),
    "secret_header": ("ERROR", rule(alert="alert: [post]", extra='http_post_url: http://h/x\nhttp_post_headers: {X-Auth: "Bearer abcdef0123456789abcdef"}\n'), {}),
    "secret_dollar": ("ERROR", rule(extra="kibana_password: 'S3cr$et!pass'\n"), {}),
    # Imports, names and copies
    "import_settings": ("PASS", "import: ../base/base.config\n" + rule(name=""), {"s": ([{"event_time": TS, "level": "error"}], ONE)}),
    "import_same_name_a": ("ERROR", "import: ../base/name.config\n" + rule(name=""), {}),
    "import_same_name_b": ("ERROR", "import: ../base/name.config\n" + rule(name=""), {}),
    "import_log_alerter": ("PASS", "import: ../base/log.config\n" + rule(alert="", extra=SEVERITY), {"s": (ERROR_DOC, {"alerts": 1, "log": ["[MAJOR] RULE=import_log_alerter | host=h1"]})}),
    "no_name": ("PASS", rule(name=""), {"s": (ERROR_DOC, ONE)}),
    "no_name_log": ("PASS", rule(name="", alert=alerter(LOG_ALERTER), extra=SEVERITY), {"s": (ERROR_DOC, {"alerts": 1, "log": ["[MAJOR] RULE=<*>no_name_log | host=h1"]})}),
    "one/no_name_twice": ("PASS", rule(name=""), {}),
    "two/no_name_twice": ("PASS", rule(name="").replace("{stem}-*", "other-*"), {}),
    # Alerters
    "comment_alerter": ("PASS", rule(alert=f"alert:\n  - debug\n  # - {LOG_ALERTER}"), {"s": (ERROR_DOC, ONE)}),
    "reexported": ("PASS", rule(alert=alerter("custom_filters.FileLogAlerter"), extra=SEVERITY), {"s": (ERROR_DOC, {"alerts": 1, "log": ["[MAJOR] RULE=reexported | host=h1"]})}),
    "other_base": ("PASS", rule(alert=alerter("custom_filters.team_log.TeamLog")), {"s": (ERROR_DOC, {"alerts": 1, "log": ["team other_base"]})}),
    "variable_option": ("PASS", rule(alert=alerter("custom_filters.team_log.TeamLog: {team_log_path_env: OTHER_LOG}")), {"s": (ERROR_DOC, {"alerts": 1, "log": ["team variable_option"]})}),
    "missing_alerter": ("ERROR", rule(alert=alerter("custom_filters.nope.NopeAlerter")), {}),
    "broken_module": ("ERROR", rule(alert=alerter("custom_filters.broken.BrokenAlerter")), {}),
    # Disabled rules
    "disabled_sample": ("PASS", rule(extra="is_enabled: false\n"), {"s": (ERROR_DOC, ONE)}),
    "disabled_log": ("PASS", rule(alert=alerter(LOG_ALERTER), extra="is_enabled: false\n" + SEVERITY), {"s": (ERROR_DOC, {"alerts": 1, "log": ["[MAJOR] RULE=disabled_log | host=h1"]})}),
    "pair_on": ("PASS", rule().replace("{stem}-*", "pair-*"), {}),
    "pair_off": ("PASS", rule(extra="is_enabled: false\n").replace("{stem}-*", "pair-*"), {}),
    # Rule settings
    "blacklist_only": ("PASS", "name: {stem}\ntype: blacklist\nindex: {stem}-*\ncompare_key: user\nblacklist: [root]\nfilter: []\nalert: [debug]\n", {}),
    "cluster_a": ("PASS", rule(extra="es_host: a\nes_port: 9200\n").replace("{stem}-*", "cluster-*"), {}),
    "cluster_b": ("PASS", rule(extra="es_host: b\nes_port: 9200\n").replace("{stem}-*", "cluster-*"), {}),
    "same_logic_a": ("WARN", rule().replace("{stem}-*", "same-*"), {}),
    "same_logic_b": ("WARN", rule().replace("{stem}-*", "same-*"), {}),
}

ODD = "name: odd {stem}\nfilter:\n  - term: {level: error}\ntype: any\nindex: {stem}-*\nalert: [debug]\n"
ODD_SAMPLE = [{"@timestamp": TS, "level": "error", "200": "x"}]
# stem: (rule text or bytes, sample or None)
ODD_RULES = {
    "name_control": (ODD.replace("name: odd {stem}", 'name: "a\\x07b"'), None),
    "name_escape": (ODD.replace("name: odd {stem}", 'name: "a\\e[31mb"'), None),
    "name_surrogate": (ODD.replace("name: odd {stem}", 'name: "a\\ud800b"'), None),
    "name_list": (ODD.replace("name: odd {stem}", "name: [a, b]"), None),
    "filter_mixed_keys": (ODD.replace("- term: {level: error}", "- bool: {1: x, must: [{term: {a: b}}], yes: z}"), None),
    "filter_number_field": (ODD.replace("{level: error}", "{200: x}"), ODD_SAMPLE),
    "filter_text": (ODD.replace("filter:\n  - term: {level: error}", "filter: 'level:error'"), ODD_SAMPLE),
    "filter_loop": (ODD.replace("filter:\n  - term: {level: error}", "filter: &a\n  - *a"), None),
    "alert_number": (ODD.replace("alert: [debug]", "alert:\n  - 1: {x: y}"), None),
    "alert_text_args": (ODD + "alert_text: x\nalert_text_args: level\n", ODD_SAMPLE),
    "import_number": (ODD + "import: 5\n", None),
    "import_mapping": (ODD + "import: {a: b}\n", None),
    "two_documents": (ODD + "---\nname: second\n", None),
    "empty": ("", None),
    "binary": (bytes(range(256)), None),
    "sample_surrogate": (ODD + "alert_text: '{0}'\nalert_text_args: [m]\n", [{**ODD_SAMPLE[0], "m": "x\ud800y\x01"}]),
    "sample_number": (ODD, 5),
    "sample_nulls": (ODD, [None, 1]),
    "sample_source_list": (ODD, {"hits": {"hits": [{"_source": [1, 2]}]}}),
    "settings_text": (ODD + "run_every: 5\nbuffer_time: {minutes: x}\nmax_query_size: '9'\n", None),
}


@unittest.skipUnless(importlib.util.find_spec("elastalert"), "ElastAlert not installed (runs inside the ElastAlert2 image)")
class EndToEndTests(unittest.TestCase):
    def setUp(self):
        self.repo = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.repo, ignore_errors=True)

    def write(self, name, content):
        path = self.repo / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content if isinstance(content, bytes) else content.encode("utf-8"))

    def run_validator(self):
        env = {k: val for k, val in os.environ.items() if not k.startswith(("VALIDATE_", "CUSTOM_", "GITHUB_"))}
        env.update(CUSTOM_MODULES_DIR=str(self.repo / "modules"), PYTHONPATH=str(self.repo / "modules"), VALIDATE_JOBS="4")
        env["CUSTOM_FILTERS_DIR"] = str(self.repo / "modules/custom_filters")
        proc = subprocess.run(
            [sys.executable, str(VALIDATOR / "validate_rules.py"), "--schema-tests-dir", "/none", "--report-dir", "report"],
            cwd=self.repo, env=env, capture_output=True, text=True, timeout=300, check=False,
        )
        report = self.repo / "report"
        self.assertTrue((report / "validation-report.json").is_file(), proc.stderr[-2000:])
        # Every report file is written and readable, and no temporary rule copy is left.
        ET.parse(report / "validation-junit.xml")
        for name in ("validation-report.html", "validation-summary.html", "validation-report.csv", "validation-report.md"):
            self.assertGreater((report / name).stat().st_size, 0, name)
        self.assertEqual([p.name for p in (self.repo / "rules").rglob(".*")], [])
        return {r["rule_file"]: r for r in json.loads((report / "validation-report.json").read_text())["rules"]}

    def test_rules_with_a_known_status(self):
        for name, source in MODULES.items():
            self.write(f"modules/custom_filters/{name}", source)
        self.write("base/base.config", "name: Imported name\ntimestamp_field: event_time\n")
        self.write("base/name.config", "name: Same imported name\n")
        self.write("base/log.config", f"alert:\n  - {LOG_ALERTER}\n  - email\nemail: a@example.com\n")
        for path, (_status, text, samples) in PROBES.items():
            stem = Path(path).name
            self.write(f"rules/{path}.yml", text.replace("{stem}", stem))
            for sample, (documents, expect) in samples.items():
                self.write(f"validate/{stem}/sample/{sample}.json", json.dumps(documents))
                self.write(f"validate/{stem}/expect/{sample}.json", json.dumps(expect))
        rows = self.run_validator()
        self.assertEqual(sorted(rows), sorted(f"{path}.yml" for path in PROBES))
        wrong = [
            f"{path}: {rows[f'{path}.yml']['status']} instead of {status}: {rows[f'{path}.yml']['notes']} | {rows[f'{path}.yml']['notes_detail']}"
            for path, (status, _text, _samples) in PROBES.items()
            if rows[f"{path}.yml"]["status"] != status
        ]
        self.assertEqual(wrong, [])
        self.assertEqual(rows["import_settings.yml"]["rule_name"], "Imported name")
        self.assertIn("DUPLICATE_RULE_NAME", rows["import_same_name_a.yml"]["notes"])
        self.assertIn("CUSTOM_ALERTER_MISSING", rows["missing_alerter.yml"]["notes"])
        self.assertIn("not_installed_here", rows["broken_module.yml"]["notes_detail"])
        self.assertIn("is_enabled is false", rows["disabled_sample.yml"]["notes_detail"])

    def test_odd_rules_never_stop_the_report(self):
        self.write("rules/good.yml", "name: good\ntype: any\nindex: good-*\nfilter:\n  - term: {a: b}\nalert: [debug]\n")
        for stem, (text, sample) in ODD_RULES.items():
            self.write(f"rules/{stem}.yml", text if isinstance(text, bytes) else text.replace("{stem}", stem))
            if sample is not None:
                self.write(f"validate/{stem}/sample/s.json", json.dumps(sample))
                self.write(f"validate/{stem}/expect/s.json", json.dumps(ONE))
        rows = self.run_validator()
        self.assertEqual(len(rows), len(ODD_RULES) + 1)
        self.assertEqual(rows["good.yml"]["status"], "PASS")
        passed = {name[:-4] for name, row in rows.items() if row["status"] == "PASS"} - {"good"}
        self.assertEqual(passed, {"filter_mixed_keys", "filter_number_field", "sample_surrogate"})
        self.assertIn("RULE_NAME_CONTROL_CHAR", rows["name_surrogate.yml"]["notes"])


if __name__ == "__main__":
    unittest.main()
