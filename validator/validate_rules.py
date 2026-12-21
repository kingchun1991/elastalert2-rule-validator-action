#!/usr/bin/env python3
"""Validate ElastAlert2 rules offline inside the ElastAlert2 container image.

Nothing is sent: no Elasticsearch connection and no alerts. Rules are run
against sample documents and the result is compared with expected output.
Every ElastAlert process the validator starts runs with an offline guard
(OFFLINE_GUARD below): socket connections and name lookups to other hosts
raise an error, and `new_term` rules start with an empty term history instead
of querying the cluster. This holds even when the job has network access (a
GitLab runner) and a rule or config.yaml names a real cluster.

Repository layout expected:
  rules/<rulename>.yml | rules/<rulename>.yaml
  validate/<rulename>/sample/<file>.json   (sample documents, the mock data)
  validate/<rulename>/expect/<file>.json   (expected output for that sample)

The report Rule Name column uses the top-level `name:` field from the rule YAML
(falling back to the filename stem when it is missing), so versioned rule names
are shown as configured. Test data is still looked up under the filename stem.

Per rule:
  1. Preflight checks (rule file merged with its `import:` files, as ElastAlert
     does): malformed YAML, `alert:` present and well formed, special
     characters in the rule name, query-type-aware filter checks, and dotted
     custom alerters resolved against the overlaid production filters.
  2. Schema check: `elastalert-test-rule --schema-only <rule>`. ElastAlert
     requires `type`, `index` and `alert`, so a missing `alert:` key FAILs.
  3. Load check: loads the rule type and enhancements and resolves every
     alerter class and its required options, WITHOUT creating the alerter.
     Steps 2 and 4 never load alerters, so without this a rule such as
     `email` with no `email:` option would pass here and fail in production.
  4. Offline sample run for every sample file:
       `elastalert-test-rule --data <sample> --formatted-output --stop-error <rule>`
     ElastAlert's mock search returns every sample document inside the time
     range and ignores the rule `filter:`. The validator therefore simulates
     the common query types (term, terms, match, match_phrase, range, exists,
     prefix, wildcard, regexp, bool) first and removes the documents
     Elasticsearch would certainly not return - so a wrong field name or value
     gives 0 alerts. Uncertain cases and other query types (query_string,
     script, ...) keep the document.
  5. Compare against expected output when an expect/ file exists. Fields that
     change on every run (@timestamp, time_taken, silence `until`,
     `alert_time`) are ignored.

What is compared:
  * Rules without a file-log alerter run in ElastAlert's debug mode: no
    alerter is created. The compared output is ElastAlert's run summary,
    {"writeback": {"elastalert_status": {rule_name, starttime, endtime, hits,
    matches}}}, plus `silence` when the rule matched (re-alert window): counts,
    not text. `hits` is always 0 offline (ElastAlert counts hits inside the
    search call that the test replaces), so `matches` is the number to assert.
  * Rules with a production file-log alerter (discovered from the overlaid
    custom_filters/, no hardcoded names): the run uses `--alert` on a
    temporary copy of the rule whose `alert:` keeps ONLY that alerter, with its
    log path/dir environment variables pointing to a temp directory. Email,
    Slack, HTTP and other alerters of the rule are never run. The compared
    output is the captured log file. Expect files may contain a JSON array of
    log-line strings or raw text lines. A `TS=<DETECTED_TS>` placeholder (or
    `TS={detected_ts}`) matches the volatile runtime detected timestamp.

Severity:
  * ERROR: schema/YAML errors, load errors, high-load queries and settings
    (leading wildcards, `.*` regexps, scripts, no filter, broad index, short
    run_every, large buffer_time/max_query_size), empty or invalid alert list,
    custom alerter not found (VALIDATE_MISSING_CUSTOM_ALERTER=error, default),
    query_string syntax errors, expected output mismatch, run errors.
  * WARN: rule-name characters (VALIDATE_RULE_NAME_CHARS=warn, default), filter
    text that Elasticsearch does not match literally, sample output without an
    expect file. Samples still run for WARN rules, so a mismatch is never hidden
    behind a warning.

Schema/unit self-tests:
  schema-tests/cases.json lists positive and negative rule fixtures. Each
  fixture asserts the expected validator status and diagnostic, without
  putting intentionally invalid rules in rules/. They run when self-tests are
  on (action input self-tests or debug, GitLab VALIDATE_DEBUG /
  ELASTALERT2_SELF_TESTS). "expect_status_by_policy" gives the status a case
  expects under a VALIDATE_RULE_NAME_CHARS / VALIDATE_MISSING_CUSTOM_ALERTER
  value, so the same cases pass whatever the policy.

Multiple sample files:
  Each sample file is executed in its own elastalert-test-rule invocation.
  Expected output is paired as follows:
    - expect/<sample-stem>.json for a sample named sample/<sample-stem>.json
    - otherwise expect files and samples are paired in sorted order when the
      counts match
    - a single expect file that matches no sample stem, with multiple samples,
      is an aggregated expectation: all sample outputs are concatenated and
      compared with it

Exit code: 1 if any rule has an ERROR or any schema self-test fails; 2 if
nothing could be checked (rules directory missing or empty, or an invalid
VALIDATE_* setting); 0 otherwise. WARN rules do not fail the job. The JSON
summary field `deploy_allowed` is true when there is no ERROR: the validator
deploys nothing, so use it to gate your own deploy job.

Only Python standard library modules are used (PyYAML and ElastAlert come
from the image), so no extra OS packages are required in the ElastAlert2 image.
"""

from __future__ import annotations

import argparse
import ast
import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path

TEST_RULE_DEFAULT = "elastalert-test-rule"
TEST_RULE_BIN = os.environ.get("ELASTALERT_TEST_RULE_BIN", TEST_RULE_DEFAULT)
MAX_CELL = 200
DEBUG = os.environ.get("VALIDATE_DEBUG", "").strip().lower() in ("1", "true", "yes", "on")

# Prepended to every Python program the validator runs with ElastAlert
# (elastalert-test-rule and the load checks). The job may have network access
# (GitLab runners do) and a rule or config.yaml may name a production cluster:
#   * socket connections (except Unix sockets) and lookups of other host names
#     fail, so no query and no alert can leave the process;
#   * NewTermsRule would query the cluster for 30 days of terms when the rule
#     loads; offline it starts with no history instead.
OFFLINE_GUARD = r'''
import socket as _vsock
_V_MSG = "network access is disabled during offline rule validation"
_v_connect = _vsock.socket.connect
_v_connect_ex = _vsock.socket.connect_ex
def _v_guard_connect(self, address):
    if self.family == getattr(_vsock, "AF_UNIX", object()):
        return _v_connect(self, address)
    raise OSError(_V_MSG)
def _v_guard_connect_ex(self, address):
    if self.family == getattr(_vsock, "AF_UNIX", object()):
        return _v_connect_ex(self, address)
    raise OSError(_V_MSG)
_vsock.socket.connect = _v_guard_connect
_vsock.socket.connect_ex = _v_guard_connect_ex
_v_getaddrinfo = _vsock.getaddrinfo
def _v_guard_getaddrinfo(host, *args, **kwargs):
    name = host.decode() if isinstance(host, bytes) else host
    if name in (None, "", "localhost", "127.0.0.1", "::1"):
        return _v_getaddrinfo(host, *args, **kwargs)
    raise _vsock.gaierror(_V_MSG)
_vsock.getaddrinfo = _v_guard_getaddrinfo
def _v_lookup(real):
    def lookup(name, *args, **kwargs):
        if name in ("localhost", "127.0.0.1", "::1"):
            return real(name, *args, **kwargs)
        raise _vsock.gaierror(_V_MSG)
    return lookup
_vsock.gethostbyname = _v_lookup(_vsock.gethostbyname)
_vsock.gethostbyname_ex = _v_lookup(_vsock.gethostbyname_ex)
try:
    from elastalert import ruletypes as _v_ruletypes
    def _v_no_term_history(self, args=None):
        for field in self.fields:
            self.seen_values.setdefault(tuple(field) if isinstance(field, list) else field, [])
    _v_ruletypes.NewTermsRule.get_all_terms = _v_no_term_history
except Exception:
    pass
'''

TEST_RULE_MAIN = r'''
import sys
try:
    from elastalert.test_rule import main as _v_main
except Exception as exc:
    print("elastalert-test-rule is not available: %s" % exc, file=sys.stderr)
    sys.exit(127)
sys.argv = ["elastalert-test-rule"] + sys.argv[1:]
sys.exit(_v_main())
'''


def test_rule_command(args: list[str]) -> list[str]:
    """elastalert-test-rule with the offline guard (unless a stub binary is set)."""
    if TEST_RULE_BIN != TEST_RULE_DEFAULT:
        return [TEST_RULE_BIN, *args]
    return [sys.executable, "-c", OFFLINE_GUARD + TEST_RULE_MAIN, *args]


# Standardized, short error messages shown in the Notes column as "[CODE] message".
# Detailed diagnostics stay in the report's notes_detail field and Actual Output.
STATUS_ERROR = "ERROR"

# Settings with a value the validator does not know. main() stops with exit
# code 2 and lists them: a typo must not silently fall back to a default.
CONFIG_PROBLEMS: list[str] = []


def _env_choice(name: str, default: str, choices: tuple) -> str:
    raw = os.environ.get(name) or ""
    value = (raw or default).strip().lower()
    if value in choices:
        return value
    CONFIG_PROBLEMS.append(f"{name}={raw!r} is not one of: {', '.join(choices)}")
    return default


def _env_int(name: str, default: int, minimum: int = 0) -> int:
    raw = (os.environ.get(name) or "").strip()
    if not raw:
        return default
    try:
        value = int(raw)
    except ValueError:
        value = None
    if value is None or value < minimum:
        CONFIG_PROBLEMS.append(f"{name}={raw!r} is not a whole number >= {minimum}")
        return default
    return value


# Organisation policies (environment variables / action inputs):
#   VALIDATE_RULE_NAME_CHARS        error | warn (default) | off
#       Characters other than letters, digits, spaces, `_`, `-`, `.` in rule
#       names. Strict ("error") when names feed log parsers or ticket systems.
#   VALIDATE_MISSING_CUSTOM_ALERTER error (default) | warn
#       A dotted custom alerter that cannot be found: ElastAlert would not load
#       the rule, so ERROR unless the modules are deliberately not provided.
RULE_NAME_POLICY = _env_choice("VALIDATE_RULE_NAME_CHARS", "warn", ("error", "warn", "off"))
MISSING_ALERTER_POLICY = _env_choice("VALIDATE_MISSING_CUSTOM_ALERTER", "error", ("error", "warn"))
STATUS_RANK = {STATUS_ERROR: 0, "FAIL": 0, "WARN": 1, "PASS": 2}

# Load limits for the ERROR checks on Elasticsearch/OpenSearch and engine load.
# Agree them per organisation; override with environment variables.
LOAD_LIMITS = {
    "min_run_every_seconds": _env_int("VALIDATE_MIN_RUN_EVERY_SECONDS", 60),
    "max_buffer_time_minutes": _env_int("VALIDATE_MAX_BUFFER_TIME_MINUTES", 60),
    "max_query_size": _env_int("VALIDATE_MAX_QUERY_SIZE", 10000),
}

ERROR_CATALOG = [
    {
        "code": "YAML_PARSE",
        "message": "Invalid YAML syntax",
        "status": "ERROR",
        "meaning": "The rule file is not valid YAML (bad indentation, unterminated quote, invalid anchor, etc.).",
        "fix": "Fix the YAML syntax; the Actual Output column shows the offending line/construct.",
    },
    {
        "code": "YAML_NOT_MAPPING",
        "message": "Rule YAML is not a mapping",
        "status": "ERROR",
        "meaning": "The rule file's top level is not a YAML mapping of rule options.",
        "fix": "Make the rule file a mapping with keys such as `name`, `type`, `index` and `filter`.",
    },
    {
        "code": "RULE_NAME_CONTROL_CHAR",
        "message": "Rule name has control characters",
        "status": "ERROR",
        "meaning": "The rule `name:` contains control characters such as a newline (for example from a `|` block scalar).",
        "fix": "Use a single-line rule `name:`.",
    },
    {
        "code": "RULE_NAME_SPECIAL_CHAR",
        "message": "Rule name has special characters",
        "status": "ERROR" if RULE_NAME_POLICY == "error" else "WARN",
        "meaning": "The rule `name:` contains characters other than letters and digits (any script), spaces, `_`, `-`, `.`. Names are used as keys (silences, writeback, alert routing) and often parsed downstream. Severity: VALIDATE_RULE_NAME_CHARS.",
        "fix": "Rename the rule using only letters, digits, spaces, `_`, `-`, `.`.",
    },
    {
        "code": "FILTER_QUERY_SYNTAX",
        "message": "Filter query syntax error",
        "status": "ERROR",
        "meaning": "A `query_string` filter has an unbalanced quote, parenthesis or range bracket, or an unescaped `/` that opens a regular expression that never closes. Elasticsearch rejects the query, so the rule errors on every run.",
        "fix": "Balance the quotes/brackets, escape reserved characters with `\\` (for example `\\/var\\/log`), or put literal text in double quotes.",
    },
    {
        "code": "FILTER_EXPENSIVE_QUERY",
        "message": "Expensive query (high cluster load)",
        "status": "ERROR",
        "meaning": "The filter uses a query Elasticsearch/OpenSearch evaluates expensively on every run: a leading wildcard (`*error*`, `?rror`), a regexp starting with `.*`, a `script` query (runs per document), `has_child`/`has_parent` joins or `percolate`. Repeated by every rule every run, this loads the cluster.",
        "fix": "Use `term`/`terms` on a keyword field, `match_phrase`, a trailing wildcard (`error*`) or an anchored regexp; move script logic into an ingest pipeline or a stored field.",
    },
    {
        "code": "RULE_NO_FILTER",
        "message": "No filter (fetches every document)",
        "status": "ERROR",
        "meaning": "The rule has no `filter:` and fetches documents, so every document of the index pattern is downloaded on every run - high load on the cluster and on ElastAlert.",
        "fix": "Add a filter; for volume rules use `use_count_query: true` or `use_terms_query: true`, or an aggregation rule type.",
    },
    {
        "code": "RULE_INDEX_TOO_BROAD",
        "message": "Index pattern too broad",
        "status": "ERROR",
        "meaning": "`index` is `*`, `_all` or starts with `*`, so every run searches every index. A cluster wildcard with a named index (`*:app-logs-*`) is allowed.",
        "fix": "Name the index pattern, for example `app-logs-*`.",
    },
    {
        "code": "RULE_RUN_TOO_OFTEN",
        "message": "run_every too short",
        "status": "ERROR",
        "meaning": "`run_every` is below the agreed minimum (VALIDATE_MIN_RUN_EVERY_SECONDS), so the rule queries the cluster more often than allowed.",
        "fix": "Raise `run_every` or remove it to use the config.yaml default.",
    },
    {
        "code": "RULE_QUERY_WINDOW_TOO_LARGE",
        "message": "buffer_time window too large",
        "status": "ERROR",
        "meaning": "`buffer_time` is above the agreed maximum (VALIDATE_MAX_BUFFER_TIME_MINUTES) on a rule that fetches documents, so every run downloads that whole window again.",
        "fix": "Lower `buffer_time`, or use `use_count_query`/`use_terms_query` or an aggregation rule type.",
    },
    {
        "code": "RULE_QUERY_SIZE_TOO_LARGE",
        "message": "max_query_size too large",
        "status": "ERROR",
        "meaning": "`max_query_size` is above the agreed maximum (VALIDATE_MAX_QUERY_SIZE): one query can return that many documents into ElastAlert's memory.",
        "fix": "Lower `max_query_size`, or count instead of fetching (`use_count_query`).",
    },
    {
        "code": "RULE_PLAINTEXT_SECRET",
        "message": "Secret written in the rule",
        "status": "ERROR",
        "meaning": "A password, token, API key or webhook URL is written as plain text in the rule file, so it is stored in git and visible to everyone with access. Checked: option names that hold secrets, credentials in URLs (`user:password@host`), secret URL parameters (`?access_token=`, `?key=`) and `Authorization`/`Bearer` header values. The report shows only where it is and the length, never the value.",
        "fix": "Use an environment variable reference (for example `slack_webhook_url: ${SLACK_WEBHOOK_URL}`) set on the ElastAlert host, and rotate the exposed secret.",
    },
    {
        "code": "RULE_NAME_EMPTY",
        "message": "Rule name is empty",
        "status": "ERROR",
        "meaning": "The rule `name:` field is blank.",
        "fix": "Set a unique, non-empty rule `name:`.",
    },
    {
        "code": "SCHEMA_INVALID",
        "message": "Schema validation failed",
        "status": "ERROR",
        "meaning": "`elastalert-test-rule --schema-only` rejected the rule; the detail names the failing schema property. ElastAlert requires `type`, `index` and `alert`.",
        "fix": "Add/fix the reported field (for example `'index' is a required property`).",
    },
    {
        "code": "LOAD_ERROR",
        "message": "Rule or alerter fails to load",
        "status": "ERROR",
        "meaning": "ElastAlert could not load the rule type or enhancements, could not import an alerter, or an alerter is missing required options, so production ElastAlert would not load the rule. Neither `--schema-only` nor a sample run in debug mode loads alerters, so this is checked separately, without creating the alerter or sending anything.",
        "fix": "Add the missing option(s) or fix the module path shown in Actual Output. Options defined only in the production `config.yaml` count if that file is passed with --config (input config-file).",
    },
    {
        "code": "ALERT_MISSING",
        "message": "Alert block missing",
        "status": "ERROR",
        "meaning": "The rule has no `alert:` key. ElastAlert's schema requires it, so this always appears together with SCHEMA_INVALID.",
        "fix": "Add an `alert:` block, for example `alert: [email]` with its options.",
    },
    {
        "code": "ALERT_EMPTY",
        "message": "Alert block is empty",
        "status": "ERROR",
        "meaning": "The `alert:` field is null, empty, `[]`, `{}` or an empty string, so the rule would silently produce no alerts after upgrade.",
        "fix": "Configure at least one alerter, for example `alert: [email]` with its options.",
    },
    {
        "code": "ALERT_ENTRY_INVALID",
        "message": "Alert entry is invalid",
        "status": "ERROR",
        "meaning": "An `alert:` list entry is malformed (empty mapping, multiple alerters, non-mapping options, invalid type or empty alerter name).",
        "fix": "Use one alerter per mapping: `- <alerter>: {option: value}`.",
    },
    {
        "code": "DUPLICATE_RULE_NAME",
        "message": "Rule name used twice",
        "status": "ERROR",
        "meaning": "Two rule files have the same `name:`. ElastAlert refuses to load duplicate names (\"Duplicate rule named ...\"), which typically happens when a rule is copied to make a new one.",
        "fix": "Give each rule a unique `name:`.",
    },
    {
        "code": "EXPECT_INVALID",
        "message": "Expect file cannot be checked",
        "status": "ERROR",
        "meaning": "The expect file is malformed (for example `alerts` is not a number), asks for log-line patterns on a rule without a file-log alerter, or asserts alerts on an aggregation rule (aggregated alerts are never sent in an offline run).",
        "fix": "Use `{\"alerts\": N}` / `{\"matches\": N}` for any rule; use log-line patterns only for rules with a file-log alerter.",
    },
    {
        "code": "EXPECT_NO_SAMPLE",
        "message": "Expect data without sample",
        "status": "ERROR",
        "meaning": "Expected-output files exist under `validate/<rule>/expect/` but there are no `sample/*.json` files.",
        "fix": "Add sample documents under `validate/<rule>/sample/` or remove the expect files.",
    },
    {
        "code": "EXPECT_MISSING",
        "message": "No expect file paired",
        "status": "ERROR",
        "meaning": "A sample file has no matching expected-output file.",
        "fix": "Add `validate/<rule>/expect/<sample-stem>.json` matching the sample file.",
    },
    {
        "code": "EXPECT_UNPAIRED",
        "message": "Unpaired expect file",
        "status": "ERROR",
        "meaning": "An expected-output file has no matching sample file.",
        "fix": "Add the matching sample file or remove the orphan expect file.",
    },
    {
        "code": "EXPECT_MISMATCH",
        "message": "Expected/actual output mismatch",
        "status": "ERROR",
        "meaning": "The sample did not produce what the expect file says: a different number of alerts or matches, or log lines that do not match the patterns. The rule filter is simulated on the sample first, so a wrong field name or value (for example `levle`) shows up here as 0 alerts.",
        "fix": "Compare the Expected/Actual Output columns; fix the rule logic, or update the expect file if the new behaviour is intended.",
    },
    {
        "code": "RUN_ERROR",
        "message": "Rule execution failed",
        "status": "ERROR",
        "meaning": "`elastalert-test-rule` failed while executing the rule against sample data. Runs use `--stop-error`, so sample documents without the timestamp field and errors raised during the run fail too.",
        "fix": "Fix the reported runtime/configuration error in the rule, sample data or custom filter; every sample document needs the rule's `timestamp_field`.",
    },
    {
        "code": "CUSTOM_ALERTER_MISSING",
        "message": "Custom alerter not found",
        "status": "ERROR" if MISSING_ALERTER_POLICY == "error" else "WARN",
        "meaning": "A dotted custom alerter (`module.Class`) referenced by the rule is not importable here, so ElastAlert would not load the rule. Provide the modules through the custom modules directory (CUSTOM_MODULES_DIR / action input custom-modules-dir). Severity: VALIDATE_MISSING_CUSTOM_ALERTER.",
        "fix": "Check the module/class name, and that the custom modules (for example custom_filters/) are provided to the validator.",
    },
    {
        "code": "FILTER_SPECIAL_CHAR",
        "message": "Filter text not matched literally",
        "status": "WARN",
        "meaning": "A filter value has characters Elasticsearch does not match as written: punctuation that `match`/`match_phrase` analyzers drop (so `a|b` also matches `a b`), `/.../` read as a regex in `query_string`, or `|`/leading `+`/`-` read as operators in `simple_query_string`. `term`, `terms`, `prefix`, `range`, `wildcard` and `regexp` values are not checked.",
        "fix": "For an exact value use `term` on a keyword field; escape or quote the text in `query_string`; otherwise confirm the broader match is intended.",
    },
    {
        "code": "FILTER_COSTLY_QUERY",
        "message": "Costly query",
        "status": "WARN",
        "meaning": "The filter uses an anchored `regexp` or a `fuzzy` query (or a `/regex/` in query_string). These cost more than term/match queries but do not scan every term.",
        "fix": "Prefer `term`, `terms`, `prefix` or `match_phrase` where possible.",
    },
    {
        "code": "ALERT_TEXT_MISSING_FIELD",
        "message": "Alert text has missing values",
        "status": "WARN",
        "meaning": "The alert text (`alert_text_args`/`alert_text_kw`) uses a field that the matching sample documents do not have, so the alert shows `<MISSING VALUE>`.",
        "fix": "Fix the field name in `alert_text_args`/`alert_text_kw`, or add the field to the sample if real documents have it.",
    },
    {
        "code": "RULE_DUPLICATE_LOGIC",
        "message": "Same logic as another rule",
        "status": "WARN",
        "meaning": "Another rule has the same index, type, filter and thresholds: the cluster is queried twice and the same event raises two alerts.",
        "fix": "Merge them into one rule with both alerters, or change the logic if they should differ.",
    },
    {
        "code": "NO_EXPECT",
        "message": "No expect file",
        "status": "WARN",
        "meaning": "Sample data exists but no expect file: the rule runs and the alert/match counts are shown, but nothing is asserted.",
        "fix": "Add `validate/<rule>/expect/<sample-stem>.json`, for example `{\"alerts\": 1}`, or log-line patterns for a file-log alerter.",
    },
    {
        "code": "SAMPLE_NOT_SUPPORTED",
        "message": "Sample test not possible offline",
        "status": "WARN",
        "meaning": "The rule type asks Elasticsearch/OpenSearch to compute an aggregation (metric_aggregation, spike_aggregation, percentage_match, or a custom rule type with an aggregation query). elastalert-test-rule cannot answer an aggregation query from sample documents, so the samples were not run and their expect files not checked. A test that always passed would be false confidence. The static checks still ran.",
        "fix": "Check the thresholds against a test cluster. Remove validate/<rule>/ to clear this warning, or keep it as documentation.",
    },
    {
        "code": "ORPHAN_TEST_DATA",
        "message": "Test data without rule",
        "status": "WARN",
        "meaning": "`validate/<name>/` exists but there is no `rules/<name>.yml`: left behind by a deleted or renamed rule.",
        "fix": "Delete the test data together with the rule, or rename the folder with the rule file.",
    },
]
ERROR_BY_CODE = {entry["code"]: entry for entry in ERROR_CATALOG}


def error_note(code: str) -> str:
    entry = ERROR_BY_CODE.get(code)
    message = entry["message"] if entry else code.replace("_", " ").capitalize()
    return f"[{code}] {message}"


def error_notes(codes: list[str]) -> str:
    unique: list[str] = []
    for code in codes:
        if code not in unique:
            unique.append(code)
    return "; ".join(error_note(code) for code in unique)


def log_debug(message: str) -> None:
    if DEBUG:
        print(f"[DEBUG] {message}", flush=True)


def step(message: str) -> None:
    print(f"[step] {message}", flush=True)


def ok(message: str) -> None:
    print(f"[ok]   {message}", flush=True)


def snippet(text, limit: int = 2000) -> str:
    if isinstance(text, bytes):
        text = text.decode("utf-8", errors="replace")
    value = (text or "").strip()
    if len(value) > limit:
        return value[: limit - 3] + "..."
    return value


def discover_rules(rules_dir: Path) -> list[Path]:
    rules = set()
    for pattern in ("*.yml", "*.yaml"):
        rules.update(
            p
            for p in rules_dir.rglob(pattern)
            if p.is_file() and not p.name.startswith(".ci-alert-only-")
        )
    return sorted(rules, key=lambda p: p.as_posix().lower())


def run_cmd(args: list[str], cwd: Path, timeout: int, env_overrides: dict | None = None) -> dict:
    env = os.environ.copy()
    if env_overrides:
        for key, value in env_overrides.items():
            env[str(key)] = str(value)
            log_debug(f"env {key}={value}")
    pythonpath = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = f"{cwd}{os.pathsep}{pythonpath}" if pythonpath else str(cwd)
    env["PYTHONUTF8"] = "1"
    env["PYTHONIOENCODING"] = "utf-8"
    log_debug(f"cwd={cwd}")
    log_debug("running: " + " ".join(args))
    started = time.time()
    try:
        proc = subprocess.run(
            args,
            cwd=str(cwd),
            env=env,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        elapsed = time.time() - started
        log_debug(f"exit_code={proc.returncode} elapsed={elapsed:.2f}s")
        if proc.stdout.strip():
            log_debug("stdout: " + snippet(proc.stdout))
        if proc.stderr.strip():
            log_debug("stderr: " + snippet(proc.stderr))
        return {
            "command": args,
            "exit_code": proc.returncode,
            "stdout": proc.stdout,
            "stderr": proc.stderr,
            "error": None,
        }
    except FileNotFoundError as exc:
        log_debug(f"command not found: {exc}")
        return {
            "command": args,
            "exit_code": 127,
            "stdout": "",
            "stderr": "",
            "error": f"command not found: {exc}",
        }
    except subprocess.TimeoutExpired as exc:
        log_debug(f"timed out after {timeout}s; partial stdout={snippet(exc.stdout or '')!r} stderr={snippet(exc.stderr or '')!r}")
        return {
            "command": args,
            "exit_code": 124,
            "stdout": "",
            "stderr": "",
            "error": f"timed out after {timeout}s",
        }


def run_test_rule(args: list[str], cwd: Path, timeout: int, env_overrides: dict | None = None) -> dict:
    """Run elastalert-test-rule with the offline guard; report the plain command."""
    result = run_cmd(test_rule_command(args), cwd, timeout, env_overrides)
    result["command"] = [TEST_RULE_BIN, *args]
    return result


def parse_json_lenient(text: str):
    """Return parsed JSON from text, tolerating log noise around the payload."""
    stripped = (text or "").strip()
    if not stripped:
        return None
    try:
        return json.loads(stripped)
    except (ValueError, TypeError):
        pass

    objects = []
    lines_ok = True
    for line in stripped.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            objects.append(json.loads(line))
        except (ValueError, TypeError):
            lines_ok = False
            break
    if lines_ok and objects:
        return objects

    decoder = json.JSONDecoder()
    for idx, char in enumerate(stripped):
        if char in "[{":
            try:
                value, _ = decoder.raw_decode(stripped[idx:])
                return value
            except ValueError:
                continue
    return None


# Fields that change on every run: run time, the wall-clock timestamps of the
# writeback documents, and silence/aggregation times based on "now"
# (writeback["silence"].until for realert, alert_time for aggregation).
VOLATILE_KEYS = {"@timestamp", "time_taken", "until", "alert_time"}


def strip_volatile(value):
    if isinstance(value, dict):
        return {k: strip_volatile(v) for k, v in value.items() if k not in VOLATILE_KEYS}
    if isinstance(value, list):
        return [strip_volatile(v) for v in value]
    return value


def canonical(text: str):
    value = parse_json_lenient(text)
    if value is None:
        return None
    return json.dumps(strip_volatile(value), sort_keys=True, separators=(",", ":"))


def outputs_match(actual_text: str, expected_text: str) -> bool:
    actual_canonical = canonical(actual_text)
    expected_canonical = canonical(expected_text)
    if actual_canonical is not None and expected_canonical is not None:
        return actual_canonical == expected_canonical
    normalize = lambda s: " ".join((s or "").split())
    return normalize(actual_text) == normalize(expected_text)




def _ast_name(node) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        base = _ast_name(node.value)
        return f"{base}.{node.attr}" if base else node.attr
    return ""


def _literal_string(node):
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return None


def _pick_env_constant(constants: dict[str, str], kind: str):
    suffix = f"LOG_{kind}_ENV"
    matches = [
        (name, value)
        for name, value in constants.items()
        if name.upper().endswith(suffix)
    ]
    if kind == "PATH":
        matches = [(name, value) for name, value in matches if "DIR" not in name.upper()]
    else:
        matches = [(name, value) for name, value in matches if "PATH" not in name.upper()]
    if not matches:
        return "", ""
    matches.sort(
        key=lambda item: (
            item[0].upper() not in (f"DEFAULT_{suffix}", suffix),
            item[0].upper(),
        )
    )
    name, value = matches[0]
    return name, value


def resolve_custom_filters_dir(repo_root: Path, override: str | None) -> Path | None:
    candidates: list[Path] = []
    if override:
        candidates.append(Path(override))
    env_dir = os.environ.get("CUSTOM_FILTERS_DIR", "").strip()
    if env_dir:
        candidates.append(Path(env_dir))
    candidates.extend(
        [
            repo_root / "custom_filters",
            repo_root / ".deps" / "modules" / "custom_filters",
        ]
    )
    for candidate in candidates:
        path = candidate if candidate.is_absolute() else repo_root / candidate
        path = path.resolve()
        if path.is_dir():
            return path
    return None


def discover_custom_alerters(filters_dir: Path) -> list[dict]:
    """Inspect a custom alerter package (for example custom_filters/) dynamically.

    Uses ast parsing only (stdlib) to find alerter classes and the default
    log path/dir environment variable names declared by each production filter.
    """
    alerters: list[dict] = []
    if filters_dir is None or not filters_dir.is_dir():
        return alerters

    package = filters_dir.name
    for py_file in sorted(filters_dir.rglob("*.py")):
        if "__pycache__" in py_file.parts:
            continue
        try:
            source = py_file.read_text(encoding="utf-8", errors="replace")
            tree = ast.parse(source, filename=str(py_file))
        except (OSError, SyntaxError) as exc:
            log_debug(f"skipping custom filter {py_file}: {exc}")
            continue

        classes: list[str] = []
        for node in tree.body:
            if not isinstance(node, ast.ClassDef):
                continue
            bases = [_ast_name(base) for base in node.bases]
            base_leaf = [base.rsplit(".", 1)[-1] for base in bases]
            if node.name.endswith("Alerter") or any(b.endswith("Alerter") for b in base_leaf):
                classes.append(node.name)
        if not classes:
            continue

        constants: dict[str, str] = {}
        for node in tree.body:
            targets = []
            value_node = None
            if isinstance(node, ast.Assign):
                targets = [target for target in node.targets if isinstance(target, ast.Name)]
                value_node = node.value
            elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
                targets = [node.target]
                value_node = node.value
            if value_node is None:
                continue
            value = _literal_string(value_node)
            if value is not None:
                for target in targets:
                    constants[target.id] = value

        path_name, path_value = _pick_env_constant(constants, "PATH")
        dir_name, dir_value = _pick_env_constant(constants, "DIR")
        rel_parts = list(py_file.relative_to(filters_dir).with_suffix("").parts)
        if rel_parts and rel_parts[-1] == "__init__":
            rel_parts = rel_parts[:-1]
        module = ".".join([package, *rel_parts])
        alerters.append(
            {
                "module": module,
                "file": py_file.relative_to(filters_dir).as_posix(),
                "classes": classes,
                "log_path_env_name": path_name,
                "log_path_env": path_value,
                "log_dir_env_name": dir_name,
                "log_dir_env": dir_value,
            }
        )
        log_debug(
            f"discovered custom alerter module {module} classes={classes} "
            f"path_env={path_value or '-'} dir_env={dir_value or '-'}"
        )
    return alerters


def extract_alert_block(rule_text: str) -> str:
    lines = (rule_text or "").splitlines()
    start = None
    for idx, line in enumerate(lines):
        if re.match(r"^alert\s*:", line):
            start = idx
            break
    if start is None:
        return ""
    block = [lines[start]]
    for line in lines[start + 1 :]:
        if not line.strip() or line.lstrip().startswith("#"):
            block.append(line)
            continue
        # Indented lines belong to the block, and so do column-0 "- item" lines:
        # YAML allows an indentless sequence under a key ("alert:\n- email"),
        # which is the style used in the ElastAlert documentation.
        if not line[0].isspace() and not re.match(r"-(\s|$)", line):
            break
        block.append(line)
    return "\n".join(block)


def select_custom_alerters(rule_text: str, custom_alerters: list[dict]) -> list[dict]:
    """Return the discovered custom alerters referenced in the rule's alert block.

    A reference with a module path must match the full `module.Class`, so two
    modules that define the same class name are not confused. A bare class
    name (no module path) still matches.
    """
    alert_block = extract_alert_block(rule_text)
    if not alert_block.strip():
        return []
    selected: list[dict] = []
    for alerter in custom_alerters:
        module = alerter.get("module", "")
        matched_class = ""
        for class_name in alerter.get("classes", []):
            full_name = f"{module}.{class_name}" if module else class_name
            for candidate in (full_name, class_name):
                if re.search(rf"(?<![\w.]){re.escape(candidate)}(?![\w])", alert_block):
                    matched_class = class_name
                    break
            if matched_class:
                break
        if matched_class:
            selected.append({**alerter, "matched_class": matched_class})
    return selected


ALERT_ONLY_PREFIX = ".ci-alert-only-"


def write_alert_only_rule(rule: Path, log_alerters: list[dict]) -> tuple[Path | None, str]:
    """Copy the rule keeping only the captured file-log alerters in `alert:`.

    `elastalert-test-rule --alert` runs every alerter of the rule. The copy
    guarantees that email/Slack/HTTP/... alerters never fire from CI: only the
    production file-log alerter runs, and its log path points to a temporary
    directory. The copy is written next to the original (so relative
    `import:` paths keep working) and deleted after the run.
    """
    try:
        import yaml
    except Exception as exc:  # noqa: BLE001
        return None, f"PyYAML unavailable, cannot isolate the file-log alerter: {exc}"
    try:
        # Raw text: ElastAlert expands ${ENV} itself when it reads the copy.
        data = yaml.load(read_text(rule), Loader=yaml.FullLoader)
    except Exception as exc:  # noqa: BLE001
        return None, f"cannot parse rule to isolate the file-log alerter: {exc}"
    if not isinstance(data, dict):
        return None, "rule is not a mapping"
    allowed = {f"{a.get('module')}.{a.get('matched_class')}" for a in log_alerters}
    alerts = data.get("alert")
    entries = alerts if isinstance(alerts, list) else [alerts]
    kept = []
    for entry in entries:
        if isinstance(entry, str):
            name = entry
        elif isinstance(entry, dict) and entry:
            name = next(iter(entry))
        else:
            continue
        if name in allowed:
            kept.append(entry)
    if not kept:
        return None, (
            "no alert entry names the file-log alerter by its full module path "
            f"(expected one of: {', '.join(sorted(allowed))})"
        )
    data["alert"] = kept
    copy_path = rule.with_name(f"{ALERT_ONLY_PREFIX}{rule.stem}-{os.getpid()}{rule.suffix}")
    try:
        text = yaml.safe_dump(data, sort_keys=False, allow_unicode=True)
    except yaml.YAMLError:
        text = yaml.dump(data, sort_keys=False, allow_unicode=True)
    copy_path.write_text(text, encoding="utf-8")
    return copy_path, ""


def build_capture_env(selected_alerters: list[dict], rule_text: str, tmp_root: Path):
    env: dict[str, str] = {}
    path_map: dict[str, Path] = {}
    dir_map: dict[str, Path] = {}

    def register_path(env_key: str, path: Path) -> None:
        if not env_key or env_key in env:
            return
        env[env_key] = str(path)
        path_map[env_key] = path

    def register_dir(env_key: str, path: Path) -> None:
        if not env_key or env_key in env:
            return
        path.mkdir(parents=True, exist_ok=True)
        env[env_key] = str(path)
        dir_map[env_key] = path

    tmp_root.mkdir(parents=True, exist_ok=True)
    for idx, alerter in enumerate(selected_alerters):
        safe_name = re.sub(r"[^A-Za-z0-9_.-]+", "_", alerter.get("module", f"alerter{idx}"))
        if alerter.get("log_path_env"):
            register_path(alerter["log_path_env"], tmp_root / f"alerter_{idx}_{safe_name}.log")
        if alerter.get("log_dir_env"):
            register_dir(alerter["log_dir_env"], tmp_root / f"alerter_{idx}_{safe_name}_dir")

    for idx, line in enumerate(extract_alert_block(rule_text).splitlines()):
        match = re.match(r"\s*[A-Za-z0-9_]*log_path_env\s*:\s*['\"]?([^'\"#\s]+)", line, re.I)
        if match:
            register_path(match.group(1).strip(), tmp_root / f"rule_env_{idx}.log")
            continue
        match = re.match(r"\s*[A-Za-z0-9_]*log_dir_env\s*:\s*['\"]?([^'\"#\s]+)", line, re.I)
        if match:
            register_dir(match.group(1).strip(), tmp_root / f"rule_env_dir_{idx}")

    return env, list(path_map.values()), list(dir_map.values())


def read_captured_output(paths: list[Path], dirs: list[Path]) -> str:
    parts: list[str] = []
    for path in paths:
        if path.is_file():
            text = read_text(path)
            if text.strip():
                parts.append(text.rstrip("\n"))
    for directory in dirs:
        if directory.is_dir():
            for file_path in sorted(directory.rglob("*")):
                if file_path.is_file():
                    text = read_text(file_path)
                    if text.strip():
                        parts.append(text.rstrip("\n"))
    return "\n".join(parts)


def expected_log_lines(text: str) -> list[str]:
    """Extract captured log lines from a JSON string/array or raw text expect file."""
    stripped = (text or "").strip()
    if not stripped:
        return []
    value = parse_json_lenient(stripped)
    if isinstance(value, list):
        lines: list[str] = []
        for item in value:
            if isinstance(item, str):
                lines.extend(item.splitlines())
            else:
                lines.append(json.dumps(item, separators=(",", ":")))
        return [line.strip() for line in lines if line.strip()]
    if isinstance(value, str):
        return [line.strip() for line in value.splitlines() if line.strip()]
    if isinstance(value, dict):
        for key in ("log", "lines", "expected", "output"):
            candidate = value.get(key)
            if isinstance(candidate, list) and all(isinstance(item, str) for item in candidate):
                lines = []
                for item in candidate:
                    lines.extend(item.splitlines())
                return [line.strip() for line in lines if line.strip()]
        return [" ".join(json.dumps(value, separators=(",", ":")).split())]
    return [line.strip() for line in stripped.splitlines() if line.strip()]


PATTERN_TOKEN_RE = re.compile(r"<\*>|<DETECTED_TS>|\{detected_ts\}")


def pattern_to_regex(pattern: str) -> "re.Pattern[str]":
    """Expected log line -> compiled regex.

    `re:<regex>`                       a full regular expression;
    `<*>`                              any text (also empty);
    `<DETECTED_TS>` / `{detected_ts}`  one timestamp token (no spaces or '|');
    anything else matches literally. Surrounding whitespace is ignored.
    """
    pattern = pattern.strip()
    if pattern.startswith("re:"):
        return re.compile(pattern[3:].strip())
    parts: list[str] = []
    position = 0
    for match in PATTERN_TOKEN_RE.finditer(pattern):
        parts.append(re.escape(pattern[position : match.start()]))
        parts.append(".*" if match.group(0) == "<*>" else r"[^|\s]+")
        position = match.end()
    parts.append(re.escape(pattern[position:]))
    return re.compile("".join(parts))


def log_lines_diff(actual_text: str, expected_lines: list[str]) -> str:
    """'' when every captured line matches its expected pattern, else what differs."""
    actual_lines = [line.strip() for line in (actual_text or "").splitlines() if line.strip()]
    if len(actual_lines) != len(expected_lines):
        return f"expected {len(expected_lines)} log line(s), got {len(actual_lines)}"
    for number, (actual, expected) in enumerate(zip(actual_lines, expected_lines), start=1):
        try:
            regex = pattern_to_regex(expected)
        except re.error as exc:
            return f"log line {number}: invalid pattern {expected!r} ({exc})"
        if not regex.fullmatch(actual):
            return f"log line {number} differs: expected {expected!r}, got {actual!r}"
    return ""


def captured_logs_match(actual_text: str, expected_text: str) -> bool:
    return log_lines_diff(actual_text, expected_log_lines(expected_text)) == ""


def summarize_output(text: str) -> str:
    if text is None:
        return ""
    value = parse_json_lenient(text)
    if value is not None:
        compact = json.dumps(value, separators=(",", ":"))
    else:
        compact = " ".join(text.split())
    if not compact:
        return "(empty)"
    if len(compact) > MAX_CELL:
        return compact[: MAX_CELL - 3] + "..."
    return compact


def extract_error_detail(text: str) -> str:
    """Pick the most useful error line from noisy ElastAlert output."""
    lines = [line.strip() for line in (text or "").splitlines() if line.strip()]
    for line in lines:
        if "network access is disabled during offline rule validation" in line:
            return (
                "the rule, its config or a custom module tried to connect to the network; "
                "blocked by the offline validation (" + " ".join(line.split())[:120] + ")"
            )

    def is_noise(line: str) -> bool:
        lowered = line.lower()
        return (
            line.endswith("Traceback (most recent call last):")
            or line.startswith(("Traceback", "File ", "raise ", "self.", "INFO:", "To send them"))
            or lowered.startswith(
                ("raise ", 'file "', "return ", "during handling", "the above exception")
            )
        )

    for line in lines:
        if is_noise(line):
            continue
        lowered = line.lower()
        if any(
            marker in lowered
            for marker in (
                "validationerror:",
                "scannererror:",
                "parsererror:",
                "error:",
                "exception:",
            )
        ):
            return " ".join(line.split())[:MAX_CELL]

    keywords = (
        "error",
        "exception",
        "invalid",
        "required",
        "missing",
        "not found",
        "failed",
        "could not",
        "unable",
    )
    for line in lines:
        if is_noise(line):
            continue
        lowered = line.lower()
        if any(keyword in lowered for keyword in keywords):
            return " ".join(line.split())[:MAX_CELL]
    if lines:
        return " ".join(lines[0].split())[:MAX_CELL]
    return ""


def pair_expectations(samples: list[Path], expects: list[Path]):
    """Pair sample files with expect files.

    1. expect/<stem>.json pairs with sample/<stem>.json;
    2. remaining samples and expect files pair in sorted order when their
       counts match;
    3. a single expect file that matches no sample stem, with several samples,
       is an aggregated expectation for all of them.

    Returns (pairing, leftovers) where pairing maps sample Path -> expect Path,
    or -> list[Path] for the aggregated case.
    """
    if not expects:
        return {}, []

    pairing: dict = {}
    used: set[Path] = set()
    expects_by_stem = {p.stem: p for p in expects}

    for sample in samples:
        candidate = expects_by_stem.get(sample.stem)
        if candidate is not None and candidate not in used:
            pairing[sample] = candidate
            used.add(candidate)

    if not pairing and len(expects) == 1 and len(samples) > 1:
        return {sample: list(expects) for sample in samples}, []

    remaining_samples = [s for s in samples if s not in pairing]
    unused_expects = [e for e in expects if e not in used]
    if remaining_samples and len(remaining_samples) == len(unused_expects):
        for sample, expect in zip(remaining_samples, unused_expects):
            pairing[sample] = expect
            used.add(expect)

    leftovers = [e for e in expects if e not in used]
    return pairing, leftovers


def rule_timestamp_field(rule_text: str) -> str:
    match = re.search(r"^timestamp_field\s*:\s*['\"]?([^'\"#\s]+)", rule_text or "", re.M)
    return match.group(1) if match else "@timestamp"


# --- Filter simulation on sample documents ----------------------------------
# ElastAlert's offline mode returns every sample document whatever the filter
# says. The validator removes the documents Elasticsearch/OpenSearch would
# certainly not return, for the common query types, before ElastAlert runs.
# Three-valued logic: a document is removed only when the filter CERTAINLY does
# not match it (field missing, value clearly different). Anything uncertain
# (unknown mapping, analyzers, unsupported query types such as query_string or
# script) keeps the document, so a correct rule is never failed by the
# simulation itself.
MATCH, NO_MATCH, UNKNOWN = "match", "no", "unknown"
SIMULATED_FIELD_QUERIES = {
    # query type -> key of the value when the body is {field: {...}}
    "term": "value",
    "match": "query",
    "match_phrase": "query",
    "match_phrase_prefix": "query",
    "prefix": "value",
    "wildcard": "wildcard",
    "regexp": "value",
    "range": "",
}


def _field_value(doc: dict, field: str):
    if field in doc:
        return True, doc[field]
    node = doc
    for part in field.split("."):
        if isinstance(node, dict) and part in node:
            node = node[part]
        else:
            return False, None
    return True, node


def _as_list(value) -> list:
    return value if isinstance(value, list) else [value]


def _tokens(text) -> list[str]:
    return re.findall(r"\w+", str(text).lower())


def _term_result(doc_value, wanted) -> str:
    for value in _as_list(doc_value):
        if value == wanted or str(value) == str(wanted):
            return MATCH
        if isinstance(value, str) and isinstance(wanted, str):
            # keyword (exact), case differences and analyzed text tokens all
            # count as a possible match: only a clearly different value is NO.
            if value.lower() == wanted.lower() or wanted.lower() in _tokens(value):
                return MATCH
    return NO_MATCH


def _text_query_result(doc_value, query: str, mode: str, operator: str = "or") -> str:
    wanted = _tokens(query)
    if not wanted:
        return UNKNOWN
    for value in _as_list(doc_value):
        have = _tokens(value)
        if mode in ("phrase", "phrase_prefix"):
            size = len(wanted)
            for start in range(len(have) - size + 1):
                window = have[start : start + size]
                last_ok = window[-1] == wanted[-1] or (
                    mode == "phrase_prefix" and window[-1].startswith(wanted[-1])
                )
                if window[:-1] == wanted[:-1] and last_ok:
                    return MATCH
        elif operator == "and":
            if all(token in have for token in wanted):
                return MATCH
        elif any(token in have for token in wanted):
            return MATCH
    return NO_MATCH


def _wildcard_regex(pattern: str) -> "re.Pattern[str]":
    parts = [".*" if ch == "*" else "." if ch == "?" else re.escape(ch) for ch in pattern]
    return re.compile("".join(parts), re.IGNORECASE | re.DOTALL)


def _compare(value, bound, op: str):
    try:
        left, right = float(value), float(bound)
    except (TypeError, ValueError):
        try:
            left = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
            right = datetime.fromisoformat(str(bound).replace("Z", "+00:00"))
            if (left.tzinfo is None) != (right.tzinfo is None):
                left, right = left.replace(tzinfo=None), right.replace(tzinfo=None)
        except ValueError:
            return None
    return {"gt": left > right, "gte": left >= right, "lt": left < right, "lte": left <= right}[op]


def _all_of(results: list[str]) -> str:
    if any(r == NO_MATCH for r in results):
        return NO_MATCH
    return MATCH if all(r == MATCH for r in results) else UNKNOWN


def _any_of(results: list[str]) -> str:
    if any(r == MATCH for r in results):
        return MATCH
    return NO_MATCH if results and all(r == NO_MATCH for r in results) else UNKNOWN


def evaluate_query(query, doc: dict, missing: set) -> str:
    """Simulate one Elasticsearch/OpenSearch query clause on a document."""
    if isinstance(query, list):
        return _all_of([evaluate_query(q, doc, missing) for q in query])
    if not isinstance(query, dict) or len(query) != 1:
        return UNKNOWN
    kind, body = next(iter(query.items()))
    if kind in ("query", "filter"):
        return evaluate_query(body, doc, missing)
    if kind == "constant_score" and isinstance(body, dict):
        return evaluate_query(body.get("filter"), doc, missing)
    if kind == "match_all":
        return MATCH
    if kind == "match_none":
        return NO_MATCH
    if kind == "bool" and isinstance(body, dict):
        required = [
            evaluate_query(q, doc, missing)
            for key in ("must", "filter")
            for q in _as_list(body.get(key) or [])
        ]
        should = [evaluate_query(q, doc, missing) for q in _as_list(body.get("should") or [])]
        # must_not: a possible match is never certain, so only a certain NO
        # inside must_not makes the clause a match; anything else is unknown.
        must_not = [
            MATCH if evaluate_query(q, doc, set()) == NO_MATCH else UNKNOWN
            for q in _as_list(body.get("must_not") or [])
        ]
        parts = required + must_not
        minimum = body.get("minimum_should_match")
        if should:
            if not required and minimum in (None, 1, "1"):
                parts.append(_any_of(should))
            elif minimum not in (None, 0, "0"):
                parts.append(UNKNOWN)
        return _all_of(parts) if parts else MATCH
    if kind == "exists" and isinstance(body, dict):
        field = str(body.get("field", ""))
        found, value = _field_value(doc, field)
        if not found or value in (None, [], ""):
            missing.add(field)
            return NO_MATCH
        return MATCH
    if kind == "terms":
        if not isinstance(body, dict):
            return UNKNOWN
        fields = [(f, v) for f, v in body.items() if f not in ("boost", "_name")]
        if len(fields) != 1 or not isinstance(fields[0][1], list):
            return UNKNOWN
        field, wanted = fields[0]
        found, value = _field_value(doc, field)
        if not found or value is None:
            missing.add(field)
            return NO_MATCH
        return _any_of([_term_result(value, item) for item in wanted]) if wanted else NO_MATCH
    if kind not in SIMULATED_FIELD_QUERIES or not isinstance(body, dict):
        return UNKNOWN  # query_string, script, nested, geo, ...: not simulated
    fields = [(f, v) for f, v in body.items() if f not in ("boost", "_name")]
    if len(fields) != 1:
        return UNKNOWN
    field, spec = fields[0]
    options = spec if isinstance(spec, dict) else {}
    inner = SIMULATED_FIELD_QUERIES[kind]
    wanted = spec if not isinstance(spec, dict) else spec.get(inner, spec.get("value")) if inner else spec
    found, value = _field_value(doc, field)
    if not found or value is None:
        missing.add(field)
        return NO_MATCH
    if kind == "term":
        return _term_result(value, wanted)
    if kind in ("match", "match_phrase", "match_phrase_prefix"):
        if not isinstance(wanted, (str, int, float)) or isinstance(wanted, bool):
            return UNKNOWN
        mode = {"match": "any", "match_phrase": "phrase", "match_phrase_prefix": "phrase_prefix"}[kind]
        return _text_query_result(value, str(wanted), mode, str(options.get("operator", "or")).lower())
    if kind == "prefix":
        if not isinstance(wanted, str):
            return UNKNOWN
        return MATCH if any(str(v).lower().startswith(wanted.lower()) for v in _as_list(value)) else NO_MATCH
    if kind == "wildcard":
        if not isinstance(wanted, str):
            return UNKNOWN
        regex = _wildcard_regex(wanted)
        return MATCH if any(regex.fullmatch(str(v)) for v in _as_list(value)) else NO_MATCH
    if kind == "regexp":
        if not isinstance(wanted, str) or set(wanted) & set("&~<>@#"):
            return UNKNOWN  # Lucene-only operators
        try:
            regex = re.compile(wanted, re.DOTALL)
        except re.error:
            return UNKNOWN
        return MATCH if any(regex.fullmatch(str(v)) for v in _as_list(value)) else NO_MATCH
    # range
    if not isinstance(wanted, dict):
        return UNKNOWN
    results = []
    for op in ("gt", "gte", "lt", "lte"):
        if op in wanted:
            if isinstance(wanted[op], str) and "now" in wanted[op]:
                return UNKNOWN  # date math depends on the run time
            outcome = [_compare(v, wanted[op], op) for v in _as_list(value)]
            if any(o is None for o in outcome):
                return UNKNOWN
            results.append(MATCH if any(outcome) else NO_MATCH)
    return _all_of(results) if results else UNKNOWN


def filter_documents(documents: list, filters) -> dict:
    """Split sample documents into kept / excluded by the simulated rule filter."""
    kept: list = []
    excluded = 0
    uncertain = 0
    missing_fields: set = set()
    for doc in documents:
        if not isinstance(doc, dict):
            kept.append(doc)
            continue
        missing: set = set()
        result = evaluate_query(_as_list(filters or []), doc, missing)
        if result == NO_MATCH:
            excluded += 1
        else:
            kept.append(doc)
            if result == UNKNOWN:
                uncertain += 1
        missing_fields |= missing
    never_present = sorted(
        field
        for field in missing_fields
        if field and not any(isinstance(d, dict) and _field_value(d, field)[0] for d in documents)
    )
    return {
        "kept": kept,
        "excluded": excluded,
        "uncertain": uncertain,
        "total": len(documents),
        "fields_not_in_sample": never_present,
    }


def describe_filter_result(info: dict | None) -> str:
    if not info or not info.get("excluded"):
        return ""
    text = f"filter excluded {info['excluded']} of {info['total']} sample document(s)"
    if info.get("fields_not_in_sample"):
        text += "; filter field(s) not in any sample document: " + ", ".join(info["fields_not_in_sample"])
    return text


# --- Plaintext secrets --------------------------------------------------------
# Option names that hold a secret (smtp_auth_password, datadog_app_key,
# telegram_proxy_pass, an `Authorization` header, ...).
SECRET_KEY_RE = re.compile(
    r"(password|passwd|secret|token|webhook_url|api[_-]?key|app[_-]?key|service_key|routing_key|"
    r"integration_key|access_key|private_key|auth_key|opsgenie_key|authorization|credential|"
    r"(^|[_-])pass$|(^|[_-])pwd$)",
    re.IGNORECASE,
)
# Secrets inside a value, whatever the option is called.
URL_USERINFO_RE = re.compile(r"\b[a-z][a-z0-9+.-]*://[^/\s:@?#]+:([^/\s@?#]+)@", re.IGNORECASE)
URL_PARAM_RE = re.compile(r"[?&]([^=&#\s]+)=([^&#\s]*)")
SECRET_URL_PARAM_RE = re.compile(
    r"^(.*token|.*secret|.*password|passwd|pwd|.*api[_-]?key|key|sig|signature|auth)$", re.IGNORECASE
)
AUTH_VALUE_RE = re.compile(r"^\s*(bearer|basic|token|apikey|api-key|ssws|splunk)\s+\S{8,}", re.IGNORECASE)
SECRET_SKIP_KEYS = ("filter", "query_key", "compare_key", "aggregation_key")


def _is_env_reference(text: str) -> bool:
    return "$" in text


def _value_secret(text: str) -> str | None:
    """Why a string value contains a secret, without the secret, or None."""
    match = URL_USERINFO_RE.search(text)
    if match and match.group(1) and not _is_env_reference(match.group(1)):
        return f"has a password in a URL ({len(text)} characters)"
    for name, value in URL_PARAM_RE.findall(text):
        if value and SECRET_URL_PARAM_RE.match(name) and not _is_env_reference(value):
            return f"has a secret URL parameter '{name}' ({len(text)} characters)"
    if AUTH_VALUE_RE.match(text) and not _is_env_reference(text):
        return f"has a literal Authorization value ({len(text)} characters)"
    return None


def secret_findings(node, path: str = "") -> list[str]:
    """Secrets written as literal values (no $ENV reference).

    Only where the secret is and the value's length are reported, never the
    value.
    """
    findings: list[str] = []
    if isinstance(node, dict):
        for key, value in node.items():
            here = f"{path}.{key}" if path else str(key)
            if str(key) in SECRET_SKIP_KEYS:
                continue
            if SECRET_KEY_RE.search(str(key)) and not str(key).endswith("_file"):
                for item in _as_list(value):
                    if isinstance(item, str) and item.strip() and not _is_env_reference(item):
                        findings.append(f"{here} has a literal value ({len(item)} characters)")
                        break
                else:
                    findings += _value_findings(value, here)
            else:
                findings += _value_findings(value, here)
            if isinstance(value, (dict, list)):
                findings += secret_findings(value, here)
    elif isinstance(node, list):
        for index, item in enumerate(node):
            findings += secret_findings(item, f"{path}[{index}]")
    return findings


def _value_findings(value, here: str) -> list[str]:
    items = value if isinstance(value, list) else [value]
    for index, item in enumerate(items):
        if isinstance(item, str):
            reason = _value_secret(item)
            if reason:
                where = f"{here}[{index}]" if isinstance(value, list) else here
                return [f"{where} {reason}"]
    return []


def load_rule_data(rule: Path) -> dict | None:
    """The rule as ElastAlert reads it (env expanded, imports merged), or None."""
    try:
        import yaml

        data = load_rule_with_imports(rule, yaml)
    except Exception:  # noqa: BLE001 - reported by the YAML/schema checks
        return None
    return data if isinstance(data, dict) else None


# Settings that decide what a rule queries and when it matches. Two rules with
# the same values query the same data and fire on the same events.
LOGIC_KEYS = (
    "index", "type", "filter", "query_key", "compare_key", "timeframe", "num_events",
    "threshold", "threshold_ref", "threshold_cur", "spike_height", "spike_type",
    "metric_agg_key", "metric_agg_type", "max_threshold", "min_threshold", "cardinality_field",
    "max_cardinality", "min_cardinality", "blacklist", "whitelist", "fields", "terms_size",
    "use_count_query", "use_terms_query", "timestamp_field", "buffer_time", "run_every",
)


def logic_fingerprint(data: dict | None) -> str | None:
    if not data or ("filter" not in data and "index" not in data):
        return None
    picked = {key: data.get(key) for key in LOGIC_KEYS if key in data}
    if isinstance(picked.get("index"), str):
        picked["index"] = ",".join(
            sorted(part.strip() for part in picked["index"].split(",") if part.strip())
        )
    return json.dumps(picked, sort_keys=True, default=str)


def load_sample_documents(sample: Path) -> tuple[list | None, str, str]:
    """Return (documents, source_format, problem) for a sample file.

    Accepts what developers export from OpenSearch / Elasticsearch:
      * a JSON array of documents, or a single document;
      * a `_search` response - {"hits": {"hits": [{"_id", "_source"}, ...]}} -
        e.g. from Dev Tools or Discover "Inspect > Response";
      * NDJSON, one document per line.
    """
    text = read_text(sample)
    source_format = "json"
    try:
        data = json.loads(text)
    except ValueError:
        documents = []
        for number, line in enumerate(text.splitlines(), start=1):
            if not line.strip():
                continue
            try:
                documents.append(json.loads(line))
            except ValueError as exc:
                return None, "", f"sample is not valid JSON or NDJSON (line {number}: {exc})"
        data, source_format = documents, "ndjson"
    if isinstance(data, dict) and isinstance(data.get("hits"), dict) and isinstance(
        data["hits"].get("hits"), list
    ):
        documents = []
        for hit in data["hits"]["hits"]:
            if not isinstance(hit, dict):
                continue
            source = dict(hit.get("_source") or {})
            if not source and isinstance(hit.get("fields"), dict):
                source = {
                    key: value[0] if isinstance(value, list) and len(value) == 1 else value
                    for key, value in hit["fields"].items()
                }
            if "_id" in hit:
                source.setdefault("_id", hit["_id"])
            documents.append(source)
        return documents, "search response", ""
    if isinstance(data, dict):
        return [data], source_format, ""
    if isinstance(data, list):
        return data, source_format, ""
    return None, "", (
        "sample must be a JSON document, an array of documents, NDJSON or a _search response"
    )


def _copy_nested_timestamp(doc: dict, field: str) -> None:
    """ElastAlert's offline mode reads doc[timestamp_field] as a flat key."""
    if field in doc or "." not in field:
        return
    node = doc
    for part in field.split("."):
        if not isinstance(node, dict) or part not in node:
            return
        node = node[part]
    doc[field] = node


def documents_problem(documents: list, timestamp_field: str) -> str:
    """Problems ElastAlert would not report as errors (it exits 0)."""
    if not documents:
        return (
            "sample must be a JSON object or a non-empty array of documents "
            "(an empty sample or a search response with 0 hits runs nothing)"
        )
    now = datetime.now(timezone.utc)
    for position, doc in enumerate(documents):
        if not isinstance(doc, dict):
            return f"document {position} is not a JSON object"
        value = doc.get(timestamp_field)
        if value in (None, ""):
            return f"document {position} has no '{timestamp_field}' field"
        try:
            stamp = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        except ValueError:
            continue  # epoch or custom formats: left to ElastAlert
        if stamp.tzinfo is None:
            stamp = stamp.replace(tzinfo=timezone.utc)
        if stamp > now:
            return (
                f"document {position} {timestamp_field}={value} is in the future; "
                "ElastAlert skips such runs (0 hits)"
            )
    return ""


def prepare_sample(sample: Path, timestamp_field: str, work_dir: Path, filters=None) -> dict:
    """Normalize a sample into the JSON array elastalert-test-rule expects.

    With `filters`, documents the rule filter certainly excludes are removed
    first (see filter_documents). When every document is excluded, path is
    None and "all_excluded" is True: Elasticsearch would return nothing, so
    the rule raises nothing.
    """
    documents, source_format, problem = load_sample_documents(sample)
    info = {
        "path": None,
        "format": source_format,
        "documents": 0,
        "problem": problem,
        "filter": None,
        "all_excluded": False,
    }
    if documents is None:
        return info
    for doc in documents:
        if isinstance(doc, dict):
            _copy_nested_timestamp(doc, timestamp_field)
    info["documents"] = len(documents)
    info["problem"] = documents_problem(documents, timestamp_field)
    if filters is not None and documents and not info["problem"]:
        outcome = filter_documents(documents, filters)
        documents = outcome.pop("kept")
        info["filter"] = outcome
        if not documents:
            info["all_excluded"] = True
            return info
    work_dir.mkdir(parents=True, exist_ok=True)
    normalized = work_dir / f"{sample.stem}.json"
    normalized.write_text(json.dumps(documents), encoding="utf-8")
    info["path"] = normalized
    return info


def sample_data_problem(sample: Path, timestamp_field: str) -> str:
    documents, _format, problem = load_sample_documents(sample)
    if problem:
        return problem
    for doc in documents:
        if isinstance(doc, dict):
            _copy_nested_timestamp(doc, timestamp_field)
    return documents_problem(documents, timestamp_field)


def parse_expectation(text: str) -> dict:
    """Classify an expect file.

    {"alerts": N}                 alerts the sample raises (after realert silencing)
    {"matches": N}                rule matches before silencing
    ["line", ...] / {"log": [..]} file-log alerter lines (patterns: <*>, <DETECTED_TS>, re:)
    the above combined in one object, e.g. {"alerts": 1, "log": [...]}
    {"writeback": {...}}          ElastAlert run summary, compared exactly (volatile fields ignored)
    """
    expectation = {"alerts": None, "matches": None, "log": None, "summary": None, "error": ""}
    value = parse_json_lenient(text)
    if isinstance(value, dict):
        if "writeback" in value:
            expectation["summary"] = text
            return expectation
        known = False
        for key in ("alerts", "matches"):
            if key in value:
                known = True
                count = value[key]
                if isinstance(count, int) and not isinstance(count, bool) and count >= 0:
                    expectation[key] = count
                else:
                    expectation["error"] = f"'{key}' must be a non-negative integer"
        for key in ("log", "lines"):
            if key in value:
                known = True
                lines = value[key]
                if isinstance(lines, str):
                    lines = [lines]
                if isinstance(lines, list) and all(isinstance(item, str) for item in lines):
                    expectation["log"] = [
                        line.strip() for item in lines for line in item.splitlines() if line.strip()
                    ]
                else:
                    expectation["error"] = f"'{key}' must be a list of strings"
        if not known:
            expectation["summary"] = text
        return expectation
    if isinstance(value, list) and value and not all(isinstance(item, str) for item in value):
        expectation["summary"] = text
        return expectation
    expectation["log"] = expected_log_lines(text)
    return expectation


def describe_expectation(expectation: dict) -> str:
    parts = []
    if expectation["alerts"] is not None:
        parts.append(f"{expectation['alerts']} alert(s)")
    if expectation["matches"] is not None:
        parts.append(f"{expectation['matches']} match(es)")
    if expectation["log"] is not None:
        parts.append("log: " + (" / ".join(expectation["log"]) or "(no lines)"))
    if expectation["summary"] is not None:
        parts.append("summary: " + summarize_output(expectation["summary"]))
    if expectation["error"]:
        parts.append(f"invalid: {expectation['error']}")
    return "; ".join(parts) or "(empty)"


def count_debug_alerts(stderr: str, rule_name: str) -> int:
    """Alerts ElastAlert raised in debug mode ("Alert for <rule> at <ts>:")."""
    pattern = re.compile(rf"Alert for {re.escape(rule_name)}(?:,| at )")
    return sum(1 for line in (stderr or "").splitlines() if pattern.search(line))


def matches_from_summary(stdout: str):
    value = parse_json_lenient(stdout)
    try:
        return int(value["writeback"]["elastalert_status"]["matches"])
    except (TypeError, KeyError, ValueError):
        return None


def check_expectation(expectation: dict, actual: dict, log_mode: bool, aggregation_rule: bool = False):
    """Return (kinds, invalid, mismatches) for one expectation and one actual result."""
    kinds: set[str] = set()
    invalid: list[str] = []
    mismatches: list[str] = []
    if expectation["error"]:
        return kinds, [f"invalid expect file: {expectation['error']}"], mismatches
    if aggregation_rule and (expectation["alerts"] is not None or expectation["log"] is not None):
        kinds.add("log" if expectation["log"] is not None else "count")
        return kinds, [
            "aggregation rule: ElastAlert sends aggregated alerts later in production and never in "
            'an offline run, so alerts and alert lines cannot be asserted; use {"matches": N}'
        ], mismatches
    if expectation["summary"] is not None:
        kinds.add("summary")
        if not outputs_match(actual["summary"], expectation["summary"]):
            mismatches.append("run summary differs")
    for key in ("alerts", "matches"):
        if expectation[key] is None:
            continue
        kinds.add("count")
        if actual[key] is None:
            mismatches.append(f"{key}: expected {expectation[key]}, but ElastAlert reported no run")
        elif actual[key] != expectation[key]:
            mismatches.append(f"{key}: expected {expectation[key]}, got {actual[key]}")
    if expectation["log"] is not None:
        kinds.add("log")
        if not log_mode:
            invalid.append(
                "log-line patterns need a file-log alerter from custom_filters/ in the rule; "
                'use {"alerts": N} for other rules'
            )
        else:
            diff = log_lines_diff(actual["log"], expectation["log"])
            if diff:
                mismatches.append(diff)
    return kinds, invalid, mismatches


def test_level(has_samples: bool, kinds: set) -> str:
    if not has_samples:
        return "Static"
    parts = []
    if "log" in kinds:
        parts.append("Log pattern")
    if "count" in kinds:
        parts.append("Count")
    if "summary" in kinds:
        parts.append("Summary")
    return " + ".join(parts) if parts else "Run (no expect)"


def describe_actual(actual: dict, log_mode: bool) -> str:
    text = _describe_actual_counts(actual, log_mode)
    note = describe_filter_result(actual.get("filter"))
    return f"{text} ({note})" if note else text


def _describe_actual_counts(actual: dict, log_mode: bool) -> str:
    alerts = actual["alerts"]
    matches = actual["matches"]
    text = (
        f"{alerts} alert(s), {matches} match(es)" if matches is not None else f"{alerts} alert(s), no run summary"
    )
    if log_mode:
        text += " | log: " + (summarize_output(actual["log"]) if (actual["log"] or "").strip() else "(no lines)")
    return text


def read_text(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        return f"<unable to read {path}: {exc}>"


def prepare_offline_config(repo_root: Path, report_dir: Path) -> Path:
    """Use an existing config.yaml, or generate a minimal offline config.

    With --schema-only and --data, elastalert-test-rule does not connect to
    Elasticsearch; the config is only needed for defaults/custom modules.
    """
    for name in ("config.yaml", "config.yml"):
        existing = repo_root / name
        if existing.is_file():
            log_debug(f"using existing config: {existing}")
            return existing

    deps_dir = report_dir / ".deps"
    deps_dir.mkdir(parents=True, exist_ok=True)
    config_path = deps_dir / "elastalert-offline-config.yaml"
    config_path.write_text(
        "\n".join(
            [
                "rules_folder: rules",
                "run_every:",
                "  minutes: 1",
                "buffer_time:",
                "  minutes: 15",
                "es_host: localhost",
                "es_port: 9200",
                "writeback_index: elastalert_status",
                "alert: []",
                "",
            ]
        ),
        encoding="utf-8",
    )
    log_debug(f"generated offline config: {config_path}")
    return config_path


def extract_rule_name(rule_text: str, fallback: str) -> str:
    """Return the top-level `name:` from a rule file, falling back to filename stem."""
    try:
        import yaml  # optional at runtime; ElastAlert2 images ship PyYAML
    except Exception:  # noqa: BLE001 - fall back to simple parsing
        yaml = None
    if yaml is not None:
        try:
            data = yaml.safe_load(rule_text or "")
            if isinstance(data, dict):
                value = data.get("name")
                if isinstance(value, (str, int, float)) and str(value).strip():
                    return str(value).strip()
        except Exception:  # noqa: BLE001 - malformed YAML is reported by the schema check
            pass
    match = re.search(r"^\s*name\s*:\s*(.+?)\s*$", rule_text or "", re.MULTILINE)
    if match:
        value = match.group(1).strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
            try:
                parsed = ast.literal_eval(value)
                if isinstance(parsed, str) and parsed.strip():
                    return parsed.strip()
            except (SyntaxError, ValueError):
                pass
        value = value.split(" #", 1)[0].strip()
        if value:
            return value
    return fallback


def _source_defines_class(source: str, class_name: str) -> bool:
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return False
    return any(isinstance(node, ast.ClassDef) and node.name == class_name for node in tree.body)


def _module_has_class(module_name: str, class_name: str, repo_root: Path) -> bool:
    rel_parts = module_name.split(".")
    for candidate in (
        repo_root.joinpath(*rel_parts).with_suffix(".py"),
        repo_root.joinpath(*rel_parts, "__init__.py"),
    ):
        if candidate.is_file():
            return _source_defines_class(read_text(candidate), class_name)
    try:
        spec = importlib.util.find_spec(module_name)
    except (ImportError, AttributeError, ValueError):
        return False
    if spec is None:
        return False
    if spec.origin and spec.origin.endswith(".py") and Path(spec.origin).is_file():
        return _source_defines_class(read_text(Path(spec.origin)), class_name)
    return True




def _custom_alerter_available(alert_name: str, custom_alerters: list[dict], repo_root: Path) -> bool:
    module_name, class_name = alert_name.rsplit(".", 1)
    for alerter in custom_alerters or []:
        if alerter.get("module") == module_name and class_name in alerter.get("classes", []):
            return True
    top = module_name.split(".", 1)[0]
    known_packages = {a.get("module", "").split(".", 1)[0] for a in custom_alerters or []}
    if top == "custom_filters" or top in known_packages:
        return False  # the package was scanned and the class is not in it
    return _module_has_class(module_name, class_name, repo_root)


LOGIC_SAFE_EXTRA_CHARS = "_-."


def special_logic_chars(value: str) -> list[str]:
    """Characters that can alter ElastAlert matching/log logic when unescaped."""
    return sorted(
        {
            ch
            for ch in value
            if not (ch.isalnum() or ch.isspace() or ch in LOGIC_SAFE_EXTRA_CHARS)
        }
    )


def _format_special_chars(chars: list[str]) -> str:
    return ", ".join(repr(ch) for ch in chars)


# Filter checks are applied per Elasticsearch query type, because the same
# character is harmless in one query and syntax in another:
#   - literal / pattern queries match the value as written (or use it as an
#     intended pattern), so special characters are not checked;
#   - full-text queries have no syntax, but the analyzer drops punctuation, so
#     "a|b" also matches "a b" -> FILTER_SPECIAL_CHAR (WARN);
#   - query_string is Lucene syntax: definite syntax errors (unbalanced quotes,
#     brackets, parentheses, unterminated /regex/) are FILTER_QUERY_SYNTAX
#     (FAIL); a terminated /.../ is a regex and only warns;
#   - simple_query_string never errors, but '|' means OR and a leading '+'/'-'
#     means must/must-not -> WARN.
# Values under query types not listed here are not checked (unknown semantics);
# their nested queries (bool, nested, constant_score, ...) still are.
LITERAL_QUERY_TYPES = frozenset(
    {
        "term",
        "terms",
        "terms_set",
        "prefix",
        "ids",
        "exists",
        "range",
        "wildcard",
        "regexp",
        "fuzzy",
    }
)
FULL_TEXT_QUERY_TYPES = frozenset(
    {
        "match",
        "match_phrase",
        "match_phrase_prefix",
        "match_bool_prefix",
        "multi_match",
        "combined_fields",
    }
)


def _full_text_values(body):
    """Yield the query text of a match-family query body."""
    if isinstance(body, str):
        yield body
        return
    if not isinstance(body, dict):
        return
    if isinstance(body.get("query"), str) and ("fields" in body or len(body) > 1):
        yield body["query"]  # multi_match / combined_fields
        return
    for value in body.values():
        if isinstance(value, str):
            yield value
        elif isinstance(value, dict) and isinstance(value.get("query"), str):
            yield value["query"]


def _query_text(body):
    if isinstance(body, str):
        return body
    if isinstance(body, dict) and isinstance(body.get("query"), str):
        return body["query"]
    return None


def query_string_issues(text: str) -> tuple[list[str], list[str]]:
    """Return (errors, warnings) for Lucene query_string syntax mistakes.

    Backslash escapes and quoted phrases are honoured. Errors are constructs
    Elasticsearch rejects; warnings are valid syntax that is easy to write by
    accident.
    """
    errors: list[str] = []
    warnings: list[str] = []
    depth = 0
    range_open = range_close = 0
    in_quote = False
    regexes = 0
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if ch == "\\":
            i += 2
            continue
        if in_quote:
            if ch == '"':
                in_quote = False
            i += 1
            continue
        if ch == '"':
            in_quote = True
        elif ch == "/":
            end = i + 1
            while end < n and text[end] != "/":
                end += 2 if text[end] == "\\" else 1
            if end >= n:
                errors.append(
                    "unescaped '/' starts a regular expression that is never closed "
                    "(escape it as '\\/' or quote the text)"
                )
                break
            regexes += 1
            i = end
        elif ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth < 0:
                errors.append("')' without matching '('")
                depth = 0
        elif ch in "[{":
            range_open += 1
        elif ch in "]}":
            range_close += 1
        i += 1
    if in_quote:
        errors.append("unbalanced '\"'")
    if depth > 0:
        errors.append("'(' without matching ')'")
    if range_open != range_close:
        errors.append("unbalanced range brackets '[' '{' / ']' '}'")
    if regexes and not errors:
        warnings.append("'/.../' is read as a regular expression, not literal text")
    return errors, warnings


def simple_query_string_warnings(text: str) -> list[str]:
    warnings = []
    if "|" in text:
        warnings.append("'|' means OR")
    if re.search(r"(^|\s)[+-]\S", text):
        warnings.append("a leading '+' / '-' means must / must-not")
    return warnings


def collect_filter_issues(node, path: str, errors: list[str], warnings: list[str]) -> None:
    """Walk a rule `filter:` and collect query-type-aware findings."""
    if isinstance(node, list):
        for index, item in enumerate(node):
            collect_filter_issues(item, f"{path}[{index}]", errors, warnings)
        return
    if not isinstance(node, dict):
        return
    for key, body in node.items():
        here = f"{path}.{key}"
        if key in FULL_TEXT_QUERY_TYPES:
            for text in _full_text_values(body):
                bad = special_logic_chars(text)
                if bad:
                    warnings.append(
                        f"{here}: {_format_special_chars(bad)} dropped by the analyzer, "
                        "so the filter also matches text without them"
                    )
        elif key == "query_string":
            text = _query_text(body)
            if text is not None:
                errs, warns = query_string_issues(text)
                errors.extend(f"{here}: {msg}" for msg in errs)
                warnings.extend(f"{here}: {msg}" for msg in warns)
        elif key == "simple_query_string":
            text = _query_text(body)
            if text is not None:
                warnings.extend(f"{here}: {msg}" for msg in simple_query_string_warnings(text))
        elif key in LITERAL_QUERY_TYPES:
            continue
        else:
            collect_filter_issues(body, here, errors, warnings)


def _summarize_findings(findings: list[str], limit: int = 3) -> str:
    unique: list[str] = []
    for item in findings:
        if item not in unique:
            unique.append(item)
    text = "; ".join(unique[:limit])
    if len(unique) > limit:
        text += f"; (+{len(unique) - limit} more)"
    return text


EXPENSIVE_QUERY_TYPES = {
    "script": "script query (evaluated for every document)",
    "script_score": "script_score query (evaluated for every document)",
    "has_child": "has_child join query",
    "has_parent": "has_parent join query",
    "percolate": "percolate query",
}
LEADING_WILDCARD_RE = re.compile(r"(?:^|[\s(\[{:!+\-])[*?]+[^\s*?()\[\]{}:]")
LEADING_DOT_STAR_RE = re.compile(r"^\.[*+?]")
# Rule types that query aggregations instead of fetching documents.
AGGREGATION_RULE_TYPES = {"metric_aggregation", "spike_aggregation", "percentage_match", "new_term"}
# Rule types whose matches come from an aggregation query that
# elastalert-test-rule cannot answer from sample documents (it mocks only the
# search, count and terms queries). Custom rule types are recognised by the
# `aggregation_query_element` they set when they load.
AGGREGATION_QUERY_TYPES = {"metric_aggregation", "spike_aggregation", "percentage_match"}
AGGREGATION_QUERY_CLASSES = {"MetricAggregationRule", "SpikeMetricAggregationRule", "PercentageMatchRule"}


def uses_aggregation_query(rule_data: dict, load_check: dict | None) -> bool:
    if load_check and load_check.get("aggregation_query"):
        return True
    rule_type = str(rule_data.get("type") or "")
    return rule_type in AGGREGATION_QUERY_TYPES or rule_type.rsplit(".", 1)[-1] in AGGREGATION_QUERY_CLASSES


def is_new_term_rule(rule_data: dict, load_check: dict | None) -> bool:
    if load_check and load_check.get("rule_type") == "NewTermsRule":
        return True
    rule_type = str(rule_data.get("type") or "")
    return rule_type == "new_term" or rule_type.endswith(".NewTermsRule")


def _pattern_values(body, key: str):
    """Values of wildcard/regexp/fuzzy bodies: {field: "x"} or {field: {"value": "x"}}."""
    if not isinstance(body, dict):
        return
    for field, value in body.items():
        if isinstance(value, str):
            yield field, value
        elif isinstance(value, dict):
            inner = value.get("value", value.get(key))
            if isinstance(inner, str):
                yield field, inner


def _query_string_load(text: str) -> tuple[list[str], list[str]]:
    """Leading wildcards and regexes inside Lucene query_string text."""
    errors: list[str] = []
    warnings: list[str] = []
    plain = re.sub(r"\\.", "x", text)              # escaped characters are literal
    plain = re.sub(r'"[^"]*"', '"q"', plain)         # quoted phrases are literal
    for regex in re.findall(r"/((?:[^/\\]|\\.)*)/", plain):
        if LEADING_DOT_STAR_RE.match(regex):
            errors.append(f"regex /{regex}/ starts with '.*' and scans every term")
        else:
            warnings.append(f"regex /{regex}/")
    without_regex = re.sub(r"/(?:[^/\\]|\\.)*/", " ", plain)
    for match in LEADING_WILDCARD_RE.finditer(without_regex):
        token = match.group(0).strip(" ([{:!+-")
        errors.append(f"leading wildcard '{token}...' scans every term")
    return errors, warnings


def collect_load_issues(node, path: str, errors: list[str], warnings: list[str]) -> None:
    """Walk `filter:` for queries that load Elasticsearch/OpenSearch on every run."""
    if isinstance(node, list):
        for index, item in enumerate(node):
            collect_load_issues(item, f"{path}[{index}]", errors, warnings)
        return
    if not isinstance(node, dict):
        return
    for key, body in node.items():
        here = f"{path}.{key}"
        if key in EXPENSIVE_QUERY_TYPES:
            errors.append(f"{here}: {EXPENSIVE_QUERY_TYPES[key]}")
        elif key == "wildcard":
            for field, value in _pattern_values(body, "wildcard"):
                if value[:1] in ("*", "?") and value.strip("*?"):
                    errors.append(f"{here}.{field}: leading wildcard '{value}' scans every term")
        elif key == "regexp":
            for field, value in _pattern_values(body, "regexp"):
                if LEADING_DOT_STAR_RE.match(value):
                    errors.append(f"{here}.{field}: regexp '{value}' starts with '.*' and scans every term")
                else:
                    warnings.append(f"{here}.{field}: regexp query")
        elif key == "fuzzy":
            warnings.append(f"{here}: fuzzy query")
        elif key == "query_string":
            text = _query_text(body)
            if text is not None:
                errs, warns = _query_string_load(text)
                errors.extend(f"{here}: {m}" for m in errs)
                warnings.extend(f"{here}: {m}" for m in warns)
        elif key in LITERAL_QUERY_TYPES or key in FULL_TEXT_QUERY_TYPES:
            continue
        else:
            collect_load_issues(body, here, errors, warnings)


def duration_seconds(value) -> float | None:
    """ElastAlert durations are mappings such as {minutes: 5}."""
    if not isinstance(value, dict):
        return None
    units = {"weeks": 604800, "days": 86400, "hours": 3600, "minutes": 60, "seconds": 1, "milliseconds": 0.001}
    total = 0.0
    found = False
    for key, amount in value.items():
        if key in units and isinstance(amount, (int, float)) and not isinstance(amount, bool):
            total += units[key] * amount
            found = True
    return total if found else None


def rule_load_issues(data: dict) -> list[tuple[str, str]]:
    """(code, detail) for rule settings that load the cluster or the engine."""
    issues: list[tuple[str, str]] = []
    index = data.get("index")
    if isinstance(index, str):
        for part in (p.strip() for p in index.split(",")):
            if not part:
                continue
            name = part.split(":", 1)[1] if ":" in part else part
            if name.startswith("-"):
                continue  # exclusion pattern
            if name in ("*", "_all") or name.startswith("*"):
                issues.append(("RULE_INDEX_TOO_BROAD", f"index '{part}' matches every index"))
    fetches_documents = not (
        data.get("use_count_query") or data.get("use_terms_query")
    ) and str(data.get("type", "")) not in AGGREGATION_RULE_TYPES
    if fetches_documents and not data.get("filter"):
        issues.append(
            ("RULE_NO_FILTER", "no filter: every document of the index pattern is fetched on every run")
        )
    run_every = duration_seconds(data.get("run_every"))
    if run_every is not None and run_every < LOAD_LIMITS["min_run_every_seconds"]:
        issues.append(
            (
                "RULE_RUN_TOO_OFTEN",
                f"run_every {run_every:g}s < minimum {LOAD_LIMITS['min_run_every_seconds']}s",
            )
        )
    buffer_time = duration_seconds(data.get("buffer_time"))
    limit = LOAD_LIMITS["max_buffer_time_minutes"] * 60
    if fetches_documents and buffer_time is not None and buffer_time > limit:
        issues.append(
            (
                "RULE_QUERY_WINDOW_TOO_LARGE",
                f"buffer_time {buffer_time / 60:g} min > maximum {LOAD_LIMITS['max_buffer_time_minutes']} min",
            )
        )
    size = data.get("max_query_size")
    if isinstance(size, int) and not isinstance(size, bool) and size > LOAD_LIMITS["max_query_size"]:
        issues.append(
            (
                "RULE_QUERY_SIZE_TOO_LARGE",
                f"max_query_size {size} > maximum {LOAD_LIMITS['max_query_size']}",
            )
        )
    return issues


def _merge_rule(base: dict, child: dict) -> dict:
    merged = dict(base)
    merged.update(child)
    if isinstance(base.get("filter"), list) and isinstance(child.get("filter"), list):
        merged["filter"] = base["filter"] + child["filter"]
    return merged


def load_rule_with_imports(
    rule_path: Path, yaml_module, top_dir: Path | None = None, _seen: tuple = (), expand: bool = True
):
    """Load a rule the way ElastAlert does: expand ${ENV}, then merge `import:`.

    Relative imports resolve against the top-level rule file's directory, keys
    in the importing file win, later imports win over earlier ones, and
    `filter` lists are concatenated (ANDed) - as in ElastAlert's loader.
    """
    top_dir = top_dir or rule_path.parent
    resolved = rule_path.resolve()
    if resolved in _seen:
        raise ValueError(f"import cycle at {rule_path.name}")
    text = read_text(rule_path)
    data = yaml_module.load(os.path.expandvars(text) if expand else text, Loader=yaml_module.FullLoader)
    if not isinstance(data, dict) or "import" not in data:
        return data
    imports = data.pop("import")
    if isinstance(imports, str):
        imports = [imports]
    base: dict = {}
    for item in imports or []:
        import_path = Path(str(item))
        if not import_path.is_absolute():
            import_path = top_dir / import_path
        if not import_path.is_file():
            raise FileNotFoundError(f"imported rule file not found: {item}")
        parent = load_rule_with_imports(import_path, yaml_module, top_dir, _seen + (resolved,), expand)
        if isinstance(parent, dict):
            base = _merge_rule(base, parent)
    return _merge_rule(base, data)


def check_rule_preflight(
    rule_text: str,
    custom_alerters: list[dict] | None,
    repo_root: Path,
    rule_path: Path | None = None,
    missing_out: list[str] | None = None,
) -> list[tuple[str, str, str]]:
    """Static checks not covered by elastalert-test-rule --schema-only.

    Returns a list of (severity, error_code, detail) triples. The error_code is
    a standardized code from ERROR_CATALOG used for the report Notes column; the
    detail keeps the specific diagnostic for Actual Output and JSON reports.

    When rule_path is given, `import:` files are merged first, as ElastAlert
    does. Names of custom alerters that were not found are appended to
    missing_out (they are warnings, so the load check skips them).
    """
    issues: list[tuple[str, str, str]] = []
    try:
        import yaml
    except Exception as exc:  # noqa: BLE001
        log_debug(f"PyYAML unavailable, skipping YAML preflight: {exc}")
        return issues

    try:
        if rule_path is not None:
            data = load_rule_with_imports(rule_path, yaml)
        else:
            data = yaml.load(os.path.expandvars(rule_text or ""), Loader=yaml.FullLoader)
    except (OSError, ValueError) as exc:
        return [("error", "LOAD_ERROR", f"rule import failed: {exc}")]
    except Exception as exc:  # noqa: BLE001 - report malformed YAML cleanly
        first_line = str(exc).splitlines()[0] if str(exc) else type(exc).__name__
        return [("error", "YAML_PARSE", f"YAML parse error: {first_line}")]

    if not isinstance(data, dict):
        return [("error", "YAML_NOT_MAPPING", "YAML root must be a mapping of rule options")]

    name = data.get("name")
    if isinstance(name, str):
        bad_chars = [
            f"U+{ord(ch):04X}"
            for ch in name
            if ord(ch) < 32 or 0x7F <= ord(ch) <= 0x9F or ch in ("\u2028", "\u2029")
        ]
        if bad_chars:
            issues.append(
                (
                    "error",
                    "RULE_NAME_CONTROL_CHAR",
                    "rule name contains control/invalid special character(s): "
                    + ", ".join(sorted(set(bad_chars))),
                )
            )
        else:
            name_special = special_logic_chars(name) if RULE_NAME_POLICY != "off" else []
            if name_special:
                issues.append(
                    (
                        "error" if RULE_NAME_POLICY == "error" else "warning",
                        "RULE_NAME_SPECIAL_CHAR",
                        "rule name contains special character(s): " + _format_special_chars(name_special),
                    )
                )
            elif not name.strip():
                issues.append(("error", "RULE_NAME_EMPTY", "rule name is empty"))

    if "filter" in data:
        filter_errors: list[str] = []
        filter_warnings: list[str] = []
        collect_filter_issues(data.get("filter"), "filter", filter_errors, filter_warnings)
        if filter_errors:
            issues.append(
                ("error", "FILTER_QUERY_SYNTAX", _summarize_findings(filter_errors))
            )
        if filter_warnings:
            issues.append(
                ("warning", "FILTER_SPECIAL_CHAR", _summarize_findings(filter_warnings))
            )
        load_errors: list[str] = []
        load_warnings: list[str] = []
        collect_load_issues(data.get("filter"), "filter", load_errors, load_warnings)
        if load_errors:
            issues.append(("error", "FILTER_EXPENSIVE_QUERY", _summarize_findings(load_errors)))
        if load_warnings:
            issues.append(("warning", "FILTER_COSTLY_QUERY", _summarize_findings(load_warnings)))

    for code, detail in rule_load_issues(data):
        issues.append(("error", code, detail))

    if rule_path is not None:
        try:
            raw = load_rule_with_imports(rule_path, yaml, expand=False)
        except Exception:  # noqa: BLE001 - the same file was parsed above
            raw = None
        findings = secret_findings(raw) if isinstance(raw, dict) else []
        if findings:
            issues.append(("error", "RULE_PLAINTEXT_SECRET", _summarize_findings(findings)))

    if "alert" not in data:
        # ElastAlert's schema lists `alert` as required, so this always comes
        # together with SCHEMA_INVALID.
        issues.append(
            ("error", "ALERT_MISSING", "missing required field: alert")
        )
        return issues

    alerts = data.get("alert")
    if alerts is None or alerts == [] or alerts == {} or alerts == "":
        issues.append(("error", "ALERT_EMPTY", "alert list is empty"))
        return issues

    entries = alerts if isinstance(alerts, list) else [alerts]

    for entry in entries:
        if isinstance(entry, str):
            alert_names = [entry]
        elif isinstance(entry, dict):
            if not entry:
                issues.append(("error", "ALERT_ENTRY_INVALID", "alert entry is an empty mapping"))
                continue
            if len(entry) != 1:
                issues.append(
                    ("error", "ALERT_ENTRY_INVALID", "alert entry must contain exactly one alerter")
                )
            alert_names = list(entry.keys())
            first_value = entry[alert_names[0]]
            if first_value is not None and not isinstance(first_value, dict):
                issues.append(
                    (
                        "error",
                        "ALERT_ENTRY_INVALID",
                        f"alert '{alert_names[0]}' options must be a mapping (or use string form)",
                    )
                )
        else:
            issues.append(
                (
                    "error",
                    "ALERT_ENTRY_INVALID",
                    f"invalid alert entry type: {type(entry).__name__}",
                )
            )
            continue

        for alert_name in alert_names:
            if not isinstance(alert_name, str) or not alert_name.strip():
                issues.append(("error", "ALERT_ENTRY_INVALID", "alert entry has an empty alerter name"))
                continue
            if "." not in alert_name:
                continue
            if not _custom_alerter_available(alert_name, custom_alerters or [], repo_root):
                module_name, class_name = alert_name.rsplit(".", 1)
                if missing_out is not None:
                    missing_out.append(alert_name)
                issues.append(
                    (
                        "error" if MISSING_ALERTER_POLICY == "error" else "warning",
                        "CUSTOM_ALERTER_MISSING",
                        f"custom alerter not found: {alert_name} "
                        f"(module {module_name}, class {class_name}); "
                        "provide the custom modules to the validator",
                    )
                )

    return issues


LOAD_CHECK_MARKER = "ELASTALERT_LOAD_CHECK "

# Run inside the ElastAlert image with the same Python. Loads the rule like
# ElastAlert (schema, options, rule type, enhancements) and resolves every
# alerter class and its required options WITHOUT instantiating it: alerter
# constructors may open network connections (Jira does), and nothing may be
# sent from CI.
LOAD_CHECK_CODE = OFFLINE_GUARD + r'''
import argparse, json, sys
MARK = "ELASTALERT_LOAD_CHECK "
info = {}
def emit(errors, internal=""):
    print(MARK + json.dumps(dict(info, errors=errors, internal=internal)))
    sys.exit(0)
def one_line(exc):
    return " ".join(str(exc).split())
try:
    from elastalert import alerts
    from elastalert.config import load_conf
    from elastalert.util import get_module
except Exception as exc:
    emit([], "elastalert is not importable: %s" % one_line(exc))
config_path, rule_path, skip = sys.argv[1], sys.argv[2], set(json.loads(sys.argv[3]))
defaults = {"rules_folder": "rules", "es_host": "localhost", "es_port": 14900,
            "writeback_index": "wb", "max_query_size": 10000,
            "alert_time_limit": {"hours": 24}, "old_query_limit": {"weeks": 1},
            "run_every": {"minutes": 5}, "disable_rules_on_error": False,
            "buffer_time": {"minutes": 45}, "scroll_keepalive": "30s"}
try:
    args = argparse.Namespace(config=config_path, debug=True, verbose=False,
                              es_debug=False, es_debug_trace=None)
    conf = load_conf(args, defaults)
    loader = conf["rules_loader"]
    rule = loader.load_yaml(rule_path)
    loader.load_options(rule, conf, rule_path)
except Exception as exc:
    emit([], "config/schema stage failed (reported by the schema check): %s" % one_line(exc))
try:
    loader.load_modules(rule, argparse.Namespace(debug=True))
except Exception as exc:
    emit(["rule type/enhancements: %s" % one_line(exc)])
info["rule_type"] = type(rule["type"]).__name__
info["aggregation_query"] = bool(rule.get("aggregation_query_element"))
errors = []
alert_field = rule.get("alert") or []
if not isinstance(alert_field, list):
    alert_field = [alert_field]
for entry in alert_field:
    if isinstance(entry, str):
        name, options = entry, {}
    elif isinstance(entry, dict) and entry:
        name, options = next(iter(entry.items()))
        options = options if isinstance(options, dict) else {}
    else:
        continue
    if name in skip:
        continue
    try:
        alert_class = loader.alerts_mapping.get(name) or get_module(name)
    except Exception as exc:
        errors.append("alert '%s': cannot import (%s)" % (name, one_line(exc)))
        continue
    if not (isinstance(alert_class, type) and issubclass(alert_class, alerts.Alerter)):
        errors.append("alert '%s': not a subclass of elastalert.alerts.Alerter" % name)
        continue
    provided = set(rule) | set(options)
    missing = (rule["type"].required_options | alert_class.required_options) - provided
    if missing:
        errors.append("alert '%s': missing required option(s): %s" % (name, ", ".join(sorted(missing))))
emit(errors)
'''


BATCH_CHECK_CODE = OFFLINE_GUARD + r'''
import argparse, json, sys
MARK = "ELASTALERT_BATCH_CHECK "
def one_line(exc, limit=2):
    lines = [l.strip() for l in str(exc).splitlines() if l.strip()]
    return " | ".join(lines[:limit]) or type(exc).__name__
try:
    from elastalert import alerts
    from elastalert.config import load_conf
    from elastalert.util import get_module
except Exception as exc:
    print(MARK + json.dumps({"internal": "elastalert is not importable: %s" % one_line(exc)}))
    sys.exit(0)
job = json.load(sys.stdin)
defaults = {"rules_folder": "rules", "es_host": "localhost", "es_port": 14900,
            "writeback_index": "wb", "max_query_size": 10000,
            "alert_time_limit": {"hours": 24}, "old_query_limit": {"weeks": 1},
            "run_every": {"minutes": 5}, "disable_rules_on_error": False,
            "buffer_time": {"minutes": 45}, "scroll_keepalive": "30s"}
args = argparse.Namespace(config=job["config"], debug=True, verbose=False, es_debug=False, es_debug_trace=None)
conf = load_conf(args, defaults)
loader = conf["rules_loader"]
results = {}
for item in job["rules"]:
    path, skip = item["path"], set(item.get("skip") or [])
    out = {"schema_ok": True, "schema_error": "", "load_errors": []}
    results[path] = out
    try:
        # The same calls as `elastalert-test-rule --schema-only`.
        rule = loader.load_yaml(path)
        loader.load_options(rule, conf, path)
    except Exception as exc:
        out["schema_ok"] = False
        out["schema_error"] = one_line(exc)
        continue
    try:
        loader.load_modules(rule, argparse.Namespace(debug=True))
    except Exception as exc:
        out["load_errors"].append("rule type/enhancements: %s" % one_line(exc))
        continue
    out["rule_type"] = type(rule["type"]).__name__
    out["aggregation_query"] = bool(rule.get("aggregation_query_element"))
    alert_field = rule.get("alert") or []
    if not isinstance(alert_field, list):
        alert_field = [alert_field]
    for entry in alert_field:
        if isinstance(entry, str):
            name, options = entry, {}
        elif isinstance(entry, dict) and entry:
            name, options = next(iter(entry.items()))
            options = options if isinstance(options, dict) else {}
        else:
            continue
        if name in skip:
            continue
        try:
            alert_class = loader.alerts_mapping.get(name) or get_module(name)
        except Exception as exc:
            out["load_errors"].append("alert '%s': cannot import (%s)" % (name, one_line(exc, 1)))
            continue
        if not (isinstance(alert_class, type) and issubclass(alert_class, alerts.Alerter)):
            out["load_errors"].append("alert '%s': not a subclass of elastalert.alerts.Alerter" % name)
            continue
        missing = (rule["type"].required_options | alert_class.required_options) - (set(rule) | set(options))
        if missing:
            out["load_errors"].append("alert '%s': missing required option(s): %s" % (name, ", ".join(sorted(missing))))
print(MARK + json.dumps({"results": results}))
'''
BATCH_CHECK_MARKER = "ELASTALERT_BATCH_CHECK "


def batch_static_check(
    rules: list[Path], skips: dict, repo_root: Path, timeout: int, config_path: Path
) -> dict | None:
    """Schema + load checks for many rules in ONE ElastAlert process.

    Two process launches per rule (~0.4 s each) would take minutes for 500
    rules. Returns {rule path: result}, or None when ElastAlert is not
    importable here (then each rule falls back to its own subprocesses).
    """
    if not rules:
        return {}
    job = {
        "config": str(config_path),
        "rules": [{"path": str(rule), "skip": sorted(skips.get(rule, []))} for rule in rules],
    }
    env = os.environ.copy()
    pythonpath = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = f"{repo_root}{os.pathsep}{pythonpath}" if pythonpath else str(repo_root)
    try:
        proc = subprocess.run(
            [sys.executable, "-c", BATCH_CHECK_CODE],
            input=json.dumps(job),
            cwd=str(repo_root),
            env=env,
            capture_output=True,
            text=True,
            timeout=max(timeout, 2 * len(rules)),
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        log_debug(f"batch static check unavailable: {exc}")
        return None
    root_prefix = f"{repo_root}{os.sep}"
    for line in (proc.stdout or "").splitlines():
        if line.startswith(BATCH_CHECK_MARKER):
            payload = json.loads(line[len(BATCH_CHECK_MARKER) :])
            if payload.get("internal"):
                log_debug(f"batch static check skipped: {payload['internal']}")
                return None
            results = {}
            for path, value in payload["results"].items():
                # Report paths relative to the repository, not the container.
                value["schema_error"] = (value.get("schema_error") or "").replace(root_prefix, "")
                value["load_errors"] = [e.replace(root_prefix, "") for e in value.get("load_errors") or []]
                results[Path(path)] = value
            return results
    log_debug(f"batch static check failed: {extract_error_detail(proc.stderr)}")
    return None


def check_rule_loads(
    rule: Path,
    repo_root: Path,
    timeout: int,
    config_path: Path,
    skip_alerters: list[str],
) -> tuple[list[str], dict]:
    """Return (errors, info) from loading the rule and resolving its alerters."""
    run = run_cmd(
        [
            sys.executable,
            "-c",
            LOAD_CHECK_CODE,
            str(config_path),
            str(rule),
            json.dumps(sorted(set(skip_alerters))),
        ],
        repo_root,
        timeout,
    )
    payload = None
    for line in (run["stdout"] or "").splitlines():
        if line.startswith(LOAD_CHECK_MARKER):
            try:
                payload = json.loads(line[len(LOAD_CHECK_MARKER) :])
            except ValueError:
                payload = None
    if not isinstance(payload, dict):
        reason = run["error"] or extract_error_detail(run["stderr"]) or "no result"
        log_debug(f"load check unavailable for {rule.name}: {reason}")
        return [], {"ran": False, "reason": reason}
    if payload.get("internal"):
        log_debug(f"load check skipped for {rule.name}: {payload['internal']}")
        return [], {"ran": False, "reason": payload["internal"]}
    errors = [str(e) for e in payload.get("errors") or []]
    return errors, {
        "ran": True,
        "errors": errors,
        "rule_type": payload.get("rule_type"),
        "aggregation_query": bool(payload.get("aggregation_query")),
    }


def validate_rule(
    rule: Path,
    index: int,
    rules_dir: Path,
    validate_dir: Path,
    repo_root: Path,
    timeout: int,
    config_path: Path,
    custom_alerters: list[dict] | None = None,
    static_result: dict | None = None,
) -> dict:
    rule_id = rule.stem
    rule_text = read_text(rule)
    rule_name = extract_rule_name(rule_text, rule_id)
    try:
        rel_rule = rule.relative_to(rules_dir).as_posix()
    except ValueError:
        rel_rule = rule.name
    result = {
        "no": index,
        "rule_name": rule_name,
        "rule_file": rel_rule,
        "path": os.path.relpath(rule, repo_root),
        "test_level": "Static",
        "schema": None,
        "load_check": None,
        "samples": [],
        "expected_output": "",
        "actual_output": "",
        "status": "PASS",
        "notes": "",
        "notes_detail": "",
    }
    missing_alerters: list[str] = []
    preflight_issues = check_rule_preflight(
        rule_text, custom_alerters, repo_root, rule_path=rule, missing_out=missing_alerters
    )
    preflight_errors = [issue for issue in preflight_issues if issue[0] == "error"]
    preflight_warnings = [issue for issue in preflight_issues if issue[0] == "warning"]
    if preflight_issues:
        log_debug(
            f"preflight issues for {rule_name}: "
            + "; ".join(
                f"{severity} [{code}]: {detail}" for severity, code, detail in preflight_issues
            )
        )

    load_errors: list[str] = []
    if static_result is not None:
        # Batched: same schema and load checks, one ElastAlert process for all rules.
        schema_ok = bool(static_result.get("schema_ok"))
        schema = {
            "command": ["batch static check (load_yaml + load_options + load_modules)"],
            "exit_code": 0 if schema_ok else 1,
            "stdout": "",
            "stderr": static_result.get("schema_error", ""),
            "error": None,
        }
        if schema_ok and not preflight_errors:
            load_errors = list(static_result.get("load_errors") or [])
            result["load_check"] = {
                "ran": True,
                "batch": True,
                "errors": load_errors,
                "rule_type": static_result.get("rule_type"),
                "aggregation_query": bool(static_result.get("aggregation_query")),
            }
    else:
        schema = run_test_rule(
            ["--config", str(config_path), "--schema-only", str(rule)],
            repo_root,
            timeout,
        )
        schema_ok = schema["exit_code"] == 0 and schema["error"] is None
        if schema_ok and not preflight_errors:
            load_errors, result["load_check"] = check_rule_loads(
                rule, repo_root, timeout, config_path, missing_alerters
            )
    result["schema"] = schema

    if not schema_ok or preflight_errors or load_errors:
        codes: list[str] = []
        detail_parts: list[str] = []
        actual_parts: list[str] = []
        if not schema_ok:
            raw_detail = schema["error"] or schema["stderr"] or schema["stdout"] or ""
            detail = extract_error_detail(raw_detail)
            codes.append("SCHEMA_INVALID")
            schema_detail = f"schema validation failed (exit {schema['exit_code']})"
            if detail:
                schema_detail += f": {detail}"
            detail_parts.append(schema_detail)
            actual_parts.append(detail or summarize_output(raw_detail))
        if load_errors:
            codes.append("LOAD_ERROR")
            detail_parts.extend(load_errors)
            actual_parts.extend(load_errors)
        for _severity, code, detail in preflight_errors + preflight_warnings:
            codes.append(code)
            detail_parts.append(detail)
            actual_parts.append(detail)
        result["status"] = STATUS_ERROR
        result["expected_output"] = "valid YAML and schema, loadable rule and alerters"
        result["actual_output"] = " | ".join(part for part in actual_parts if part)
        result["notes"] = error_notes(codes)
        result["notes_detail"] = "; ".join(detail_parts)
        return result

    warning_codes = [code for _severity, code, _detail in preflight_warnings]
    warning_details = [detail for _severity, _code, detail in preflight_warnings]

    def finish(res: dict) -> dict:
        """Fold preflight warnings into the final result (they never hide a FAIL)."""
        if warning_codes:
            if res["status"] == "PASS":
                res["status"] = "WARN"
            res["notes"] = "; ".join(p for p in (res["notes"], error_notes(warning_codes)) if p)
            res["notes_detail"] = "; ".join(
                p for p in (res["notes_detail"], *warning_details) if p
            )
        return res

    rule_validate_dir = validate_dir / rule_id
    sample_dir = rule_validate_dir / "sample"
    expect_dir = rule_validate_dir / "expect"
    samples = sorted(
        p for p in sample_dir.glob("*") if p.is_file() and p.suffix in (".json", ".ndjson")
    ) if sample_dir.is_dir() else []
    expects = sorted(expect_dir.glob("*.json")) if expect_dir.is_dir() else []

    if not samples:
        if expects:
            result["status"] = STATUS_ERROR
            result["expected_output"] = summarize_output(read_text(expects[0]))
            result["notes"] = error_note("EXPECT_NO_SAMPLE")
            result["notes_detail"] = "expect/ exists but sample/ is empty"
        else:
            result["expected_output"] = "valid YAML and schema, loadable rule and alerters"
            result["notes"] = "static checks only (no sample data)"
        result["actual_output"] = "valid"
        return finish(result)

    rule_data = load_rule_data(rule) or {}
    if uses_aggregation_query(rule_data, result["load_check"]):
        result["status"] = "WARN"
        result["test_level"] = "Static"
        result["expected_output"] = "valid YAML and schema, loadable rule and alerters"
        result["actual_output"] = "valid; samples not run"
        result["notes"] = error_note("SAMPLE_NOT_SUPPORTED")
        result["notes_detail"] = (
            f"type {rule_data.get('type')}: the rule's matches come from an Elasticsearch aggregation "
            f"that elastalert-test-rule cannot compute from sample documents, so {len(samples)} sample "
            "file(s) were not run and no expect file was checked; static checks only"
        )
        return finish(result)

    pairing, leftovers = pair_expectations(samples, expects)
    aggregated = bool(pairing) and all(isinstance(value, list) for value in pairing.values())
    matched_alerters = select_custom_alerters(rule_text, custom_alerters or [])
    log_alerters = [
        alerter
        for alerter in matched_alerters
        if alerter.get("log_path_env") or alerter.get("log_dir_env")
    ]
    log_mode = bool(log_alerters)
    alert_rule_path: Path | None = None
    if log_mode:
        alert_rule_path, isolation_error = write_alert_only_rule(rule, log_alerters)
        if alert_rule_path is None:
            result["status"] = STATUS_ERROR
            result["test_level"] = "Log pattern"
            result["expected_output"] = "file-log alerter output"
            result["actual_output"] = isolation_error
            result["notes"] = error_note("RUN_ERROR")
            result["notes_detail"] = (
                f"samples not run: {isolation_error}. CI never runs --alert with the "
                "rule's full alert list, so other alerters cannot fire."
            )
            return finish(result)
        log_debug(
            "production file-log alerter(s): "
            + ", ".join(f"{a['module']}.{a['matched_class']}" for a in log_alerters)
            + f" -> --alert on {alert_rule_path.name} (alert: limited to these), isolated log env"
        )

    timestamp_field = rule_timestamp_field(rule_text)
    rule_filters = rule_data.get("filter") if "filter" in rule_data else None
    aggregation_rule = bool(rule_data.get("aggregation"))
    work_root = Path(tempfile.mkdtemp(prefix="elastalert-samples-"))
    sample_results = []
    run_errors: list[str] = []
    missing_value_samples: list[str] = []
    text_fields = [
        str(arg)
        for arg in list(rule_data.get("alert_text_args") or [])
        + list((rule_data.get("alert_text_kw") or {}).keys())
    ]
    missing_text_fields: set = set()

    try:
        for sample_index, sample in enumerate(samples):
            prepared = prepare_sample(sample, timestamp_field, work_root / "data", rule_filters)
            if prepared["problem"]:
                run_errors.append(f"{sample.name}: {prepared['problem']}")
            actual = {"alerts": 0, "matches": None, "log": "", "summary": "", "filter": prepared["filter"]}
            if prepared["all_excluded"]:
                actual["matches"] = 0  # Elasticsearch would return none of these documents
            record = {
                "sample": sample.relative_to(validate_dir).as_posix(),
                "format": prepared["format"],
                "documents": prepared["documents"],
                "expect": None,
                "commands": [],
                "match": None,
            }
            if prepared["path"] is not None:
                # 1) Debug-mode run: no alerter is created. Gives the run summary
                #    (matches) and the alerts ElastAlert raised after silencing.
                debug_run = run_test_rule(
                    [
                        "--config",
                        str(config_path),
                        "--data",
                        str(prepared["path"]),
                        "--formatted-output",
                        "--stop-error",
                        str(rule),
                    ],
                    repo_root,
                    timeout,
                )
                record["commands"].append(debug_run["command"])
                actual["summary"] = debug_run["stdout"]
                actual["matches"] = matches_from_summary(debug_run["stdout"])
                actual["alerts"] = count_debug_alerts(debug_run["stderr"], rule_name)
                if "<MISSING VALUE>" in (debug_run["stderr"] or ""):
                    missing_value_samples.append(sample.name)
                    try:
                        sample_docs = json.loads(prepared["path"].read_text(encoding="utf-8"))
                    except (OSError, ValueError):
                        sample_docs = []
                    missing_text_fields |= {
                        field
                        for field in text_fields
                        if not any(isinstance(d, dict) and _field_value(d, field)[0] for d in sample_docs)
                    }
                if debug_run["error"]:
                    run_errors.append(f"{sample.name}: {debug_run['error']}")
                elif debug_run["exit_code"] != 0:
                    detail = extract_error_detail(debug_run["stderr"] or debug_run["stdout"])
                    run_errors.append(
                        f"{sample.name}: exit {debug_run['exit_code']}" + (f" ({detail})" if detail else "")
                    )
                # 2) File-log alerter run: --alert on the isolated rule copy, log
                #    path redirected to a temp dir; its lines are the log output.
                if log_mode:
                    safe_stem = re.sub(r"[^A-Za-z0-9_.-]+", "_", sample.stem)
                    env_overrides, capture_paths, capture_dirs = build_capture_env(
                        log_alerters, rule_text, work_root / f"log_{sample_index:03d}_{safe_stem}"
                    )
                    alert_run = run_test_rule(
                        [
                            "--config",
                            str(config_path),
                            "--data",
                            str(prepared["path"]),
                            "--formatted-output",
                            "--stop-error",
                            "--alert",
                            str(alert_rule_path),
                        ],
                        repo_root,
                        timeout,
                        env_overrides=env_overrides,
                    )
                    record["commands"].append(alert_run["command"])
                    actual["log"] = read_captured_output(capture_paths, capture_dirs)
                    if alert_run["error"]:
                        run_errors.append(f"{sample.name} (file-log run): {alert_run['error']}")
                    elif alert_run["exit_code"] != 0:
                        detail = extract_error_detail(alert_run["stderr"] or alert_run["stdout"])
                        run_errors.append(
                            f"{sample.name} (file-log run): exit {alert_run['exit_code']}"
                            + (f" ({detail})" if detail else "")
                        )
                    log_debug(f"captured log for {sample.name}: {snippet(actual['log'])!r}")
            record.update(
                {
                    "alerts": actual["alerts"],
                    "matches": actual["matches"],
                    "summary_raw": actual["summary"],
                    "log_raw": actual["log"] if log_mode else None,
                    "actual_raw": actual["log"] if log_mode else actual["summary"],
                }
            )
            paired = pairing.get(sample)
            if isinstance(paired, list):
                record["expect"] = [p.relative_to(validate_dir).as_posix() for p in paired]
            elif paired is not None:
                record["expect"] = paired.relative_to(validate_dir).as_posix()
                record["expected_raw"] = read_text(paired)
            record["_actual"] = actual
            sample_results.append(record)
    finally:
        shutil.rmtree(work_root, ignore_errors=True)
        if alert_rule_path is not None:
            try:
                alert_rule_path.unlink()
            except OSError:
                pass

    kinds: set[str] = set()
    invalid: list[str] = []
    mismatch_details: list[str] = []
    expected_parts: list[str] = []
    actual_parts: list[str] = []

    if aggregated:
        aggregate_expects = next(iter(pairing.values()))
        expect_text = "\n".join(read_text(p) for p in aggregate_expects)
        expectation = parse_expectation(expect_text)
        matches_list = [s["_actual"]["matches"] for s in sample_results]
        combined = {
            "alerts": sum(s["_actual"]["alerts"] for s in sample_results),
            "matches": None if None in matches_list else sum(matches_list),
            "log": "\n".join(s["_actual"]["log"] for s in sample_results if s["_actual"]["log"]),
            "summary": "\n".join(s["_actual"]["summary"] for s in sample_results),
        }
        kinds, invalid, mismatches = check_expectation(expectation, combined, log_mode, aggregation_rule)
        names = ", ".join(p.name for p in aggregate_expects)
        mismatch_details.extend(f"all samples vs {names}: {m}" for m in mismatches)
        for item in sample_results:
            item["match"] = not (invalid or mismatches)
        expected_parts.append(f"{names} (all samples): {describe_expectation(expectation)}")
        actual_parts.append(f"all samples: {describe_actual(combined, log_mode)}")
    else:
        for item in sample_results:
            stem = Path(item["sample"]).stem
            actual_parts.append(f"{stem}: {describe_actual(item['_actual'], log_mode)}")
            if item.get("expected_raw") is None:
                continue
            expectation = parse_expectation(item["expected_raw"])
            item_kinds, item_invalid, item_mismatches = check_expectation(
                expectation, item["_actual"], log_mode, aggregation_rule
            )
            kinds |= item_kinds
            invalid.extend(f"{Path(item['expect']).name}: {m}" for m in item_invalid)
            filter_note = describe_filter_result(item["_actual"].get("filter"))
            mismatch_details.extend(
                f"{stem}: {m}" + (f" ({filter_note})" if filter_note else "") for m in item_mismatches
            )
            item["match"] = not (item_invalid or item_mismatches)
            expected_parts.append(f"{stem}: {describe_expectation(expectation)}")

    for item in sample_results:
        item["filter"] = item["_actual"].get("filter")
        item.pop("_actual", None)

    if missing_value_samples:
        warning_codes.append("ALERT_TEXT_MISSING_FIELD")
        warning_details.append(
            "alert text shows <MISSING VALUE> for "
            + ", ".join(missing_value_samples)
            + (
                f" (field(s) not in the documents: {', '.join(sorted(missing_text_fields))})"
                if missing_text_fields
                else ""
            )
        )

    has_expectations = bool(expects)
    unpaired_samples = [
        Path(item["sample"]).name for item in sample_results if item["expect"] is None
    ]
    codes: list[str] = []
    if invalid:
        codes.append("EXPECT_INVALID")
    if mismatch_details:
        codes.append("EXPECT_MISMATCH")
    if has_expectations and unpaired_samples:
        codes.append("EXPECT_MISSING")
        mismatch_details.append("no expect file for " + ", ".join(unpaired_samples))
    if leftovers:
        codes.append("EXPECT_UNPAIRED")
        mismatch_details.append("unpaired expect file(s): " + ", ".join(p.name for p in leftovers))
    if run_errors:
        codes.append("RUN_ERROR")

    result["test_level"] = test_level(True, kinds)
    result["expected_output"] = "; ".join(expected_parts) or "N/A (no expect file)"
    result["actual_output"] = "; ".join(actual_parts)
    if codes:
        result["status"] = STATUS_ERROR
        if not has_expectations:
            codes.insert(0, "NO_EXPECT")
        result["notes"] = error_notes(codes)
        result["notes_detail"] = "; ".join(invalid + mismatch_details + run_errors)
    elif has_expectations:
        result["status"] = "PASS"
        result["notes"] = f"{len(samples)} sample(s) matched expectation"
    else:
        result["status"] = "WARN"
        result["notes"] = error_notes(["NO_EXPECT"])
        result["notes_detail"] = "sample output shown, not asserted: add expect/<sample>.json"

    if is_new_term_rule(rule_data, result["load_check"]):
        history_note = (
            "new_term offline: no term history is loaded from the cluster, so a value counts as new "
            "the first time it appears in the sample"
        )
        detail = result["notes_detail"]
        result["notes_detail"] = f"{detail}; {history_note}" if detail else history_note
    if log_mode:
        capture_note = (
            "file-log alerter output captured (--alert on a rule copy limited to that "
            "alerter, log path redirected to a temp dir)"
        )
        detail = result["notes_detail"]
        result["notes_detail"] = f"{detail}; {capture_note}" if detail else capture_note
    result["samples"] = sample_results
    return finish(result)


def run_schema_tests(
    tests_root: Path,
    repo_root: Path,
    timeout: int,
    config_path: Path,
    custom_alerters: list[dict],
) -> list[dict]:
    """Run positive/negative rule fixtures and assert the validator outcome."""
    manifest_path = tests_root / "cases.json"
    if not manifest_path.is_file():
        return []
    try:
        manifest = json.loads(read_text(manifest_path))
    except ValueError as exc:
        return [
            {
                "no": 1,
                "case_id": "manifest",
                "category": "self-test",
                "rule_name": "schema-tests manifest",
                "rule_file": manifest_path.name,
                "expected_output": "valid JSON manifest",
                "actual_output": f"invalid JSON: {exc}",
                "status": "FAIL",
                "notes": "could not parse schema test manifest",
                "notes_detail": "",
            }
        ]
    cases = manifest.get("cases") if isinstance(manifest, dict) else manifest
    if not isinstance(cases, list):
        cases = []

    rules_dir = (tests_root / "rules").resolve()
    validate_dir = (tests_root / "validate").resolve()
    results: list[dict] = []
    for index, case in enumerate(cases, start=1):
        if not isinstance(case, dict):
            continue
        case_id = str(case.get("id") or f"case_{index}")
        expected_status = str(case.get("expect_status") or "PASS").upper()
        # A case can expect another status under a severity policy, e.g.
        # "expect_status_by_policy": {"VALIDATE_RULE_NAME_CHARS": {"error": "ERROR"}}.
        policies = {"VALIDATE_RULE_NAME_CHARS": RULE_NAME_POLICY, "VALIDATE_MISSING_CUSTOM_ALERTER": MISSING_ALERTER_POLICY}
        for policy, by_value in (case.get("expect_status_by_policy") or {}).items():
            if isinstance(by_value, dict) and policies.get(policy) in by_value:
                expected_status = str(by_value[policies[policy]]).upper()
        if expected_status == "FAIL":  # older manifests used FAIL for the top severity
            expected_status = STATUS_ERROR
        description = str(case.get("description") or case.get("title") or case_id)
        rule_rel = str(case.get("rule") or "")
        rule_path = (tests_root / rule_rel).resolve()
        note_checks = case.get("expect_note_contains") or []
        if isinstance(note_checks, str):
            note_checks = [note_checks]

        if not rule_path.is_file():
            results.append(
                {
                    "no": index,
                    "case_id": case_id,
                    "category": case.get("category", ""),
                    "rule_name": case.get("title") or case_id,
                    "rule_file": rule_rel,
                    "expected_output": expected_status,
                    "actual_output": "fixture file missing",
                    "status": "FAIL",
                    "notes": f"missing fixture rule: {rule_rel}",
                    "notes_detail": "",
                }
            )
            print(f"[schema-test][FAIL] {case_id} - missing fixture {rule_rel}", flush=True)
            continue

        case_alerters = (
            custom_alerters if case.get("use_custom_alerters", True) else []
        )
        result = validate_rule(
            rule_path,
            index,
            rules_dir,
            validate_dir,
            repo_root,
            timeout,
            config_path,
            case_alerters,
        )
        actual_status = result["status"]
        haystack = " ".join(
            [result.get("notes", ""), result.get("actual_output", "")]
        ).lower()
        missing_notes = [
            needle for needle in note_checks if str(needle).lower() not in haystack
        ]
        status_ok = actual_status == expected_status
        expectation_met = status_ok and not missing_notes
        notes_parts = [description]
        if not status_ok:
            notes_parts.append(
                f"expected {expected_status}, got {actual_status}"
            )
        if missing_notes:
            notes_parts.append(
                "missing expected diagnostic(s): " + ", ".join(str(n) for n in missing_notes)
            )
        if result.get("notes"):
            notes_parts.append(result["notes"])
        row = {
            "no": index,
            "case_id": case_id,
            "category": case.get("category", ""),
            "rule_name": case.get("title") or case_id,
            "rule_file": rule_rel,
            "expected_output": f"{expected_status} - {description}",
            "actual_output": f"{actual_status} - {result.get('notes', '')}",
            "status": "PASS" if expectation_met else "FAIL",
            "notes": "; ".join(notes_parts),
            "notes_detail": result.get("notes_detail", ""),
            "validator_result": result,
        }
        results.append(row)
        print(
            f"[schema-test][{row['status']}] {case_id} "
            f"(expected {expected_status}, actual {actual_status}) - {result.get('notes', '')}",
            flush=True,
        )
    return results


def escape_cell(value: str) -> str:
    return (value or "").replace("|", "\\|").replace("\r", " ").replace("\n", " ")


def sort_report_rows(rows: list[dict]) -> list[dict]:
    """Sort FAIL rows first, then WARN, then PASS, then by rule name."""
    status_rank = STATUS_RANK
    ordered = sorted(
        rows,
        key=lambda r: (
            status_rank.get(str(r.get("status", "")).upper(), 3),
            str(r.get("rule_name") or r.get("rule_file") or "").lower(),
        ),
    )
    for index, row in enumerate(ordered, start=1):
        row["no"] = index
    return ordered


TEST_LEVEL_ROWS = [
    (
        "Static",
        "`rules/<rule>.yml` only",
        "YAML, ElastAlert schema, rule and alerter load (required options), rule name and filter syntax",
    ),
    (
        "Count",
        '+ `validate/<rule>/sample/*.json` (OpenSearch/Elasticsearch export) and `expect/<sample>.json` with `{"alerts": N}` or `{"matches": N}`',
        "the rule logic: how many alerts the sample documents raise",
    ),
    (
        "Log pattern",
        '+ `expect/<sample>.json` with log-line patterns (`<*>`, `<DETECTED_TS>`, `re:`)',
        "the exact lines a file-log alerter writes",
    ),
    (
        "Run (no expect)",
        "sample without expect file",
        "runs the rule and shows the counts; WARN because nothing is asserted",
    ),
]


ISSUE_CODE_RE = re.compile(r"\[([A-Z][A-Z0-9_]+)\]")
SUMMARY_MAX_ACTION_ROWS = _env_int("VALIDATE_SUMMARY_MAX_ROWS", 200, minimum=1)


def issue_codes(row: dict) -> list[str]:
    codes: list[str] = []
    for code in ISSUE_CODE_RE.findall(row.get("notes") or ""):
        if code in ERROR_BY_CODE and code not in codes:
            codes.append(code)
    return codes


def shares(counts: list[int]) -> list[int]:
    """Whole percentages that add up to exactly 100 (largest remainder; same as report_html.shares)."""
    total = sum(counts)
    if total <= 0:
        return [0 for _ in counts]
    result = [100 * count // total for count in counts]
    order = sorted(range(len(counts)), key=lambda i: (-(100 * counts[i] % total), i))
    for i in order[: 100 - sum(result)]:
        result[i] += 1
    return result


def _gate_line(summary: dict) -> str:
    if summary.get("deploy_allowed"):
        return "**Gate: PASSED** - no ERROR (WARN is allowed); jobs that depend on this check can run."
    # Rule ERRORs and failed self-tests are counted apart, as in the HTML banner,
    # so the number matches the ERROR column.
    failed_tests = summary.get("schema_tests_fail", 0)
    return (
        f"**Gate: BLOCKED** - {summary.get('error', 0)} ERROR"
        + (f", {failed_tests} failed self-test(s)" if failed_tests else "")
        + "; fix them and run the check again."
    )


def _short(text: str, limit: int = 160) -> str:
    text = " ".join((text or "").split())
    return text if len(text) <= limit else text[: limit - 3] + "..."


def _overview_lines(results: list[dict], summary: dict, schema_tests: list[dict]) -> list[str]:
    rules = [r for r in results if not str(r.get("rule_name", "")).startswith("(no rule)")]
    # The self-tests column only when the validator's own fixtures ran (self-tests: true).
    head = "| ERROR | WARN | PASS | Rules checked |" + (" Schema self-tests |" if schema_tests else "")
    orphans = len(results) - len(rules)  # validate/<name>/ with no rule: a WARN row, not a rule
    checked = f"{len(rules)}" + (f" (+{orphans} test folder(s) with no rule)" if orphans else "")
    row = f"| {summary['error']} | {summary['warn']} | {summary['pass']} | {checked} |" + (
        f" {summary.get('schema_tests_pass', 0)}/{summary.get('schema_tests_total', 0)} passed |"
        if schema_tests
        else ""
    )
    lines = [
        _gate_line(summary),
        "",
        head,
        "| --- | --- | --- | --- |" + (" --- |" if schema_tests else ""),
        row,
        "",
        COUNTED_ONCE,
        "",
        "### Test coverage",
        "",
        "| Test Level | Rules | Share |",
        "| --- | --- | --- |",
    ]
    levels: dict[str, int] = {}
    for row in rules:
        level = row.get("test_level") or "Static"
        levels[level] = levels.get(level, 0) + 1
    order = ["Log pattern + Count", "Log pattern", "Count", "Summary", "Run (no expect)", "Static"]
    ordered = sorted(levels, key=lambda name: (order.index(name) if name in order else len(order), name))
    for level, percent in zip(ordered, shares([levels[name] for name in ordered])):
        # Never hide a count: 1 of 600 is "<1%", 599 of 600 is ">99%".
        label = "<1%" if levels[level] and not percent else (
            ">99%" if percent == 100 and levels[level] < len(rules) else f"{percent}%"
        )
        lines.append(f"| {level} | {levels[level]} | {label} |")
    return lines


def _issues_by_type_lines(results: list[dict]) -> list[str]:
    by_code: dict[str, list[str]] = {}
    for row in results:
        for code in issue_codes(row):
            by_code.setdefault(code, []).append(str(row.get("rule_name")))
    lines = ["### Issues by type", ""]
    if not by_code:
        return lines + ["No issues found.", ""]
    lines += [
        "Rules with each code. One rule can have more than one code, so these numbers can add up "
        "to more than the ERROR / WARN totals above.",
        "",
    ]
    lines += [
        "| Severity | Error Code | Rules | Message | Examples |",
        "| --- | --- | --- | --- | --- |",
    ]
    for code in sorted(
        by_code,
        key=lambda c: (STATUS_RANK.get(ERROR_BY_CODE[c]["status"], 3), -len(by_code[c]), c),
    ):
        names = by_code[code]
        examples = ", ".join(names[:3]) + (f" (+{len(names) - 3} more)" if len(names) > 3 else "")
        lines.append(
            f"| {ERROR_BY_CODE[code]['status']} | {code} | {len(names)} | "
            f"{escape_cell(ERROR_BY_CODE[code]['message'])} | {escape_cell(examples)} |"
        )
    return lines


def _action_lines(results: list[dict], limit: int | None) -> list[str]:
    action = [r for r in results if r.get("status") in (STATUS_ERROR, "WARN")]
    lines = ["### Rules needing action (ERROR first, then WARN)", ""]
    if not action:
        return lines + ["None - every rule passed.", ""]
    shown = action if limit is None else action[:limit]
    lines += [
        "| No. | Status | Rule Name | File | Issues | Key detail |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    for number, row in enumerate(shown, start=1):
        codes = ", ".join(issue_codes(row)) or "-"
        detail = row.get("notes_detail") or row.get("actual_output") or ""
        lines.append(
            f"| {number} | {row['status']} | {escape_cell(str(row['rule_name']))} | "
            f"{escape_cell(row.get('path') or row.get('rule_file', ''))} | "
            f"{codes} | {escape_cell(_short(detail))} |"
        )
    if limit is not None and len(action) > limit:
        lines.append("")
        rest = action[limit:]
        errors = sum(1 for r in rest if r.get("status") == STATUS_ERROR)
        parts = ", ".join(p for p in (f"{errors} ERROR" if errors else "", f"{len(rest) - errors} WARN" if len(rest) - errors else "") if p)
        lines.append(
            f"... and {len(rest)} more ({parts}): see the attached "
            "validation-report.csv / validation-report.md."
        )
    return lines


def _definition_lines(results: list[dict], only_seen: bool) -> list[str]:
    seen = {
        entry["code"]: sum(1 for r in results if entry["code"] in issue_codes(r))
        for entry in ERROR_CATALOG
    }
    entries = [e for e in ERROR_CATALOG if seen[e["code"]] or not only_seen]
    title = "Error types in this run" if only_seen else "Error Types"
    lines = [f"### {title}" if only_seen else f"## {title}", ""]
    if not entries:
        return lines + ["No error types in this run.", ""]
    if not only_seen:
        lines += ["Codes found in this run first, then the full reference.", ""]
    lines += [
        "| Error Code | Severity | In This Run | Message (shown in Notes) | Meaning | Developer fix |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    for entry in sorted(
        entries,
        key=lambda item: (
            seen[item["code"]] == 0,
            STATUS_RANK.get(item["status"].upper(), 3),
            item["code"],
        ),
    ):
        lines.append(
            "| {code} | {status} | {count} | {message} | {meaning} | {fix} |".format(
                code=escape_cell(entry["code"]),
                status=entry["status"],
                count=seen[entry["code"]] or "-",
                message=escape_cell(entry["message"]),
                meaning=escape_cell(entry["meaning"]),
                fix=escape_cell(entry["fix"]),
            )
        )
    return lines


COUNTED_ONCE = (
    "Each rule counts once, under its worst result: a rule with an ERROR and a WARN counts as ERROR."
)
HOW_IT_WORKS = (
    "It runs offline in the ElastAlert2 image. It never connects to Elasticsearch or OpenSearch "
    "and never sends an alert."
)
SAMPLE_LOGS_NOTE = (
    "filters using term, terms, match, match_phrase, range, exists, prefix, wildcard, regexp or bool "
    "are tested on your samples. For query_string, script and other types, every sample is kept, "
    "so a PASS proves less."
)


def _limits_text(code: str = "`") -> str:
    """The load limits, e.g. for the report footer (code="" for plain text)."""
    return (
        "{c}run_every{c} at least {min_run_every_seconds} s, {c}buffer_time{c} at most "
        "{max_buffer_time_minutes} min, {c}max_query_size{c} at most {max_query_size} "
        "(VALIDATE_MIN_RUN_EVERY_SECONDS, VALIDATE_MAX_BUFFER_TIME_MINUTES, "
        "VALIDATE_MAX_QUERY_SIZE)."
    ).format(c=code, **LOAD_LIMITS)


def _footnote_lines() -> list[str]:
    return [
        f"- **How this check works.** {HOW_IT_WORKS}",
        f"- **Sample logs:** {SAMPLE_LOGS_NOTE}",
        f"- **Load limits:** {_limits_text()}",
    ]


def render_summary_markdown(
    results: list[dict], summary: dict, schema_tests: list[dict] | None = None
) -> str:
    """Key information for the e-mail and the CI job summary (scales to 500+ rules)."""
    schema_tests = schema_tests or []
    lines = ["# ElastAlert2 Rule Validation Summary", ""]
    lines += _overview_lines(results, summary, schema_tests)
    lines += [""] + _issues_by_type_lines(results)
    lines += [""] + _action_lines(results, SUMMARY_MAX_ACTION_ROWS)
    passed = summary.get("pass", 0)
    lines += [
        "",
        f"{passed} rule(s) passed; every rule is listed in the attached validation-report.csv "
        "and validation-report.md.",
        "",
    ]
    lines += _definition_lines(results, only_seen=True)
    failed_tests = [t for t in schema_tests if t.get("status") == "FAIL"]
    if failed_tests:
        lines += ["", "### Failed schema self-tests", "", "| Case | Expected | Actual |", "| --- | --- | --- |"]
        for test in failed_tests:
            lines.append(
                f"| {escape_cell(str(test.get('rule_name')))} | {escape_cell(test.get('expected_output', ''))} | "
                f"{escape_cell(test.get('actual_output', ''))} |"
            )
    lines += [""] + _footnote_lines() + [""]
    return "\n".join(lines)


def render_markdown(results: list[dict], summary: dict, schema_tests: list[dict] | None = None) -> str:
    """Full report: summary, every rule, the full error reference, self-tests."""
    schema_tests = schema_tests or []
    lines = ["# ElastAlert2 Rule Validation Report", ""]
    lines += _overview_lines(results, summary, schema_tests)
    lines += [""] + _issues_by_type_lines(results)
    lines += [""] + _action_lines(results, None)
    lines += [
        "",
        "## All Rules",
        "",
        *_footnote_lines(),
        "",
        "| No. | Rule Name | Test Level | Expected Output | Actual Output | Status | Notes |",
        "| --- | --- | --- | --- | --- | --- | --- |",
    ]
    for r in results:
        lines.append(
            "| {no} | {name} | {level} | {expected} | {actual} | {status} | {notes} |".format(
                no=r["no"],
                name=escape_cell(r["rule_name"]),
                level=escape_cell(r.get("test_level", "")),
                expected=escape_cell(r["expected_output"]),
                actual=escape_cell(r["actual_output"]),
                status=escape_cell(r["status"]),
                notes=escape_cell(r["notes"]),
            )
        )
    lines += [""] + _definition_lines(results, only_seen=False)
    lines += ["", "## Test Levels", "", "| Test Level | Needs | Checks |", "| --- | --- | --- |"]
    for level, needs, checks in TEST_LEVEL_ROWS:
        lines.append(f"| {level} | {escape_cell(needs)} | {escape_cell(checks)} |")
    if schema_tests:
        lines += [
            "",
            "## Schema Self-Tests",
            "",
            "| No. | Case | Expected | Actual | Status | Notes |",
            "| --- | --- | --- | --- | --- | --- |",
        ]
        for r in schema_tests:
            lines.append(
                "| {no} | {name} | {expected} | {actual} | {status} | {notes} |".format(
                    no=r["no"],
                    name=escape_cell(str(r.get("rule_name") or r.get("case_id") or "")),
                    expected=escape_cell(r.get("expected_output", "")),
                    actual=escape_cell(r.get("actual_output", "")),
                    status=escape_cell(r.get("status", "")),
                    notes=escape_cell(r.get("notes", "")),
                )
            )
    lines.append("")
    return "\n".join(lines)


def write_junit_report(results: list[dict], schema_tests: list[dict], path: Path) -> None:
    """JUnit XML: GitLab shows it in the merge request and the pipeline Tests tab."""
    from xml.sax.saxutils import escape, quoteattr

    def suite(name: str, rows: list[dict], failed: set) -> list[str]:
        failures = sum(1 for r in rows if r.get("status") in failed)
        out = [f'  <testsuite name={quoteattr(name)} tests="{len(rows)}" failures="{failures}">']
        for row in rows:
            attrs = f'classname={quoteattr(name)} name={quoteattr(str(row.get("rule_name")))}'
            if row.get("path"):
                attrs += f" file={quoteattr(str(row['path']))}"
            out.append(f"    <testcase {attrs}>")
            if row.get("status") in failed:
                out.append(
                    f"      <failure message={quoteattr(row.get('notes') or '')}>"
                    f"{escape(row.get('notes_detail') or row.get('actual_output') or '')}</failure>"
                )
            elif row.get("status") == "WARN":
                out.append(f"      <system-out>{escape('WARN: ' + (row.get('notes') or ''))}</system-out>")
            out.append("    </testcase>")
        out.append("  </testsuite>")
        return out

    lines = ['<?xml version="1.0" encoding="UTF-8"?>', '<testsuites name="elastalert2-rule-validation">']
    lines += suite("rules", results, {STATUS_ERROR})
    if schema_tests:
        lines += suite("validator-self-tests", schema_tests, {"FAIL"})
    lines.append("</testsuites>")
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def build_summary(results: list[dict], schema_tests: list[dict], duration_seconds: float | None) -> dict:
    """Counts for every report. Each rule row counts once, under its status."""
    error_count = sum(1 for r in results if r["status"] == STATUS_ERROR)
    summary = {
        "total": len(results),
        "error": error_count,
        "fail": error_count,  # kept for older readers of the JSON report
        "warn": sum(1 for r in results if r["status"] == "WARN"),
        "pass": sum(1 for r in results if r["status"] == "PASS"),
        "schema_tests_total": len(schema_tests),
        "schema_tests_pass": sum(1 for r in schema_tests if r["status"] == "PASS"),
        "schema_tests_fail": sum(1 for r in schema_tests if r["status"] == "FAIL"),
        "load_limits": LOAD_LIMITS,
        # Severity policies of this run (they decide two codes' severity).
        "policies": {
            "VALIDATE_RULE_NAME_CHARS": RULE_NAME_POLICY,
            "VALIDATE_MISSING_CUSTOM_ALERTER": MISSING_ALERTER_POLICY,
        },
        "duration_seconds": duration_seconds,
    }
    summary["deploy_allowed"] = summary["error"] == 0 and summary["schema_tests_fail"] == 0
    return summary


def write_report_files(report: dict, report_dir: Path) -> tuple[str, list[str]]:
    """Write every report from one report dict; returns (summary Markdown, file names)."""
    results, summary, schema_tests = report["rules"], report["summary"], report["schema_tests"]
    json_path = report_dir / "validation-report.json"
    md_path = report_dir / "validation-report.md"
    summary_path = report_dir / "validation-summary.md"
    csv_path = report_dir / "validation-report.csv"
    junit_path = report_dir / "validation-junit.xml"
    json_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
    md_path.write_text(render_markdown(results, summary, schema_tests), encoding="utf-8")
    summary_text = render_summary_markdown(results, summary, schema_tests)
    summary_path.write_text(summary_text, encoding="utf-8")
    write_csv_report(results, csv_path)
    write_junit_report(results, schema_tests, junit_path)
    html_files = write_html_reports(report, report_dir)
    names = [summary_path.name, md_path.name, csv_path.name, json_path.name, junit_path.name, *html_files]
    return summary_text, names


def write_html_reports(report: dict, report_dir: Path) -> list[str]:
    """validation-summary.html (e-mail body) and validation-report.html (artifact)."""
    try:
        import report_html
    except ImportError as exc:  # report_html.py not copied next to this script
        log_debug(f"HTML report skipped: {exc}")
        return []
    note = _limits_text(code="")
    (report_dir / "validation-summary.html").write_text(
        report_html.render_html(report, ERROR_CATALOG, STATUS_RANK, "summary", SUMMARY_MAX_ACTION_ROWS, note),
        encoding="utf-8",
    )
    (report_dir / "validation-report.html").write_text(
        report_html.render_html(report, ERROR_CATALOG, STATUS_RANK, "full", None, note),
        encoding="utf-8",
    )
    return ["validation-summary.html", "validation-report.html"]


def write_csv_report(results: list[dict], path: Path) -> None:
    """One row per rule, for filtering 500+ rules in a spreadsheet."""
    import csv

    with path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.writer(handle)
        writer.writerow(
            ["No.", "Status", "Rule Name", "File", "Test Level", "Issues", "Notes", "Detail", "Expected Output", "Actual Output"]
        )
        for row in results:
            writer.writerow(
                [
                    row.get("no"),
                    row.get("status"),
                    row.get("rule_name"),
                    row.get("path") or row.get("rule_file"),
                    row.get("test_level"),
                    " ".join(issue_codes(row)),
                    row.get("notes"),
                    row.get("notes_detail"),
                    row.get("expected_output"),
                    row.get("actual_output"),
                ]
            )


def add_duplicate_logic_issues(results: list[dict], fingerprints: dict) -> None:
    """RULE_DUPLICATE_LOGIC: same index, type, filter and thresholds as another rule."""
    groups: dict[str, list[dict]] = {}
    for row in results:
        fingerprint = fingerprints.get(row.get("path"))
        if fingerprint:
            groups.setdefault(fingerprint, []).append(row)
    for rows in groups.values():
        if len(rows) < 2:
            continue
        for row in rows:
            other_files = [r["rule_file"] for r in rows if r is not row]
            others = ", ".join(other_files[:3]) + (f" (+{len(other_files) - 3} more)" if len(other_files) > 3 else "")
            detail = f"same index, type, filter and thresholds as {others}: the same query runs more than once"
            if row["status"] == "PASS":
                row["status"] = "WARN"
            row["notes"] = "; ".join(p for p in (row["notes"], error_note("RULE_DUPLICATE_LOGIC")) if p)
            row["notes_detail"] = "; ".join(p for p in (row["notes_detail"], detail) if p)


def add_cross_rule_issues(results: list[dict]) -> None:
    """DUPLICATE_RULE_NAME: ElastAlert refuses to load two rules with one name."""
    by_name: dict[str, list[dict]] = {}
    for row in results:
        by_name.setdefault(str(row["rule_name"]), []).append(row)
    for name, rows in by_name.items():
        if len(rows) < 2:
            continue
        for row in rows:
            others = ", ".join(r["rule_file"] for r in rows if r is not row)
            detail = f"rule name '{name}' is also used by {others}"
            row["status"] = STATUS_ERROR
            row["notes"] = "; ".join(p for p in (error_note("DUPLICATE_RULE_NAME"), row["notes"]) if p)
            row["notes_detail"] = "; ".join(p for p in (detail, row["notes_detail"]) if p)


def orphan_test_data_rows(validate_dir: Path, rules: list[Path], repo_root: Path) -> list[dict]:
    """ORPHAN_TEST_DATA: validate/<name>/ left behind by a deleted or renamed rule."""
    stems = {rule.stem for rule in rules}
    rows: list[dict] = []
    if not validate_dir.is_dir():
        return rows
    for directory in sorted(p for p in validate_dir.iterdir() if p.is_dir()):
        if directory.name.startswith(".") or directory.name in stems:
            continue
        rel = os.path.relpath(directory, repo_root)
        rows.append(
            {
                "no": 0,
                "rule_name": f"(no rule) {directory.name}",
                "rule_file": rel,
                "path": rel,
                "test_level": "-",
                "expected_output": f"a rule file {directory.name}.yml or .yaml",
                "actual_output": "rule file not found",
                "status": "WARN",
                "notes": error_note("ORPHAN_TEST_DATA"),
                "notes_detail": f"{rel}/ has no matching rule (deleted or renamed?)",
                "samples": [],
            }
        )
    return rows


def ci_metadata() -> dict:
    """Pipeline/run context for the report, for GitHub Actions and GitLab CI."""
    env = os.environ
    if env.get("GITHUB_ACTIONS") == "true":
        server = env.get("GITHUB_SERVER_URL", "https://github.com")
        repo = env.get("GITHUB_REPOSITORY", "")
        run_id = env.get("GITHUB_RUN_ID", "")
        return {
            "provider": "github",
            "project": repo,
            "ref": env.get("GITHUB_REF_NAME"),
            "tag": env.get("GITHUB_REF_NAME") if env.get("GITHUB_REF_TYPE") == "tag" else None,
            "commit": env.get("GITHUB_SHA"),
            "pipeline": run_id,
            "url": f"{server}/{repo}/actions/runs/{run_id}" if repo and run_id else None,
        }
    if env.get("GITLAB_CI"):
        return {
            "provider": "gitlab",
            "project": env.get("CI_PROJECT_PATH"),
            "ref": env.get("CI_COMMIT_REF_NAME"),
            "tag": env.get("CI_COMMIT_TAG"),
            "commit": env.get("CI_COMMIT_SHA"),
            "pipeline": env.get("CI_PIPELINE_ID"),
            "url": env.get("CI_JOB_URL"),
        }
    return {"provider": "local"}


def _gh_escape(value: str, prop: bool = False) -> str:
    value = (value or "").replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")
    if prop:
        value = value.replace(":", "%3A").replace(",", "%2C")
    return value


# GitHub shows at most 10 error and 10 warning annotations per step and drops
# the rest without notice. Rows are sorted ERROR first; the remainder is
# counted in one notice that points to the job summary and the report.
ANNOTATIONS_PER_LEVEL = 10


def emit_github_annotations(results: list[dict], rules_dir: Path, repo_root: Path) -> None:
    """FAIL/WARN rules as GitHub annotations on the rule file (pull request diff view)."""
    if os.environ.get("GITHUB_ACTIONS") != "true":
        return
    shown = {"error": 0, "warning": 0}
    hidden = {"error": 0, "warning": 0}
    for r in results:
        level = {STATUS_ERROR: "error", "FAIL": "error", "WARN": "warning"}.get(r.get("status", ""))
        if not level:
            continue
        if shown[level] >= ANNOTATIONS_PER_LEVEL:
            hidden[level] += 1
            continue
        shown[level] += 1
        path = r.get("path") or os.path.relpath(rules_dir / r["rule_file"], repo_root)
        message = r.get("notes", "")
        if r.get("notes_detail"):
            message += " | " + r["notes_detail"]
        print(
            f"::{level} file={_gh_escape(path, True)},"
            f"title={_gh_escape(str(r.get('rule_name')), True)}::{_gh_escape(message[:900])}",
            flush=True,
        )
    if hidden["error"] or hidden["warning"]:
        print(
            f"::notice title=More findings::{hidden['error']} more ERROR and {hidden['warning']} more WARN "
            f"rule(s) are not annotated (GitHub shows {ANNOTATIONS_PER_LEVEL} per type); "
            "see the job summary or the report artifact for all of them",
            flush=True,
        )


def write_github_step_summary(md_text: str) -> None:
    summary_path = os.environ.get("GITHUB_STEP_SUMMARY")
    if not summary_path:
        return
    try:
        with open(summary_path, "a", encoding="utf-8") as handle:
            handle.write(md_text + "\n")
    except OSError as exc:
        log_debug(f"cannot write GITHUB_STEP_SUMMARY: {exc}")


# Every file main() writes into --report-dir. main() deletes them first; the
# GitHub Action and the GitLab template do the same before the run starts.
REPORT_FILES = (
    "validation-report.json",
    "validation-report.md",
    "validation-summary.md",
    "validation-report.csv",
    "validation-junit.xml",
    "validation-summary.html",
    "validation-report.html",
)


def main() -> int:
    global DEBUG

    parser = argparse.ArgumentParser(description="Validate ElastAlert2 rules")
    parser.add_argument("--rules-dir", default="rules", help="Rules directory")
    parser.add_argument("--validate-dir", default="validate", help="Test data directory")
    parser.add_argument(
        "--schema-tests-dir",
        default="schema-tests",
        help="Positive/negative schema/unit self-test fixtures (default: schema-tests)",
    )
    parser.add_argument("--report-dir", default=".", help="Where to write reports")
    parser.add_argument(
        "--custom-filters-dir",
        default="",
        help=(
            "Directory containing custom filters overlaid from the "
            "modules repository (default: custom_filters, then "
            ".deps/modules/custom_filters; env CUSTOM_FILTERS_DIR)"
        ),
    )
    parser.add_argument("--timeout", type=int, default=120, help="Per-command timeout in seconds")
    parser.add_argument(
        "--config",
        default=os.environ.get("ELASTALERT_CONFIG", ""),
        help="ElastAlert config.yaml to use (default: config.yaml/config.yml in the repository, else a minimal offline config)",
    )
    parser.add_argument(
        "--custom-modules-dir",
        default="",
        help="Directory with custom Python packages used by rules (alerters, rule types, enhancements); env CUSTOM_MODULES_DIR",
    )
    parser.add_argument(
        "--jobs",
        type=int,
        default=_env_int("VALIDATE_JOBS", 0),
        help="Rules validated in parallel (default: number of CPUs, at most 8; env VALIDATE_JOBS)",
    )
    parser.add_argument(
        "--debug",
        action="store_true",
        help="Print command lines, exit codes and output snippets (or set VALIDATE_DEBUG=true)",
    )
    args = parser.parse_args()

    if args.debug:
        DEBUG = True
    jobs = args.jobs if args.jobs > 0 else min(8, os.cpu_count() or 2)

    repo_root = Path.cwd()
    rules_dir = Path(args.rules_dir).resolve()
    validate_dir = Path(args.validate_dir).resolve()
    report_dir = Path(args.report_dir).resolve()
    report_dir.mkdir(parents=True, exist_ok=True)
    # A report left by an earlier run must never be read as this run's result.
    for name in REPORT_FILES:
        try:
            (report_dir / name).unlink()
        except FileNotFoundError:
            pass

    if CONFIG_PROBLEMS:
        for problem in CONFIG_PROBLEMS:
            print(f"ERROR: invalid setting: {problem}", file=sys.stderr)
        print("ERROR: no rule was checked; fix the settings above", file=sys.stderr)
        return 2

    log_debug(f"debug enabled (VALIDATE_DEBUG={os.environ.get('VALIDATE_DEBUG')!r})")
    log_debug(f"test-rule binary: {TEST_RULE_BIN}")
    log_debug(f"repo_root={repo_root} rules_dir={rules_dir} validate_dir={validate_dir}")
    log_debug("Elasticsearch connection: not used (offline guard: no socket connection to other hosts)")

    if not rules_dir.is_dir():
        print(f"ERROR: rules directory not found: {rules_dir}", file=sys.stderr)
        return 2

    rules = discover_rules(rules_dir)
    if not rules:
        print(f"ERROR: no rule files found under {rules_dir}", file=sys.stderr)
        return 2

    step("Preparing offline validation config")
    config_path = Path(args.config).resolve() if args.config else prepare_offline_config(repo_root, report_dir)
    ok(f"config ready: {config_path.name}")

    filters_dir = resolve_custom_filters_dir(repo_root, args.custom_filters_dir or None)
    custom_alerters = discover_custom_alerters(filters_dir) if filters_dir else []
    modules_root = (args.custom_modules_dir or os.environ.get("CUSTOM_MODULES_DIR") or "").strip()
    if modules_root and Path(modules_root).is_dir():
        # Every package in the custom modules directory (custom_filters/,
        # elastalert_modules/, ...); the directory itself is on PYTHONPATH.
        for package in sorted(p for p in Path(modules_root).iterdir() if p.is_dir() and not p.name.startswith((".", "_"))):
            if filters_dir is None or package.resolve() != filters_dir:
                custom_alerters += discover_custom_alerters(package)
    if filters_dir:
        log_debug(
            f"custom_filters loaded dynamically from {filters_dir} "
            f"({len(custom_alerters)} alerter module(s))"
        )
        for alerter in custom_alerters:
            print(
                f"[custom-filter] {alerter['module']} -> "
                f"classes={','.join(alerter['classes'])} "
                f"log_path_env={alerter['log_path_env'] or '-'} "
                f"log_dir_env={alerter['log_dir_env'] or '-'}",
                flush=True,
            )
    else:
        log_debug("no custom_filters directory found")

    started = time.time()
    print(
        f"Validating {len(rules)} rule(s) from {rules_dir} "
        f"(debug={'on' if DEBUG else 'off'}, jobs={jobs}, config={config_path.name}, mode=offline)",
        flush=True,
    )

    # Schema + load checks for all rules in one ElastAlert process.
    skips: dict[Path, list[str]] = {}
    for rule in rules:
        missing: list[str] = []
        check_rule_preflight(read_text(rule), custom_alerters, repo_root, rule_path=rule, missing_out=missing)
        skips[rule] = missing
    static_results = batch_static_check(rules, skips, repo_root, args.timeout, config_path)
    if static_results is None:
        log_debug("batch static check unavailable: one schema/load subprocess per rule")
    else:
        ok(f"schema and load checks for {len(rules)} rule(s) in {time.time() - started:.1f}s")

    def run_one(item):
        index, rule = item
        return validate_rule(
            rule,
            index,
            rules_dir,
            validate_dir,
            repo_root,
            args.timeout,
            config_path,
            custom_alerters,
            static_result=(static_results or {}).get(rule) if static_results is not None else None,
        )

    from concurrent.futures import ThreadPoolExecutor

    with ThreadPoolExecutor(max_workers=jobs) as pool:
        results = list(pool.map(run_one, enumerate(rules, start=1)))
    ok(f"{len(rules)} rule(s) validated in {time.time() - started:.1f}s")

    add_cross_rule_issues(results)
    add_duplicate_logic_issues(results, {os.path.relpath(r, repo_root): logic_fingerprint(load_rule_data(r)) for r in rules})
    results.extend(orphan_test_data_rows(validate_dir, rules, repo_root))
    results = sort_report_rows(results)
    for result in results:
        detail = result.get("notes_detail")
        suffix = f" | {detail}" if detail else ""
        print(
            f"[{result['status']}] {result['rule_name']} ({result.get('test_level', '-')}) - "
            f"{result['notes']}{suffix}",
            flush=True,
        )

    schema_tests_dir = Path(args.schema_tests_dir).resolve()
    schema_tests: list[dict] = []
    if schema_tests_dir.is_dir():
        step(f"Running schema/unit self-tests from {schema_tests_dir}")
        schema_tests = run_schema_tests(
            schema_tests_dir,
            repo_root,
            args.timeout,
            config_path,
            custom_alerters,
        )
        ok(f"schema self-tests complete: {len(schema_tests)} case(s)")
    else:
        log_debug(f"schema tests directory not found: {schema_tests_dir}")

    schema_tests = sort_report_rows(schema_tests)
    summary = build_summary(results, schema_tests, round(time.time() - started, 1))
    ci = ci_metadata()
    report = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "ci": ci,
        "commit_tag": ci.get("tag"),
        "commit_sha": ci.get("commit"),
        "summary": summary,
        # The severity each code had in this run (after the policies above).
        "code_severity": {entry["code"]: entry["status"] for entry in ERROR_CATALOG},
        "rules": results,
        "schema_tests": schema_tests,
    }
    summary_text, written = write_report_files(report, report_dir)

    print("")
    print(summary_text)
    ok("reports written: " + ", ".join(written))
    emit_github_annotations(results, rules_dir, repo_root)
    write_github_step_summary(summary_text)
    print(
        f"Summary: total={summary['total']} error={summary['error']} "
        f"warn={summary['warn']} pass={summary['pass']} ({summary['duration_seconds']}s)",
        flush=True,
    )

    if not summary["deploy_allowed"]:
        print("RESULT: ERROR - gate blocked (rule ERRORs or failed self-tests)", flush=True)
        return 1
    print("RESULT: PASSED - gate open (no ERROR)", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
