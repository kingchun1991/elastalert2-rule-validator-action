# Changelog

## v1.0.2

Self-tests in debug mode, and every number in the reports checked.

- `debug: "true"` also runs the validator's self-tests (as `self-tests:
  "true"` does). The report shows the SELF-TESTS tile only when they ran; the
  run time moved to the RULES tile.
- Percentages add up to exactly 100% (15/8/5 of 28 showed 54% + 29% + 18% =
  101%). A share is never hidden: 1 of 600 is "<1%", 599 of 600 is ">99%".
- Test folders with no rule (`ORPHAN_TEST_DATA`, counted in WARN) are shown on
  the RULES tile and in the Markdown summary, so ERROR + WARN + PASS matches.
- The Markdown gate line keeps rule ERRORs and failed self-tests apart
  ("15 ERROR, 1 failed self-test(s)", not "16 ERROR").
- "... and N more (x ERROR, y WARN)" when the e-mail lists only the first rows.
- The report says that each rule counts once, under its worst result, and why
  "Issues by type" can add up to more. The bottom note is four short lines.
- `validation-report.json` records the run's severity policies
  (`summary.policies`) and each code's severity (`code_severity`).
- Self-test cases can expect a status per policy (`expect_status_by_policy`),
  so they pass whatever `VALIDATE_RULE_NAME_CHARS` /
  `VALIDATE_MISSING_CUSTOM_ALERTER` say.
- New `tests/test_report_numbers.py`: recounts every number in every report
  (e-mail and full HTML, Markdown, CSV, JUnit, e-mail subject, action outputs)
  from the rule rows and compares. The tests also run where the validator
  files sit in `scripts/`.
- `fetch_repo.py --debug` shows the real destination folder in its `git clone`
  hint.
- The reusable workflow runs action `v1.0.2`.
- No check or default severity changed.

## v1.0.1

- Shorter `description` in `action.yml`, so the action can be listed on
  GitHub Marketplace (which allows fewer than 125 characters).
- The reusable workflow runs action `v1.0.1`.
- No change to the checks, the reports or the validator files.

## v1.0.0

First public release.

- Composite action and reusable workflow. The reusable workflow runs the action
  of the same release.
- Runs offline in the ElastAlert2 image (`--network none`); no alerter is
  created. Every ElastAlert process the validator starts also blocks socket
  connections and host name lookups, and `new_term` rules load no term history,
  so nothing reaches a cluster even on runners with network access.
- Static checks: YAML, schema, rule and alerter load, filter syntax by query
  type, Elasticsearch/OpenSearch load, plaintext secrets (option names,
  credentials and secret parameters in URLs, `Authorization` values), duplicate
  names and logic.
- Sample tests: OpenSearch/Elasticsearch exports, filter simulation, alert and
  match counts, log patterns for custom file-log alerters. Aggregation rule
  types report `SAMPLE_NOT_SUPPORTED` (WARN) instead of a test that always
  passes.
- Reports: summary e-mail (works in Outlook and dark mode), searchable HTML,
  CSV, JUnit, job summary and pull request annotations (capped at GitHub's 10
  per type, with a notice for the rest).
- A run that produces no report always fails, and earlier reports are deleted
  first. Unknown setting values stop the run with exit code 2.
- The report e-mail is optional and off by default (`email: "true"` turns it
  on); no SMTP relay is needed otherwise.
