# ElastAlert2 Rule Validator (GitHub Action)

[![CI](https://github.com/kingchun1991/elastalert2-rule-validator-action/actions/workflows/ci.yml/badge.svg)](https://github.com/kingchun1991/elastalert2-rule-validator-action/actions/workflows/ci.yml)

This Action validates [ElastAlert2](https://github.com/jertel/elastalert2) rules
in CI, **offline**. It runs inside the ElastAlert2 Docker image you use in
production, with networking switched off, so it never connects to
Elasticsearch or OpenSearch and never sends an alert. Each rule is checked, run
against sample logs when you provide them, and reported as **ERROR / WARN / PASS**.

It needs a **Linux runner with Docker**: `ubuntu-*` GitHub-hosted runners, or a
self-hosted Linux runner with Docker. Windows and macOS runners are not
supported.

* **Demo repository:** [elastalert2-rule-validator-demo](https://github.com/kingchun1991/elastalert2-rule-validator-demo)
* **GitLab CI version:** [elastalert2-rule-validator-gitlab-ci](https://github.com/kingchun1991/elastalert2-rule-validator-gitlab-ci)

## Quick start

```yaml
# .github/workflows/validate-rules.yml
name: Validate ElastAlert2 rules
on: [push, pull_request]
jobs:
  validate:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
      - uses: kingchun1991/elastalert2-rule-validator-action@v1
        with:
          elastalert-image: jertel/elastalert2:2.31.0   # the version you run
```

The job fails when a rule has an ERROR, and always when no report could be
produced (for example a misspelt `rules-dir` or an image that cannot be pulled).
The action deploys nothing: make your deploy job depend on it (`needs:`). For an
image in a private registry, log in first, for example with
`docker/login-action`. Every result shows in three places:
* the job summary;
* annotations on the rule files in the pull request. GitHub shows at most 10
  error and 10 warning annotations per step; a notice counts the rest;
* the `elastalert2-validation-report` artifact. Give each validation in the
  same workflow run its own `artifact-name`.

To use it as a whole job instead of a step, call the reusable workflow:

```yaml
jobs:
  validate:
    uses: kingchun1991/elastalert2-rule-validator-action/.github/workflows/validate.yml@v1
    with:
      elastalert-image: jertel/elastalert2:2.31.0
```

The reusable workflow of a release runs the action of the same release, so
`validate.yml@v1.0.3` runs action `v1.0.3`.

## What gets checked

| Level | You provide | Checks |
| --- | --- | --- |
| **Static** | `rules/<rule>.yml` | YAML, ElastAlert schema, rule type and alerter load with required options (no alerter is created), filter syntax by query type, Elasticsearch/OpenSearch load, plaintext secrets, duplicate names and duplicate logic |
| **Count** | + `validate/<rule>/sample/*.json` and `expect/*.json` with `{"alerts": N}` | the rule logic: how many alerts the sample logs raise |
| **Log pattern** | + expected alert lines of a file-log alerter | the exact lines written, with `<*>` / `<DETECTED_TS>` / `re:` |

Highlights:
* **Nothing leaves the validator.** The container has no network, and every
  ElastAlert process the validator starts also blocks socket connections and
  host name lookups itself. This matters on runners with network access (the
  GitLab template) and when a rule or `config.yaml` names a real cluster. A
  custom module that tries to connect gets a `RUN_ERROR` that says so.
* **Filters are simulated on the samples.** `term`, `terms`, `match`,
  `match_phrase`, `range`, `exists`, `prefix`, `wildcard`, `regexp` and `bool`
  are evaluated first, so a typo in a field name gives 0 alerts and `must_not`
  excludes. ElastAlert's own offline mode ignores filters. The simulation and
  the `query_string` syntax check are tested against recorded answers of
  OpenSearch 2.19.1 and Elasticsearch 8.19.26.
* **High load is an ERROR:** leading wildcards, `.*` regexps, `script` and join
  queries, rules without a filter, `index: "*"`, too-short `run_every`, a large
  `buffer_time` or `max_query_size`.
* **Alerters are never created.** Rules run in ElastAlert's debug mode. A rule
  with a custom file-log alerter runs on a copy that keeps only that alerter,
  and its output goes to a temp file.
* **Fast:** schema and load checks run in one ElastAlert process, and samples
  run in parallel. About 500 rules take about 35 s.

## Test data

```
rules/login_failures.yml
validate/login_failures/sample/brute_force.json   # sample logs
validate/login_failures/expect/brute_force.json   # {"alerts": 1}
validate/login_failures/sample/normal_day.json
validate/login_failures/expect/normal_day.json    # {"alerts": 0}
```

* **Samples:** a raw OpenSearch/Elasticsearch `_search` response
  (*Discover → Inspect → Response*, or Dev Tools), a JSON array, one document,
  or NDJSON. Timestamps must be in the past.
* **Expect files:**
  * `{"alerts": N}`: alerts raised, after ElastAlert's re-alert window.
  * `{"matches": N}`: rule matches.
  * `{"alerts": 1, "log": ["[CRITICAL] TS=<DETECTED_TS> | RULE=x | host=<*>"]}`:
    for a custom file-log alerter.
* **Negative samples:** documents the rule must ignore, with `{"alerts": 0}`.
* **Pairing:** `sample/<case>.json` pairs with `expect/<case>.json`. A sample
  without an expect file gives a WARN.

## Inputs

| Input | Default | Description |
| --- | --- | --- |
| `rules-dir` | `rules` | rule files |
| `validate-dir` | `validate` | test data |
| `elastalert-image` | `jertel/elastalert2:2.31.0` | image the checks run in (your version or mirror) |
| `config-file` | | ElastAlert `config.yaml`, relative to the repository |
| `custom-modules-dir` | | folder with custom Python packages your rules use, e.g. one containing `custom_filters/` |
| `fail-on` | `error` | `error`, `warn` or `never`. Any other value fails the step. No report always fails, even with `never` |
| `rule-name-chars` | `warn` | special characters in rule names: `error`, `warn` or `off` |
| `missing-custom-alerter` | `error` | custom alerter that cannot be imported: `error` or `warn` |
| `min-run-every-seconds` | `60` | high-load limit |
| `max-buffer-time-minutes` | `60` | high-load limit |
| `max-query-size` | `10000` | high-load limit |
| `report-dir` | `elastalert2-validation` | where the reports go |
| `job-summary` | `true` | add the summary to the job summary |
| `upload-report` | `true` | upload the report artifact |
| `artifact-name` | `elastalert2-validation-report` | name of the report artifact; use a different one for each validation in a workflow run |
| `self-tests` | `false` | also run the validator's own fixtures (a maintainer check when you pin a new image; only then does the report show a SELF-TESTS tile) |
| `debug` | `false` | debug mode: print commands, exit codes and output snippets, and run the self-tests too (SELF-TESTS tile in the report) |
| `email` | `false` | send the report by e-mail, see [Report e-mail](#report-e-mail-optional) |
| `email-to`, `email-from`, `smtp-host`, `smtp-port` (`587`), `smtp-starttls` (`true`), `smtp-username`, `smtp-password` | | e-mail settings, used only when `email` is `true` |

`rule-name-chars`, `missing-custom-alerter` and the limits are checked too: a
value the validator does not know stops the run with exit code 2 and the reason,
instead of silently using the default.

**Outputs:**
* `status`: `PASSED`, `ERROR` or `NO_REPORT`.
* `errors`, `warnings`, `passed`: the counts.
* `report-dir`: where the reports are.

## Custom modules (optional)

Rules can use custom alerters, rule types or enhancements. Point
`custom-modules-dir` at the folder that contains the Python packages; for the
reusable workflow, `custom-modules-repository` checks out another repository.
Without the modules, a rule that references them reports
`CUSTOM_ALERTER_MISSING`, because ElastAlert would not load it.

The container has no network, so the validator cannot `pip install` what your
modules import. If they need packages that are not in the ElastAlert2 image,
build an image on top of it with those packages and pass it as
`elastalert-image`.

## Report e-mail (optional)

The e-mail is off by default and nothing needs an SMTP relay: the job summary,
the annotations and the report artifact carry the full result. To also e-mail
it, switch it on and give the relay:

```yaml
      - uses: kingchun1991/elastalert2-rule-validator-action@v1
        with:
          email: "true"
          email-to: rules-team@example.com
          email-from: ElastAlert CI <ci@example.com>
          smtp-host: smtp.example.com
          smtp-username: ${{ secrets.SMTP_USERNAME }}   # if the relay needs a login
          smtp-password: ${{ secrets.SMTP_PASSWORD }}
```

* With `email: "true"`, a missing `email-to`, `email-from` or `smtp-host` gives
  a warning that names it. A setting given while `email` is `false` gives a
  notice, so nothing is silently ignored.
* The e-mail never changes the result: if sending fails, the step shows a
  warning and the validation result stays as it was.
* GitHub-hosted runners block port 25; use your relay's submission port (587)
  or a self-hosted runner.

## Reports

| File | Contents |
| --- | --- |
| `validation-summary.html` | e-mail body. Works in old Outlook desktop and in dark mode |
| `validation-report.html` | every rule, searchable, with ERROR/WARN/PASS filters |
| `validation-report.csv` | one row per rule |
| `validation-junit.xml` | per-rule test results (JUnit) |
| `validation-report.md` / `.json` | full report |

Every report ends with the definition of each error code and how to fix it.

## Run locally

From your rules repository:

```bash
/path/to/elastalert2-rule-validator-action/run.sh --rules-dir rules --validate-dir validate --report-dir report
```

It uses the same image with networking off. Set `ELASTALERT2_IMAGE`,
`CUSTOM_MODULES_DIR` and `VALIDATE_*` the same way as the inputs.

## Limits

* **Filter simulation is conservative.** A document is removed only when the
  filter excludes it with every usual index mapping. `query_string`, `script`
  and similar queries are not simulated: their documents are kept, and a
  mismatch says how many were kept for that reason.
* **Index mappings are unknown offline.** A value equal to the filter value
  counts as a match, as on a `keyword` field, so `term` on a `text` field is
  not flagged. `x.keyword` and `x.raw` are read as the exact text of `x`.
* **Aggregation rule types** (`metric_aggregation`, `spike_aggregation`,
  `percentage_match`, and custom rule types with an aggregation query) ask the
  cluster to compute the aggregation. `elastalert-test-rule` cannot do that from
  sample documents, so their samples are not run: the rule gets the static
  checks and a WARN `SAMPLE_NOT_SUPPORTED` instead of a test that always passes.
* **`new_term` rules** load no term history offline: a value counts as new the
  first time it appears in the sample.
* **Alert aggregation** (`aggregation:` on any rule type) sends no alert
  offline, so assert `{"matches": N}`.
* **`hits`** is always 0 in ElastAlert's offline run summary.

## Versioning

Use `@v1`, which follows the latest 1.x release, or pin an exact tag such as
`@v1.0.3`. Release tags (`vX.Y.Z`) are never moved; only the major tag (`v1`)
moves to the latest release. For the strongest guarantee, pin the full commit
SHA of a release, as GitHub recommends for third-party actions.

## License

Apache-2.0, the same as ElastAlert2.
