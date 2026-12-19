# ElastAlert2 Rule Validator (GitHub Action)

[![CI](https://github.com/kingchun1991/elastalert2-rule-validator-action/actions/workflows/ci.yml/badge.svg)](https://github.com/kingchun1991/elastalert2-rule-validator-action/actions/workflows/ci.yml)

This Action validates [ElastAlert2](https://github.com/jertel/elastalert2) rules
in CI, **offline**. It runs inside the ElastAlert2 Docker image you use in
production, with networking switched off, so it never connects to
Elasticsearch or OpenSearch and never sends an alert. Each rule is checked, run
against sample logs when you provide them, and reported as **ERROR / WARN / PASS**.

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

The job fails when a rule has an ERROR. For an image in a private registry,
log in first, for example with `docker/login-action`. Every result shows in three places:
* the job summary;
* annotations on the rule files in the pull request;
* the `elastalert2-validation-report` artifact.

To use it as a whole job instead of a step, call the reusable workflow:

```yaml
jobs:
  validate:
    uses: kingchun1991/elastalert2-rule-validator-action/.github/workflows/validate.yml@v1
    with:
      elastalert-image: jertel/elastalert2:2.31.0
```

## What gets checked

| Level | You provide | Checks |
| --- | --- | --- |
| **Static** | `rules/<rule>.yml` | YAML, ElastAlert schema, rule type and alerter load with required options (no alerter is created), filter syntax by query type, Elasticsearch/OpenSearch load, plaintext secrets, duplicate names and duplicate logic |
| **Count** | + `validate/<rule>/sample/*.json` and `expect/*.json` with `{"alerts": N}` | the rule logic: how many alerts the sample logs raise |
| **Log pattern** | + expected alert lines of a file-log alerter | the exact lines written, with `<*>` / `<DETECTED_TS>` / `re:` |

Highlights:
* **Filters are simulated on the samples.** `term`, `terms`, `match`,
  `match_phrase`, `range`, `exists`, `prefix`, `wildcard`, `regexp` and `bool`
  are evaluated first, so a typo in a field name gives 0 alerts. ElastAlert's
  own offline mode ignores filters.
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
| `fail-on` | `error` | `error`, `warn` or `never` |
| `rule-name-chars` | `warn` | special characters in rule names: `error`, `warn` or `off` |
| `missing-custom-alerter` | `error` | custom alerter that cannot be imported: `error` or `warn` |
| `min-run-every-seconds` | `60` | high-load limit |
| `max-buffer-time-minutes` | `60` | high-load limit |
| `max-query-size` | `10000` | high-load limit |
| `report-dir` | `elastalert2-validation` | where the reports go |
| `job-summary` | `true` | add the summary to the job summary |
| `upload-report` | `true` | upload the report artifact |
| `self-tests` | `false` | also run the validator's own fixtures |
| `email-to`, `email-from`, `smtp-host`, `smtp-port`, `smtp-starttls`, `smtp-username`, `smtp-password` | | optional report e-mail. GitHub-hosted runners block port 25 |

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
  filter certainly excludes it. `query_string`, `script` and similar queries
  are not simulated. Mappings are unknown offline, so `term` on a `text` field
  is not flagged.
* **Aggregation rules** never send alerts offline, so assert `{"matches": N}`.
* **`hits`** is always 0 in ElastAlert's offline run summary.

## Versioning

Use `@v1`, which follows the latest 1.x release, or pin an exact tag such as
`@v1.0.0`.

## License

Apache-2.0, the same as ElastAlert2.
