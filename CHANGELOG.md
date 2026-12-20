# Changelog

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
