# Changelog

## v1.0.0

First public release.

- Composite action and reusable workflow.
- Runs offline in the ElastAlert2 image (`--network none`); no alerter is created.
- Static checks: YAML, schema, rule and alerter load, filter syntax by query
  type, Elasticsearch/OpenSearch load, plaintext secrets, duplicate names and
  logic.
- Sample tests: OpenSearch/Elasticsearch exports, filter simulation, alert and
  match counts, log patterns for custom file-log alerters.
- Reports: summary e-mail (works in Outlook and dark mode), searchable HTML,
  CSV, JUnit, job summary and pull request annotations.
