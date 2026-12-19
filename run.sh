#!/usr/bin/env bash
# Run the ElastAlert2 rule validator inside an ElastAlert2 image, offline:
# --network none, so nothing (no Elasticsearch query, no alert) leaves the
# container. Used by action.yml, and for local runs from your rules repository:
#
#   /path/to/elastalert2-rule-validator-action/run.sh [validate_rules.py options]
#   e.g.  run.sh --rules-dir rules --validate-dir validate --report-dir report
#
# Environment:
#   ELASTALERT2_IMAGE    image to use (default jertel/elastalert2:2.31.0)
#   CUSTOM_MODULES_DIR   directory with custom Python packages your rules use,
#                        e.g. one that contains custom_filters/ (read-only, on PYTHONPATH)
#   ELASTALERT_CONFIG    config.yaml to use, relative to the current directory
#   VALIDATE_*           validator settings (see README), passed through
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
image="${ELASTALERT2_IMAGE:-jertel/elastalert2:2.31.0}"
args=(--rm --network none --user "$(id -u):$(id -g)" -e HOME=/tmp
      -v "$PWD:/work" -v "$here:/validator:ro" -w /work --entrypoint python3)
for name in VALIDATE_DEBUG VALIDATE_JOBS VALIDATE_RULE_NAME_CHARS VALIDATE_MISSING_CUSTOM_ALERTER \
            VALIDATE_MIN_RUN_EVERY_SECONDS VALIDATE_MAX_BUFFER_TIME_MINUTES VALIDATE_MAX_QUERY_SIZE \
            VALIDATE_SUMMARY_MAX_ROWS GITHUB_ACTIONS GITHUB_REPOSITORY GITHUB_RUN_ID GITHUB_REF_NAME \
            GITHUB_REF_TYPE GITHUB_SHA GITHUB_SERVER_URL GITLAB_CI CI_PROJECT_PATH CI_COMMIT_REF_NAME \
            CI_COMMIT_TAG CI_COMMIT_SHA CI_PIPELINE_ID CI_JOB_URL; do
  args+=(-e "$name")
done
if [ -n "${CUSTOM_MODULES_DIR:-}" ]; then
  modules="$(cd "$CUSTOM_MODULES_DIR" && pwd)"
  args+=(-v "$modules:/custom-modules:ro" -e PYTHONPATH=/custom-modules -e CUSTOM_MODULES_DIR=/custom-modules)
fi
if [ -n "${ELASTALERT_CONFIG:-}" ]; then
  args+=(-e "ELASTALERT_CONFIG=/work/${ELASTALERT_CONFIG#./}")
fi
exec docker run "${args[@]}" "$image" /validator/validator/validate_rules.py "$@"
