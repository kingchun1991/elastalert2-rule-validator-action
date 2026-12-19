"""Read the validation report: GitHub outputs, job summary and the final verdict."""
import json
import os
import sys
from pathlib import Path

report_dir = Path(os.environ["REPORT_DIR"])
exit_code = int(os.environ.get("VALIDATOR_EXIT") or 1)
fail_on = (os.environ.get("FAIL_ON") or "error").lower()
json_path = report_dir / "validation-report.json"


def write(name: str, value) -> None:
    with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as handle:
        handle.write(f"{name}={value}\n")


if not json_path.is_file():
    # Nothing was checked (image not available, rules directory missing,
    # invalid setting, ...). fail-on decides about findings, so even
    # fail-on: never fails here.
    write("status", "NO_REPORT")
    for name in ("errors", "warnings", "passed"):
        write(name, "")
    write("verdict", "fail")
    print(
        f"::error title=ElastAlert2 rule validation::no report was produced (validator exit {exit_code}), "
        "so no rule was checked; see the step log"
    )
    sys.exit(0)

summary = json.loads(json_path.read_text(encoding="utf-8")).get("summary", {})
errors = int(summary.get("error", summary.get("fail", 0)))
warnings = int(summary.get("warn", 0))
passed = int(summary.get("pass", 0))
status = "PASSED" if summary.get("deploy_allowed") else "ERROR"
write("status", status)
write("errors", errors)
write("warnings", warnings)
write("passed", passed)

if os.environ.get("JOB_SUMMARY", "true").lower() == "true" and os.environ.get("GITHUB_STEP_SUMMARY"):
    summary_md = report_dir / "validation-summary.md"
    if summary_md.is_file():
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as handle:
            handle.write(summary_md.read_text(encoding="utf-8") + "\n")

failed = {"error": exit_code != 0, "warn": exit_code != 0 or warnings > 0, "never": False}.get(fail_on, True)
write("verdict", "fail" if failed else "pass")
print(f"ElastAlert2 rule validation: {status} - {errors} ERROR, {warnings} WARN, {passed} PASS (fail-on: {fail_on})")
