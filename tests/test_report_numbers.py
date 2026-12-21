"""Every number in every report must be right.

audit_report_dir() recounts everything from the rule rows in
validation-report.json, with its own parsing (not the report code), and
compares it with what each report shows: the e-mail HTML, the full HTML
report, both Markdown reports, the CSV, the JUnit XML, the e-mail subject and
the GitHub Action outputs.

The tests run it on generated reports: an empty run, all PASS, a mix with
test folders that have no rule and self-tests, a run where only a self-test
fails, ties in the percentages, and 600 rules (more rows than the e-mail
lists). To audit real runs:

    python3 tests/test_report_numbers.py <report-dir> [<report-dir> ...]
"""
import csv
import json
import os
import random
import re
import subprocess
import sys
import tempfile
import unittest
import xml.etree.ElementTree as ET
from fractions import Fraction
from html.parser import HTMLParser
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
# validator/ in the action repository; scripts/ where the files are vendored
# (for example a GitLab repository that keeps them in scripts/).
VALIDATOR = ROOT / "validator" if (ROOT / "validator" / "validate_rules.py").is_file() else ROOT / "scripts"
sys.path.insert(0, str(VALIDATOR))

import send_report_email  # noqa: E402
import validate_rules as v  # noqa: E402

CODE = re.compile(r"\[([A-Z][A-Z0-9_]+)\]")
RANK = {"ERROR": 0, "WARN": 1, "PASS": 2}
VOID = {"br", "meta", "input", "img", "hr", "link", "col", "base", "wbr"}


# --- a small DOM, so tables are read by structure, not by regex ------------


class Node:
    def __init__(self, tag, attrs, parent=None):
        self.tag, self.attrs, self.parent, self.children = tag, dict(attrs), parent, []

    def elements(self, tag=None):
        return [c for c in self.children if isinstance(c, Node) and (tag is None or c.tag == tag)]

    def walk(self):
        for child in self.children:
            if isinstance(child, Node):
                yield child
                yield from child.walk()

    def text(self) -> str:
        parts = []

        def collect(node):
            for child in node.children:
                if isinstance(child, str):
                    parts.append(child)
                elif child.tag == "br":
                    parts.append("\n")
                elif child.tag not in ("script", "style"):
                    collect(child)
                    if child.tag == "td":
                        parts.append("\n")

        collect(self)
        lines = [" ".join(line.replace("\xa0", " ").split()) for line in "".join(parts).split("\n")]
        return "\n".join(line for line in lines if line)


class DomBuilder(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.root = Node("#root", [])
        self.current = self.root

    def handle_starttag(self, tag, attrs):
        node = Node(tag, attrs, self.current)
        self.current.children.append(node)
        if tag not in VOID:
            self.current = node

    def handle_startendtag(self, tag, attrs):
        self.current.children.append(Node(tag, attrs, self.current))

    def handle_endtag(self, tag):
        node = self.current
        while node is not self.root and node.tag != tag:
            node = node.parent
        if node is not self.root:
            self.current = node.parent

    def handle_data(self, data):
        self.current.children.append(data)


def parse_html(text: str) -> Node:
    builder = DomBuilder()
    builder.feed(text)
    return builder.root


def table_rows(table: Node) -> list[list[str]]:
    rows = []
    for tr in table.elements("tr"):
        rows.append([td.text() for td in tr.elements("td")])
    return rows


# --- the truth, recounted from the rule rows -------------------------------


class Truth:
    def __init__(self, report: dict, catalog: dict):
        self.rows = report.get("rules") or []
        self.tests = report.get("schema_tests") or []
        self.summary = report.get("summary") or {}
        self.catalog = catalog
        self.status = {s: sum(1 for r in self.rows if r.get("status") == s) for s in RANK}
        self.orphans = sum(1 for r in self.rows if str(r.get("rule_name", "")).startswith("(no rule)"))
        self.rules = len(self.rows) - self.orphans
        self.codes = {id(r): self.codes_of(r) for r in self.rows}
        self.code_rules: dict[str, int] = {}
        for row in self.rows:
            for code in self.codes[id(row)]:
                self.code_rules[code] = self.code_rules.get(code, 0) + 1
        self.levels: dict[str, int] = {}
        for row in self.rows:
            if not str(row.get("rule_name", "")).startswith("(no rule)"):
                level = row.get("test_level") or "Static"
                self.levels[level] = self.levels.get(level, 0) + 1
        self.action = [r for r in self.rows if r.get("status") in ("ERROR", "WARN")]
        self.tests_pass = sum(1 for t in self.tests if t.get("status") == "PASS")
        self.tests_fail = sum(1 for t in self.tests if t.get("status") == "FAIL")
        self.blocked = self.status["ERROR"] > 0 or self.tests_fail > 0

    @staticmethod
    def codes_of(row: dict) -> list[str]:
        found = []
        for code in CODE.findall(row.get("notes") or ""):
            if code not in found:
                found.append(code)
        return found


def check_shares(problems, where, counts, shown):
    """Shown whole percentages: add up to 100 and each within 1 of the exact value."""
    total = sum(counts)
    if not total:
        return
    values = [0 if s == "<1%" else 100 if s == ">99%" else int(s.rstrip("%")) for s in shown]
    if sum(values) != 100:
        problems.append(f"{where}: percentages {shown} add up to {sum(values)}, not 100")
    for count, value, label in zip(counts, values, shown):
        exact = Fraction(100 * count, total)
        if abs(exact - value) >= 1:
            problems.append(f"{where}: {count}/{total} shown as {label}, exact {float(exact):.2f}%")
        if count and value == 0 and label != "<1%":
            problems.append(f"{where}: {count}/{total} shown as 0%")
        if count < total and label == "100%":
            problems.append(f"{where}: {count}/{total} shown as 100%")


def find_more(text: str) -> tuple[int, int, int]:
    """'and 174 more (40 ERROR, 134 WARN)' -> (174, 40, 134); (0, 0, 0) if absent."""
    match = re.search(r"and (\d+) more \(([^)]*)\)", text)
    if not match:
        return (0, 0, 0)
    parts = dict((kind, int(n)) for n, kind in re.findall(r"(\d+) (ERROR|WARN)", match.group(2)))
    return (int(match.group(1)), parts.get("ERROR", 0), parts.get("WARN", 0))


def want_more(truth, shown: int) -> tuple[int, int, int]:
    rest = truth.action[shown:]
    errors = sum(1 for r in rest if r.get("status") == "ERROR")
    return (len(rest), errors, len(rest) - errors) if rest else (0, 0, 0)


# --- HTML ------------------------------------------------------------------


def audit_html(problems, path: Path, truth: Truth, variant: str, limit: int | None):
    name = f"{path.name}"
    dom = parse_html(path.read_text(encoding="utf-8"))
    banner = next(
        (td for td in dom.walk() if td.tag == "td" and re.match(r"(BLOCKED|PASSED) - ", td.text())),
        None,
    )
    if banner is None:
        problems.append(f"{name}: no banner")
        return
    content = banner.parent.parent  # banner td -> tr -> content table
    blocks = content.elements("tr")
    # Banner
    headline = banner.text().split("\n")[0]
    if truth.blocked:
        want = f"BLOCKED - {truth.status['ERROR']} ERROR" + (
            f", {truth.tests_fail} failed self-test(s)" if truth.tests_fail else ""
        )
    else:
        want = "PASSED - no ERROR"
    if headline != want:
        problems.append(f"{name}: banner {headline!r}, want {want!r}")

    # KPI tiles
    tiles = []
    for td in dom.walk():
        if td.tag == "td" and td.attrs.get("valign") == "top" and "border-top:4px" in td.attrs.get("style", ""):
            tiles.append(td.text().split("\n"))
    labels = [t[0] for t in tiles]
    want_labels = ["ERROR", "WARN", "PASS", "RULES"] + (["SELF-TESTS"] if truth.tests else [])
    if labels != want_labels:
        problems.append(f"{name}: tiles {labels}, want {want_labels}")
    tile = {t[0]: t for t in tiles}
    for status in ("ERROR", "WARN", "PASS"):
        if status in tile and tile[status][1] != str(truth.status[status]):
            problems.append(f"{name}: {status} tile {tile[status][1]}, want {truth.status[status]}")
    if "RULES" in tile:
        if tile["RULES"][1] != str(truth.rules):
            problems.append(f"{name}: RULES tile {tile['RULES'][1]}, want {truth.rules}")
        caption = " ".join(tile["RULES"][2:])
        orphan_note = re.search(r"\+(\d+) test folder", caption)
        if truth.orphans and (not orphan_note or int(orphan_note.group(1)) != truth.orphans):
            problems.append(f"{name}: RULES tile does not say +{truth.orphans} test folder(s): {caption!r}")
        if not truth.orphans and orphan_note:
            problems.append(f"{name}: RULES tile mentions test folders but there are none")
        if truth.rules + truth.orphans != sum(truth.status.values()):
            problems.append(f"{name}: rules {truth.rules} + test folders {truth.orphans} != ERROR+WARN+PASS")
    if "SELF-TESTS" in tile and tile["SELF-TESTS"][1] != f"{truth.tests_pass}/{len(truth.tests)}":
        problems.append(f"{name}: SELF-TESTS tile {tile['SELF-TESTS'][1]}, want {truth.tests_pass}/{len(truth.tests)}")
    widths = sum(
        int(td.attrs["width"].rstrip("%"))
        for td in dom.walk()
        if td.tag == "td" and td.attrs.get("valign") == "top" and "border-top:4px" in td.attrs.get("style", "")
    )
    if tiles and widths + (len(tiles) - 1) > 100:
        problems.append(f"{name}: tile widths {widths}% + spacers exceed 100%")

    # Status bar and legend
    bar = [int(td.attrs["width"].rstrip("%")) for td in dom.walk() if td.tag == "td" and td.attrs.get("height") == "10"]
    counts = [truth.status[s] for s in ("ERROR", "WARN", "PASS")]
    if sum(counts):
        if sum(bar) != 100:
            problems.append(f"{name}: status bar widths {bar} add up to {sum(bar)}")
        if len(bar) != sum(1 for c in counts if c):
            problems.append(f"{name}: status bar has {len(bar)} segments for counts {counts}")
    legend_td = next((td for td in dom.walk() if td.tag == "td" and td.text().startswith("\u25a0 ERROR")), None)
    if legend_td is None:
        problems.append(f"{name}: no legend")
    else:
        found = re.findall(r"\u25a0 (ERROR|WARN|PASS) (\d+) \((<1%|>99%|\d+%)\)", legend_td.text().replace("\n", " "))
        if [(s, int(c)) for s, c, _p in found] != list(zip(("ERROR", "WARN", "PASS"), counts)):
            problems.append(f"{name}: legend counts {found}, want {counts}")
        check_shares(problems, f"{name} legend", counts, [p for _s, _c, p in found])

    # Sections
    sections: dict[str, list] = {}
    current = None
    for tr in blocks:
        tds = tr.elements("td")
        if not tds:
            continue
        td = tds[0]
        inner = [t for t in td.elements("table")]
        first = td.text().split("\n")[0] if td.text() else ""
        if not inner and "font-size:16px" in td.attrs.get("style", ""):
            current = first
            sections[current] = []
        elif current is not None:
            sections[current].append(("table", inner[0]) if inner else ("note", td.text()))

    def tables(title):
        return [x for kind, x in sections.get(title, []) if kind == "table"]

    def notes(title):
        return " ".join(x for kind, x in sections.get(title, []) if kind == "note")

    # Issues by type
    issue_tables = tables("Issues by type")
    shown_codes = {}
    if issue_tables:
        for cells in table_rows(issue_tables[0])[1:]:
            severity, code, count, _message, examples = (cells + [""] * 5)[:5]
            shown_codes[code] = int(count.split("\n")[0])
            if severity != truth.catalog.get(code, {}).get("status"):
                problems.append(f"{name}: {code} shown as {severity}, catalog says {truth.catalog.get(code, {}).get('status')}")
            more = re.search(r"\(\+(\d+) more\)", examples)
            extra = max(0, truth.code_rules.get(code, 0) - 3)
            if (int(more.group(1)) if more else 0) != extra:
                problems.append(f"{name}: {code} examples say +{more.group(1) if more else 0} more, want +{extra}")
    if shown_codes != truth.code_rules:
        problems.append(f"{name}: Issues by type {shown_codes}, want {truth.code_rules}")
    if not truth.code_rules and "No issues found." not in notes("Issues by type"):
        problems.append(f"{name}: no issues but no 'No issues found.'")

    # Rules needing action
    action_tables = tables("Rules needing action")
    action_rows = table_rows(action_tables[0])[1:] if action_tables else []
    want_rows = len(truth.action) if limit is None else min(limit, len(truth.action))
    if len(action_rows) != want_rows:
        problems.append(f"{name}: {len(action_rows)} action rows, want {want_rows}")
    if [int(r[0]) for r in action_rows] != list(range(1, len(action_rows) + 1)):
        problems.append(f"{name}: action rows are not numbered 1..{len(action_rows)}")
    ranks = [RANK.get(r[1], 9) for r in action_rows]
    if ranks != sorted(ranks):
        problems.append(f"{name}: action rows not ERROR first, then WARN")
    for cells, row in zip(action_rows, truth.action):
        shown = [c for c in cells[3].split("\n") if c != "-"]
        if cells[1] != row.get("status") or shown != truth.codes[id(row)]:
            problems.append(f"{name}: action row {cells[0]} {cells[1]} {shown} != {row.get('status')} {truth.codes[id(row)]}")
    if find_more(notes("Rules needing action")) != want_more(truth, want_rows):
        problems.append(f"{name}: 'and N more' says {find_more(notes('Rules needing action'))}, "
                        f"want {want_more(truth, want_rows)}")
    if not truth.action and "None - every rule passed." not in notes("Rules needing action"):
        problems.append(f"{name}: no action rows but no 'None - every rule passed.'")

    # Test coverage
    coverage_tables = tables("Test coverage")
    if truth.levels:
        rows = table_rows(coverage_tables[0])[1:] if coverage_tables else []
        shown = {r[0]: int(r[1]) for r in rows}
        if shown != truth.levels:
            problems.append(f"{name}: coverage {shown}, want {truth.levels}")
        check_shares(problems, f"{name} coverage", [int(r[1]) for r in rows], [r[2].split("\n")[-1] for r in rows])

    # Code definitions
    title = "Error types" if variant == "full" else "What the codes mean"
    definition_tables = tables(title)
    shown = {}
    for cells in (table_rows(definition_tables[0])[1:] if definition_tables else []):
        code = cells[0].split("\n")[0]
        shown[code] = 0 if cells[2] == "-" else int(cells[2])
    want = dict(truth.code_rules)
    if variant == "full":
        want = {code: truth.code_rules.get(code, 0) for code in truth.catalog}
    if shown != want:
        problems.append(f"{name}: '{title}' counts {shown}, want {want}")

    # Full report: every rule; self-tests
    if variant == "full":
        all_rows = [tr for tr in dom.walk() if tr.tag == "tr" and "data-status" in tr.attrs]
        by_status = {s: sum(1 for tr in all_rows if tr.attrs["data-status"] == s) for s in RANK}
        if len(all_rows) != len(truth.rows) or by_status != truth.status:
            problems.append(f"{name}: All rules has {len(all_rows)} rows {by_status}, want {len(truth.rows)} {truth.status}")
        tests_title, want_tests = "Validator self-tests", len(truth.tests)
    else:
        tests_title, want_tests = "Failed validator self-tests", truth.tests_fail
    test_tables = tables(tests_title)
    shown_tests = len(table_rows(test_tables[0])[1:]) if test_tables else 0
    if shown_tests != want_tests:
        problems.append(f"{name}: '{tests_title}' has {shown_tests} rows, want {want_tests}")


# --- Markdown --------------------------------------------------------------


def md_tables_after(lines: list[str], heading: str) -> list[list[str]]:
    """Cells of the first table after the line `heading` (data rows only)."""
    try:
        start = lines.index(heading)
    except ValueError:
        return []
    rows, in_table = [], False
    for line in lines[start + 1:]:
        if line.startswith("|"):
            in_table = True
            cells = [c.strip() for c in re.split(r"(?<!\\)\|", line)[1:-1]]
            if not all(set(c) <= {"-"} and c for c in cells):
                rows.append(cells)
        elif in_table or line.startswith("#"):
            break
    return rows[1:]  # without the header row


def audit_markdown(problems, path: Path, truth: Truth, full: bool, limit: int | None):
    name = path.name
    lines = path.read_text(encoding="utf-8").splitlines()
    gate = next((line for line in lines if line.startswith("**Gate:")), "")
    if truth.blocked:
        want = f"**Gate: BLOCKED** - {truth.status['ERROR']} ERROR" + (
            f", {truth.tests_fail} failed self-test(s)" if truth.tests_fail else ""
        ) + ";"
    else:
        want = "**Gate: PASSED**"
    if not gate.startswith(want):
        problems.append(f"{name}: gate {gate!r}, want it to start {want!r}")
    overview_header = next((i for i, line in enumerate(lines) if line.startswith("| ERROR | WARN | PASS | Rules checked |")), None)
    if overview_header is None:
        problems.append(f"{name}: no overview table")
    else:
        cells = [c.strip() for c in lines[overview_header + 2].split("|")[1:-1]]
        if cells[:3] != [str(truth.status[s]) for s in ("ERROR", "WARN", "PASS")]:
            problems.append(f"{name}: overview {cells[:3]}, want {truth.status}")
        checked = re.match(r"(\d+)(?: \(\+(\d+) test folder)?", cells[3])
        if not checked or int(checked.group(1)) != truth.rules or int(checked.group(2) or 0) != truth.orphans:
            problems.append(f"{name}: Rules checked {cells[3]!r}, want {truth.rules} (+{truth.orphans})")
        if bool(truth.tests) != (len(cells) == 5):
            problems.append(f"{name}: self-tests column shown={len(cells) == 5}, self-tests ran={bool(truth.tests)}")
        if truth.tests and cells[4] != f"{truth.tests_pass}/{len(truth.tests)} passed":
            problems.append(f"{name}: self-tests {cells[4]!r}, want {truth.tests_pass}/{len(truth.tests)} passed")
    coverage = md_tables_after(lines, "### Test coverage")
    if {r[0]: int(r[1]) for r in coverage} != truth.levels:
        problems.append(f"{name}: coverage {coverage}, want {truth.levels}")
    check_shares(problems, f"{name} coverage", [int(r[1]) for r in coverage], [r[2] for r in coverage])
    issues = md_tables_after(lines, "### Issues by type")
    if {r[1]: int(r[2]) for r in issues} != truth.code_rules:
        problems.append(f"{name}: Issues by type {[(r[1], r[2]) for r in issues]}, want {truth.code_rules}")
    action = md_tables_after(lines, "### Rules needing action (ERROR first, then WARN)")
    want_rows = len(truth.action) if limit is None else min(limit, len(truth.action))
    if len(action) != want_rows:
        problems.append(f"{name}: {len(action)} action rows, want {want_rows}")
    for cells, row in zip(action, truth.action):
        codes = [] if cells[4] == "-" else cells[4].split(", ")
        if cells[1] != row.get("status") or codes != truth.codes[id(row)]:
            problems.append(f"{name}: action row {cells[0]} {cells[1]} {codes} != {row.get('status')} {truth.codes[id(row)]}")
    text = "\n".join(lines)
    if find_more(text) != want_more(truth, want_rows):
        problems.append(f"{name}: 'and N more' says {find_more(text)}, want {want_more(truth, want_rows)}")
    definitions = md_tables_after(lines, "## Error Types" if full else "### Error types in this run")
    shown = {r[0]: 0 if r[2] == "-" else int(r[2]) for r in definitions}
    want = {code: truth.code_rules.get(code, 0) for code in truth.catalog} if full else truth.code_rules
    if shown != want:
        problems.append(f"{name}: error types {shown}, want {want}")
    if full:
        every = md_tables_after(lines, "## All Rules")
        if len(every) != len(truth.rows):
            problems.append(f"{name}: All Rules has {len(every)} rows, want {len(truth.rows)}")
        if truth.tests and len(md_tables_after(lines, "## Schema Self-Tests")) != len(truth.tests):
            problems.append(f"{name}: Schema Self-Tests rows != {len(truth.tests)}")
    else:
        passed = re.search(r"^(\d+) rule\(s\) passed", text, re.M)
        if not passed or int(passed.group(1)) != truth.status["PASS"]:
            problems.append(f"{name}: 'N rule(s) passed' wrong, want {truth.status['PASS']}")


# --- CSV, JUnit, subject, action outputs -----------------------------------


def audit_csv(problems, path: Path, truth: Truth):
    with path.open(encoding="utf-8", newline="") as handle:
        rows = list(csv.DictReader(handle))
    if len(rows) != len(truth.rows):
        problems.append(f"{path.name}: {len(rows)} rows, want {len(truth.rows)}")
    by_status = {s: sum(1 for r in rows if r["Status"] == s) for s in RANK}
    if by_status != truth.status:
        problems.append(f"{path.name}: statuses {by_status}, want {truth.status}")
    for line, row in zip(rows, truth.rows):
        if line["Issues"].split() != truth.codes[id(row)]:
            problems.append(f"{path.name}: {line['Rule Name']} issues {line['Issues']!r}, want {truth.codes[id(row)]}")


def audit_junit(problems, path: Path, truth: Truth):
    suites = {s.get("name"): s for s in ET.parse(path).getroot()}
    rules = suites.get("rules")
    if rules is None:
        problems.append(f"{path.name}: no rules suite")
        return
    cases = rules.findall("testcase")
    failures = sum(1 for c in cases if c.find("failure") is not None)
    if int(rules.get("tests")) != len(truth.rows) or len(cases) != len(truth.rows):
        problems.append(f"{path.name}: tests={rules.get('tests')} cases={len(cases)}, want {len(truth.rows)}")
    if int(rules.get("failures")) != truth.status["ERROR"] or failures != truth.status["ERROR"]:
        problems.append(f"{path.name}: failures={rules.get('failures')} ({failures}), want {truth.status['ERROR']}")
    tests = suites.get("validator-self-tests")
    if truth.tests:
        if tests is None or int(tests.get("tests")) != len(truth.tests) or int(tests.get("failures")) != truth.tests_fail:
            problems.append(f"{path.name}: self-test suite wrong, want {len(truth.tests)} tests, {truth.tests_fail} failures")
    elif tests is not None:
        problems.append(f"{path.name}: self-test suite present without self-tests")


def audit_subject(problems, report: dict, truth: Truth):
    subject = send_report_email.build_subject(report)
    match = re.search(r"\((\d+) ERROR, (\d+) WARN, (\d+) PASS(?:; self-tests: (\d+)/(\d+) passed)?\)$", subject)
    if not match:
        problems.append(f"subject has no counts: {subject!r}")
        return
    got = [int(x) for x in match.groups()[:3]]
    if got != [truth.status[s] for s in ("ERROR", "WARN", "PASS")]:
        problems.append(f"subject counts {got}, want {truth.status}")
    if truth.tests and match.group(4) is None:
        problems.append("subject does not give the self-tests")
    if truth.tests and match.group(4) and (int(match.group(4)), int(match.group(5))) != (truth.tests_pass, len(truth.tests)):
        problems.append(f"subject self-tests {match.group(4)}/{match.group(5)}, want {truth.tests_pass}/{len(truth.tests)}")
    if ("gate blocked" in subject) != truth.blocked:
        problems.append(f"subject gate wrong: {subject!r}")


def audit_action_outputs(problems, report_dir: Path, truth: Truth):
    script = ROOT / "scripts" / "action_result.py"
    if not script.is_file():  # only in the GitHub Action repository
        return
    with tempfile.TemporaryDirectory() as tmp:
        output = Path(tmp) / "out"
        output.write_text("")
        env = dict(os.environ, REPORT_DIR=str(report_dir), VALIDATOR_EXIT="1" if truth.blocked else "0",
                   FAIL_ON="error", GITHUB_OUTPUT=str(output), JOB_SUMMARY="false")
        subprocess.run([sys.executable, str(script)], env=env,
                       check=True, capture_output=True, text=True)
        values = dict(line.split("=", 1) for line in output.read_text().splitlines() if "=" in line)
    want = {"errors": str(truth.status["ERROR"]), "warnings": str(truth.status["WARN"]),
            "passed": str(truth.status["PASS"]), "status": "ERROR" if truth.blocked else "PASSED",
            "verdict": "fail" if truth.blocked else "pass"}
    for key, value in want.items():
        if values.get(key) != value:
            problems.append(f"action output {key}={values.get(key)}, want {value}")


def audit_report_dir(report_dir: Path) -> list[str]:
    report_dir = Path(report_dir)
    report = json.loads((report_dir / "validation-report.json").read_text(encoding="utf-8"))
    # Severity as the run had it (policies such as VALIDATE_RULE_NAME_CHARS=error
    # change it); older reports without code_severity use this checkout's catalog.
    catalog = {e["code"]: dict(e) for e in v.ERROR_CATALOG}
    for code, status in (report.get("code_severity") or {}).items():
        if code in catalog:
            catalog[code]["status"] = status
    truth = Truth(report, catalog)
    problems: list[str] = []
    summary = truth.summary
    # The JSON summary against the rows.
    for key, want in (("total", len(truth.rows)), ("error", truth.status["ERROR"]), ("warn", truth.status["WARN"]),
                      ("pass", truth.status["PASS"]), ("schema_tests_total", len(truth.tests)),
                      ("schema_tests_pass", truth.tests_pass), ("schema_tests_fail", truth.tests_fail)):
        if summary.get(key) != want:
            problems.append(f"summary {key}={summary.get(key)}, want {want}")
    if summary.get("deploy_allowed") != (not truth.blocked):
        problems.append(f"summary deploy_allowed={summary.get('deploy_allowed')}, want {not truth.blocked}")
    if sum(truth.status.values()) != len(truth.rows):
        problems.append(f"rows with a status other than ERROR/WARN/PASS: {len(truth.rows) - sum(truth.status.values())}")
    # Every rule's status is its worst code (so the counts and the codes agree).
    for row in truth.rows:
        codes = truth.codes[id(row)]
        unknown = [c for c in codes if c not in catalog]
        if unknown:
            problems.append(f"{row.get('rule_name')}: unknown codes {unknown}")
        severities = [catalog[c]["status"] for c in codes if c in catalog]
        worst = "ERROR" if "ERROR" in severities else "WARN" if "WARN" in severities else "PASS"
        if row.get("status") != worst:
            problems.append(f"{row.get('rule_name')}: status {row.get('status')} but its worst code is {worst} ({codes})")
    limit = v.SUMMARY_MAX_ACTION_ROWS
    audit_html(problems, report_dir / "validation-summary.html", truth, "summary", limit)
    audit_html(problems, report_dir / "validation-report.html", truth, "full", None)
    audit_markdown(problems, report_dir / "validation-summary.md", truth, False, limit)
    audit_markdown(problems, report_dir / "validation-report.md", truth, True, None)
    audit_csv(problems, report_dir / "validation-report.csv", truth)
    audit_junit(problems, report_dir / "validation-junit.xml", truth)
    audit_subject(problems, report, truth)
    audit_action_outputs(problems, report_dir, truth)
    return problems


# --- generated runs --------------------------------------------------------


def make_rows(rng, count, orphans=0, levels=("Static", "Count", "Log pattern", "Log pattern + Count")):
    by_severity = {s: [e["code"] for e in v.ERROR_CATALOG if e["status"] == s and e["code"] != "ORPHAN_TEST_DATA"]
                   for s in ("ERROR", "WARN")}
    rows = []
    for i in range(count):
        kind = rng.choice(["PASS", "PASS", "WARN", "ERROR", "BOTH"])
        codes = []
        if kind in ("ERROR", "BOTH"):
            codes += rng.sample(by_severity["ERROR"], rng.randint(1, 3))
        if kind in ("WARN", "BOTH"):
            codes += rng.sample(by_severity["WARN"], rng.randint(1, 2))
        status = "ERROR" if kind in ("ERROR", "BOTH") else kind
        rows.append({"rule_name": f"rule_{i:04d}", "path": f"rules/rule_{i:04d}.yml", "status": status,
                     "test_level": rng.choice(levels), "notes": v.error_notes(codes), "notes_detail": "",
                     "expected_output": "", "actual_output": ""})
    for i in range(orphans):
        rows.append({"rule_name": f"(no rule) gone_{i}", "path": f"validate/gone_{i}", "status": "WARN",
                     "test_level": "-", "notes": v.error_note("ORPHAN_TEST_DATA"), "notes_detail": "",
                     "expected_output": "", "actual_output": ""})
    return v.sort_report_rows(rows)


def make_tests(passed, failed):
    tests = [{"rule_name": f"case_{i}", "status": "PASS", "expected_output": "PASS", "actual_output": "PASS", "notes": ""}
             for i in range(passed)]
    tests += [{"rule_name": f"bad_case_{i}", "status": "FAIL", "expected_output": "ERROR", "actual_output": "PASS",
               "notes": ""} for i in range(failed)]
    return v.sort_report_rows(tests)


def write_run(directory: Path, rows, tests) -> Path:
    summary = v.build_summary(rows, tests, 1.5)
    report = {"generated_at": "2026-12-21T00:00:00+00:00", "ci": {"provider": "local"}, "commit_tag": None,
              "commit_sha": None, "summary": summary,
              "code_severity": {e["code"]: e["status"] for e in v.ERROR_CATALOG},
              "rules": rows, "schema_tests": tests}
    directory.mkdir(parents=True, exist_ok=True)
    v.write_report_files(report, directory)
    return directory


class ReportNumbersTests(unittest.TestCase):
    def run_case(self, rows, tests=()):
        with tempfile.TemporaryDirectory() as tmp:
            problems = audit_report_dir(write_run(Path(tmp), rows, list(tests)))
        self.assertEqual(problems, [])

    def test_empty_run(self):
        self.run_case([])

    def test_all_pass(self):
        self.run_case([r for r in make_rows(random.Random(1), 40) if r["status"] == "PASS"])

    def test_mix_with_orphans_and_self_tests(self):
        self.run_case(make_rows(random.Random(2), 28, orphans=2), make_tests(25, 1))

    def test_only_a_self_test_fails(self):
        self.run_case([r for r in make_rows(random.Random(3), 20) if r["status"] != "ERROR"], make_tests(25, 1))

    def test_equal_shares(self):
        rows = make_rows(random.Random(4), 60)
        pick = [r for r in rows if r["status"] == "ERROR"][:1] + [r for r in rows if r["status"] == "WARN"][:1] \
            + [r for r in rows if r["status"] == "PASS"][:1]
        self.run_case(v.sort_report_rows(pick))

    def test_600_rules_more_than_the_email_lists(self):
        rows = make_rows(random.Random(5), 600, orphans=1)
        self.assertGreater(sum(1 for r in rows if r["status"] != "PASS"), v.SUMMARY_MAX_ACTION_ROWS)
        self.run_case(rows)

    def test_one_error_in_600(self):
        rows = [{"rule_name": f"ok_{i:03d}", "path": f"rules/ok_{i:03d}.yml", "status": "PASS", "test_level": "Count",
                 "notes": "", "notes_detail": "", "expected_output": "", "actual_output": ""} for i in range(599)]
        self.assertEqual(len(rows), 599)
        rows += [{"rule_name": "zz_bad", "path": "rules/zz_bad.yml", "status": "ERROR", "test_level": "Static",
                  "notes": v.error_note("SCHEMA_INVALID"), "notes_detail": "", "expected_output": "", "actual_output": ""}]
        self.run_case(v.sort_report_rows(rows))

    def test_more_errors_than_the_email_lists(self):
        # 240 ERROR > 200 listed: the note must say how many ERROR rules are left out.
        with tempfile.TemporaryDirectory() as tmp:
            directory = write_run(Path(tmp), make_rows(random.Random(5), 600, orphans=1), [])
            self.assertEqual(audit_report_dir(directory), [])
            text = (directory / "validation-summary.html").read_text(encoding="utf-8")
            self.assertRegex(text, r"and \d+ more \(\d+ ERROR, \d+ WARN\)")

    def test_many_random_runs(self):
        rng = random.Random(7)
        for _ in range(15):
            self.run_case(make_rows(rng, rng.randint(1, 80), orphans=rng.randint(0, 2)),
                          make_tests(rng.randint(0, 5), rng.randint(0, 1)) if rng.random() < 0.5 else [])


if __name__ == "__main__":
    if len(sys.argv) > 1:
        failed = False
        for directory in sys.argv[1:]:
            problems = audit_report_dir(Path(directory))
            print(f"{directory}: {'OK, every number matches' if not problems else f'{len(problems)} problem(s)'}")
            for problem in problems:
                print("  -", problem)
            failed = failed or bool(problems)
        sys.exit(1 if failed else 0)
    unittest.main()
