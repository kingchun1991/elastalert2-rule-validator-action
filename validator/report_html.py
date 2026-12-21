"""HTML rendering of the ElastAlert2 rule validation report.

Two variants from the same JSON report:

  summary  e-mail body, 800 px wide. Built for old Outlook desktop
           (2007-2019, Word rendering engine) as well as Outlook 365, OWA and
           Gmail: layout tables only, `bgcolor`/`width`/`height` attributes,
           inline longhand CSS on every cell, no max-width/flex/border-radius/
           padding-on-inline/text-transform dependence, an MSO "ghost table"
           for the fixed width, 96-DPI fix, no images, no scripts. Anything
           Outlook ignores only loses decoration, never content.
  full     CI artifact (validation-report.html), opened in a browser: same
           design at 1100 px plus every rule with search and status filters
           (small inline script) and the validator self-tests.

Dark mode, three layers (see DARK_* and add_dark_classes):
  * Outlook for Mac/iOS, Apple Mail: `color-scheme` meta + a
    `prefers-color-scheme: dark` palette, so the client uses our colours
    instead of inverting.
  * Outlook.com / OWA / new Outlook for Windows: the same palette behind the
    `[data-ogsc]` (text) and `[data-ogsb]` (background) attributes those
    clients add in dark mode.
  * Classic Outlook for Windows (Word engine) and the Gmail apps force their
    own colour inversion, which no CSS can stop: status is always written as
    text and labels are white on a saturated colour, so the inverted e-mail
    stays readable.

Standard library only.
"""

from __future__ import annotations

import html
import re

FONT = "Arial,Helvetica,sans-serif"
MONO = "Consolas,'Courier New',monospace"
INK = "#1f2933"
MUTED = "#5f6b7a"
LINE = "#dde3ea"
HEAD_BG = "#f3f5f8"
PAGE_BG = "#eef1f4"
DARK = "#1f2933"
STATUS = {
    # status: (strong colour, soft background, text on strong)
    "ERROR": ("#c62828", "#fdecea", "#ffffff"),
    "FAIL": ("#c62828", "#fdecea", "#ffffff"),
    "WARN": ("#b26a00", "#fff4e5", "#ffffff"),
    "PASS": ("#2e7d32", "#edf7ed", "#ffffff"),
}
NEUTRAL = ("#455a64", "#eef2f5", "#ffffff")
BLUE = "#1565c0"

# Dark palette. Every light colour used for a background or text maps to a
# class; add_dark_classes() puts the classes on the rendered tags.
DARK_BACKGROUNDS = {
    PAGE_BG: ("ea-page", "#0d1117"),
    "#ffffff": ("ea-card", "#161b22"),
    HEAD_BG: ("ea-head", "#1f2630"),
    DARK: ("ea-topbar", "#010409"),
    LINE: ("ea-bar-rest", "#30363d"),
    STATUS["ERROR"][1]: ("ea-soft-error", "#3d1d1f"),
    STATUS["WARN"][1]: ("ea-soft-warn", "#3b2b10"),
    STATUS["PASS"][1]: ("ea-soft-pass", "#13301f"),
    NEUTRAL[1]: ("ea-soft-neutral", "#1f2933"),
}
DARK_TEXT = {
    INK: ("ea-text", "#e6edf3"),
    MUTED: ("ea-muted", "#a3aeb9"),
    STATUS["ERROR"][0]: ("ea-strong-error", "#ff8a80"),
    STATUS["WARN"][0]: ("ea-strong-warn", "#ffb74d"),
    STATUS["PASS"][0]: ("ea-strong-pass", "#81c995"),
    NEUTRAL[0]: ("ea-strong-neutral", "#b0bec5"),
}
DARK_LINE = ("ea-line", "#30363d")
DARK_LINK = "#58a6ff"

CODE_RE = re.compile(r"\[([A-Z][A-Z0-9_]+)\]")


def esc(value) -> str:
    return html.escape("" if value is None else str(value))


def _colors(status: str):
    return STATUS.get(str(status).upper(), NEUTRAL)


def font(size: int, color: str = INK, bold: bool = False, mono: bool = False, family: bool = False) -> str:
    """Longhand font CSS (Outlook's Word engine ignores the `font:` shorthand).

    family=True on table cells: Outlook needs the family on every <td>; text
    inside the cell inherits it, so spans only name a family when monospace.
    """
    parts = []
    if mono:
        parts.append(f"font-family:{MONO}")
    elif family:
        parts.append(f"font-family:{FONT}")
    parts.append(f"font-size:{size}px")
    if bold:
        parts.append("font-weight:bold")
    parts.append(f"color:{color}")
    return ";".join(parts)


def _short(text: str, limit: int) -> str:
    text = " ".join((text or "").split())
    return text if len(text) <= limit else text[: limit - 1] + "\u2026"


def codes_of(row: dict, catalog_by_code: dict) -> list[str]:
    found: list[str] = []
    for code in CODE_RE.findall(row.get("notes") or ""):
        if code in catalog_by_code and code not in found:
            found.append(code)
    return found


# --- building blocks -------------------------------------------------------


def badge(status: str) -> str:
    """Status label as a one-cell table: bgcolor and cell padding render in every Outlook."""
    strong, _soft, text = _colors(status)
    return (
        '<table role="presentation" cellpadding="0" cellspacing="0" border="0"><tr>'
        f'<td bgcolor="{strong}" style="padding:2px 7px;{font(11, text, bold=True, family=True)}">{esc(status)}</td>'
        "</tr></table>"
    )


def chips(codes: list[str], catalog_by_code: dict) -> str:
    """Issue codes as coloured monospace text, one per line."""
    if not codes:
        return f'<span style="{font(12, MUTED)}">-</span>'
    return "<br>".join(
        f'<span style="{font(11, _colors(catalog_by_code.get(code, {}).get("status", ""))[0], bold=True, mono=True)}">'
        f"{esc(code)}</span>"
        for code in codes
    )


def shares(counts: list[int]) -> list[int]:
    """Whole percentages that add up to exactly 100 (largest remainder).

    Rounding each share on its own can give 101% (15/8/5 of 28 -> 54+29+18).
    Ties go to the earlier item (ERROR before WARN before PASS); a zero count
    always stays 0%.
    """
    total = sum(counts)
    if total <= 0:
        return [0 for _ in counts]
    result = [100 * count // total for count in counts]
    order = sorted(range(len(counts)), key=lambda i: (-(100 * counts[i] % total), i))
    for i in order[: 100 - sum(result)]:
        result[i] += 1
    return result


def share_label(count: int, percent: int, total: int) -> str:
    """A rounded share that never hides a count: 1 of 600 is "<1%", 599 of 600 is ">99%"."""
    if count and not percent:
        return "<1%"
    if percent == 100 and count < total:
        return ">99%"
    return f"{percent}%"


def more_rows_note(rows: list[dict]) -> str:
    """'174 more (40 ERROR, 134 WARN)' for the rows a list leaves out."""
    errors = sum(1 for r in rows if str(r.get("status")).upper() in ("ERROR", "FAIL"))
    warnings = len(rows) - errors
    parts = [f"{errors} ERROR" if errors else "", f"{warnings} WARN" if warnings else ""]
    return f"{len(rows)} more ({', '.join(p for p in parts if p)})"


def bar_widths(counts: list[int]) -> list[int]:
    """Segment widths in % for a stacked bar: every non-zero count gets at least
    1%, and the widths still add up to exactly 100."""
    widths = [max(1, w) if count else 0 for count, w in zip(counts, shares(counts))]
    while sum(widths) > 100:
        widths[widths.index(max(widths))] -= 1
    return widths


def bar(value: int, total: int, color: str, width: int) -> str:
    """Horizontal bar as a nested table with height attributes (renders in Word engine)."""
    if total <= 0 or value <= 0:
        return f'<span style="{font(11, MUTED)}">&nbsp;</span>'
    filled = max(1, round(width * value / total))
    rest = width - filled
    cell = 'style="font-size:1px;line-height:1px;mso-line-height-rule:exactly"'
    rest_cell = f'<td width="{rest}" height="8" bgcolor="{LINE}" {cell}>&nbsp;</td>' if rest > 0 else ""
    return (
        f'<table role="presentation" width="{width}" cellpadding="0" cellspacing="0" border="0"><tr>'
        f'<td width="{filled}" height="8" bgcolor="{color}" {cell}>&nbsp;</td>{rest_cell}</tr></table>'
    )


def button(label: str, url: str) -> str:
    """Bulletproof button: padding on a table cell, not on the link."""
    return (
        '<table role="presentation" cellpadding="0" cellspacing="0" border="0"><tr>'
        f'<td bgcolor="#ffffff" style="padding:7px 14px;{font(12, DARK, bold=True, family=True)}">'
        f'<a href="{esc(url)}" style="{font(12, DARK, bold=True, family=True)};text-decoration:none">{esc(label)}</a>'
        "</td></tr></table>"
    )


def cell(content: str, width: str = "", bg: str = "", style: str = "", align: str = "left") -> str:
    width_attr = f' width="{width}"' if width else ""
    bg_attr = f' bgcolor="{bg}"' if bg else ""
    return (
        f'<td valign="top" align="{align}"{width_attr}{bg_attr} '
        f'style="padding:7px 8px;border-bottom:1px solid {LINE};{font(13, family=True)};{style}">{content}</td>'
    )


def header_cells(columns: list[tuple[str, str]]) -> str:
    return "<tr>" + "".join(
        f'<td valign="bottom" align="left"{f" width={chr(34)}{w}{chr(34)}" if w else ""} bgcolor="{HEAD_BG}" '
        f'style="padding:7px 8px;border-bottom:2px solid {LINE};{font(11, MUTED, bold=True, family=True)}">{esc(label.upper())}</td>'
        for label, w in columns
    ) + "</tr>"


def table_open(table_id: str = "") -> str:
    id_attr = f' id="{table_id}"' if table_id else ""
    return (
        f'<tr><td style="padding:0 20px">'
        f'<table{id_attr} role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" '
        f'style="border:1px solid {LINE};border-collapse:collapse">'
    )


TABLE_CLOSE = "</table></td></tr>"


def section(title: str, subtitle: str = "") -> str:
    sub = f'<br><span style="{font(12, MUTED)}">{esc(subtitle)}</span>' if subtitle else ""
    return (
        f'<tr><td style="padding:22px 20px 8px 20px;{font(16, INK, bold=True, family=True)}">'
        f"{esc(title)}{sub}</td></tr>"
    )


def note_row(text: str, color: str = MUTED) -> str:
    return f'<tr><td style="padding:8px 20px 0 20px;{font(12, color, family=True)}">{text}</td></tr>'


# --- sections ---------------------------------------------------------------


def _header(report: dict, variant: str) -> str:
    ci = report.get("ci") or {}
    ref = ci.get("tag") or ci.get("ref") or "local run"
    commit = (ci.get("commit") or "")[:10]
    generated = (report.get("generated_at") or "")[:19].replace("T", " ")
    meta = " &middot; ".join(
        esc(part)
        for part in (
            ci.get("project") or "",
            f"ref {ref}",
            f"commit {commit}" if commit else "",
            f"{generated} UTC" if generated else "",
        )
        if part
    )
    url = ci.get("url") or ""
    title = "ElastAlert2 Rule Validation" + (" - Full Report" if variant == "full" else "")
    right = f'<td align="right" valign="middle" width="140">{button("Open CI job", url)}</td>' if url else ""
    return (
        f'<tr><td bgcolor="{DARK}" style="padding:16px 20px">'
        '<table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0"><tr>'
        f'<td valign="middle" style="{font(19, "#ffffff", bold=True, family=True)}">{esc(title)}'
        f'<br><span style="{font(12, "#c3cbd4")}">{meta}</span></td>{right}'
        "</tr></table></td></tr>"
    )


def _banner(summary: dict) -> str:
    errors = summary.get("error", summary.get("fail", 0))
    self_failed = summary.get("schema_tests_fail", 0)
    if summary.get("deploy_allowed"):
        strong, _soft, text = STATUS["PASS"]
        headline = "PASSED - no ERROR"
        detail = "WARN rows are allowed. Jobs that depend on this check (for example a deploy) can run."
    else:
        strong, _soft, text = STATUS["ERROR"]
        headline = f"BLOCKED - {errors} ERROR" + (f", {self_failed} failed self-test(s)" if self_failed else "")
        detail = "Fix the ERROR rows below and run the check again. Jobs that depend on this check should not run."
    return (
        f'<tr><td bgcolor="{strong}" style="padding:14px 20px;{font(18, text, bold=True, family=True)}">'
        f"{esc(headline)}<br><span style=\"{font(13, text)}\">{esc(detail)}</span></td></tr>"
    )


def _kpis(summary: dict, rules_checked: int, orphans: int = 0) -> str:
    total_tests = summary.get("schema_tests_total", 0)
    duration = summary.get("duration_seconds")
    tiles = [
        ("ERROR", summary.get("error", summary.get("fail", 0)), "must fix"),
        ("WARN", summary.get("warn", 0), "review"),
        ("PASS", summary.get("pass", 0), "ok"),
        ("RULES", rules_checked, f"checked in {duration} s" if duration is not None else "checked"),
    ]
    if orphans:
        # validate/<name>/ folders with no rule are WARN rows but not rules:
        # say so, or ERROR + WARN + PASS would not match RULES.
        tiles[3] = (*tiles[3][:2], f"{tiles[3][2]}, +{orphans} test folder(s) with no rule")
    if total_tests:
        # Only when the validator's own fixtures ran (self-tests: true, a maintainer
        # check when pinning a new image). Normal runs show four tiles.
        tiles.append(("SELF-TESTS", f"{summary.get('schema_tests_pass', 0)}/{total_tests}", "passed"))
    tile_width = (100 - (len(tiles) - 1)) // len(tiles)  # 1% spacer between tiles
    cells = []
    for label, value, caption in tiles:
        strong, soft, _text = _colors(label) if label in STATUS else NEUTRAL
        cells.append(
            f'<td width="{tile_width}%" valign="top" bgcolor="{soft}" '
            f'style="border-top:4px solid {strong};padding:9px 10px;{font(11, strong, bold=True, family=True)}">'
            f"{esc(label)}<br>"
            f'<span style="{font(26, INK, bold=True)};line-height:32px">{esc(value)}</span><br>'
            f'<span style="{font(11, MUTED)}">{esc(caption)}</span></td>'
        )
    spacer = '<td width="1%" style="font-size:1px;line-height:1px">&nbsp;</td>'
    return (
        f'<tr><td style="padding:16px 20px 4px 20px">'
        '<table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0"><tr>'
        + spacer.join(cells)
        + "</tr></table></td></tr>"
    )


def _status_bar(summary: dict) -> str:
    parts = [
        ("ERROR", summary.get("error", summary.get("fail", 0))),
        ("WARN", summary.get("warn", 0)),
        ("PASS", summary.get("pass", 0)),
    ]
    counts = [count for _s, count in parts]
    percents = shares(counts)
    style = 'style="font-size:1px;line-height:1px;mso-line-height-rule:exactly"'
    cells = "".join(
        f'<td width="{width}%" height="10" bgcolor="{STATUS[status][0]}" {style}>&nbsp;</td>'
        for (status, count), width in zip(parts, bar_widths(counts))
        if count
    )
    legend = " &nbsp;&nbsp; ".join(
        f'<span style="{font(12, STATUS[status][0], bold=True)}">&#9632; {status}</span> '
        f'<span style="{font(12, MUTED)}">{count} ({share_label(count, percent, sum(counts))})</span>'
        for (status, count), percent in zip(parts, percents)
    )
    return (
        f'<tr><td style="padding:6px 20px 0 20px">'
        f'<table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0"><tr>{cells}</tr></table>'
        f"</td></tr><tr><td style=\"padding:6px 20px 0 20px\">{legend}"
        f'<br><span style="{font(11, MUTED)}">{esc(COUNTED_ONCE)}</span></td></tr>'
    )


def _issues_by_type(rows: list[dict], catalog_by_code: dict, rank: dict, wide: bool) -> str:
    by_code: dict[str, list[str]] = {}
    for row in rows:
        for code in codes_of(row, catalog_by_code):
            by_code.setdefault(code, []).append(str(row.get("rule_name")))
    out = [section(
        "Issues by type",
        "Rules with each code. One rule can have more than one code, "
        "so these numbers can add up to more than the ERROR / WARN totals above.",
    )]
    if not by_code:
        return "".join(out) + note_row("No issues found.", STATUS["PASS"][0])
    biggest = max(len(names) for names in by_code.values())
    out.append(table_open())
    out.append(header_cells([("Severity", "70"), ("Code", "190"), ("Rules", "120"), ("Message", "160"), ("Examples", "")]))
    for code in sorted(by_code, key=lambda c: (rank.get(catalog_by_code[c]["status"], 3), -len(by_code[c]), c)):
        severity = catalog_by_code[code]["status"]
        names = by_code[code]
        examples = ", ".join(names[:3]) + (f" (+{len(names) - 3} more)" if len(names) > 3 else "")
        count = (
            '<table role="presentation" cellpadding="0" cellspacing="0" border="0"><tr>'
            f'<td width="32" valign="middle" style="{font(13, INK, bold=True, family=True)}">{len(names)}</td>'
            f'<td valign="middle">{bar(len(names), biggest, _colors(severity)[0], 70)}</td></tr></table>'
        )
        out.append(
            "<tr>"
            + cell(badge(severity))
            + cell(f'<span style="{font(12, INK, mono=True)}">{esc(code)}</span>')
            + cell(count)
            + cell(esc(catalog_by_code[code]["message"]), style="font-size:12px")
            + cell(esc(examples), style=f"font-size:12px;color:{MUTED}")
            + "</tr>"
        )
    out.append(TABLE_CLOSE)
    return "".join(out)


def _action_rows(rows: list[dict], catalog_by_code: dict, limit: int | None) -> str:
    action = [r for r in rows if str(r.get("status")).upper() in ("ERROR", "FAIL", "WARN")]
    out = [section("Rules needing action", "ERROR first, then WARN. PASS rules are only counted.")]
    if not action:
        return "".join(out) + note_row("None - every rule passed.", STATUS["PASS"][0])
    shown = action if limit is None else action[:limit]
    out.append(table_open())
    out.append(header_cells([("#", "28"), ("Status", "70"), ("Rule", "210"), ("Issues", "170"), ("What to fix", "")]))
    for number, row in enumerate(shown, start=1):
        _strong, soft, _text = _colors(row.get("status"))
        rule_cell = (
            f'<span style="{font(13, INK, bold=True)}">{esc(row.get("rule_name"))}</span><br>'
            f'<span style="{font(11, MUTED, mono=True)}">{esc(row.get("path") or row.get("rule_file"))}</span>'
        )
        detail = row.get("notes_detail") or row.get("actual_output") or ""
        out.append(
            "<tr>"
            + cell(str(number), bg=soft, style=f"color:{MUTED}")
            + cell(badge(row.get("status")), bg=soft)
            + cell(rule_cell, bg=soft)
            + cell(chips(codes_of(row, catalog_by_code), catalog_by_code), bg=soft)
            + cell(esc(_short(detail, 260)), bg=soft, style="font-size:12px")
            + "</tr>"
        )
    out.append(TABLE_CLOSE)
    if limit is not None and len(action) > limit:
        out.append(
            note_row(
                f"&hellip; and {esc(more_rows_note(action[limit:]))} in the attached "
                "validation-report.html / validation-report.csv."
            )
        )
    return "".join(out)


def _coverage(rows: list[dict]) -> str:
    rules = [r for r in rows if not str(r.get("rule_name", "")).startswith("(no rule)")]
    levels: dict[str, int] = {}
    for row in rules:
        level = row.get("test_level") or "Static"
        levels[level] = levels.get(level, 0) + 1
    order = ["Log pattern + Count", "Log pattern", "Count", "Summary", "Run (no expect)", "Static"]
    meaning = {
        "Log pattern + Count": "alert count and exact alert lines",
        "Log pattern": "exact alert lines",
        "Count": "alert count on sample logs",
        "Summary": "ElastAlert run summary",
        "Run (no expect)": "runs, nothing asserted",
        "Static": "YAML, schema, load, filters, load on ES/OpenSearch",
    }
    total = len(rules) or 1
    out = [section("Test coverage", "How deeply the rules are tested, from the test data provided."), table_open()]
    out.append(header_cells([("Test level", "160"), ("Rules", "55"), ("Share", "150"), ("Checks", "")]))
    ordered = sorted(levels, key=lambda name: (order.index(name) if name in order else len(order), name))
    percents = dict(zip(ordered, shares([levels[name] for name in ordered])))
    for level in ordered:
        color = BLUE if level != "Static" else "#90a4ae"
        share = (
            '<table role="presentation" cellpadding="0" cellspacing="0" border="0"><tr>'
            f'<td valign="middle">{bar(levels[level], total, color, 90)}</td>'
            f'<td valign="middle" style="padding-left:8px;{font(12, MUTED, family=True)}">'
            f"{share_label(levels[level], percents[level], len(rules))}</td>"
            "</tr></table>"
        )
        out.append(
            "<tr>"
            + cell(f'<span style="{font(13, INK, bold=True)}">{esc(level)}</span>')
            + cell(str(levels[level]))
            + cell(share)
            + cell(esc(meaning.get(level, "")), style=f"font-size:12px;color:{MUTED}")
            + "</tr>"
        )
    out.append(TABLE_CLOSE)
    return "".join(out)


def _definitions(rows: list[dict], catalog: list[dict], catalog_by_code: dict, rank: dict, only_seen: bool) -> str:
    seen = {e["code"]: sum(1 for r in rows if e["code"] in codes_of(r, catalog_by_code)) for e in catalog}
    entries = [e for e in catalog if seen[e["code"]] or not only_seen]
    title = "What the codes mean" if only_seen else "Error types"
    subtitle = "Only the codes found in this run." if only_seen else "Codes found in this run first, then the full reference."
    out = [section(title, subtitle)]
    if not entries:
        return "".join(out)
    out.append(table_open())
    out.append(header_cells([("Code", "180"), ("Severity", "70"), ("In run", "50"), ("Meaning", ""), ("How to fix", "")]))
    for entry in sorted(entries, key=lambda e: (seen[e["code"]] == 0, rank.get(e["status"], 3), e["code"])):
        out.append(
            "<tr>"
            + cell(
                f'<span style="{font(12, INK, bold=True, mono=True)}">{esc(entry["code"])}</span><br>'
                f'<span style="{font(11, MUTED)}">{esc(entry["message"])}</span>'
            )
            + cell(badge(entry["status"]))
            + cell(str(seen[entry["code"]] or "-"), align="center")
            + cell(esc(entry["meaning"]), style="font-size:12px")
            + cell(esc(entry["fix"]), style="font-size:12px")
            + "</tr>"
        )
    out.append(TABLE_CLOSE)
    return "".join(out)


def _all_rules(rows: list[dict], catalog_by_code: dict) -> str:
    out = [section("All rules", "Every rule with its expected and actual result. Search or filter by status.")]
    buttons = "".join(
        f'<button type="button" data-status="{s}" onclick="filterStatus(this)" '
        f'style="margin-right:6px;padding:4px 10px;border:1px solid {LINE};background:#ffffff;'
        f'{font(12)};cursor:pointer">{s}</button>'
        for s in ("ALL", "ERROR", "WARN", "PASS")
    )
    out.append(
        f'<tr><td style="padding:0 20px 8px 20px"><input id="q" type="search" '
        f'placeholder="Search rule, file, code..." oninput="applyFilters()" '
        f'style="width:320px;padding:6px 8px;border:1px solid {LINE};{font(13)};margin-right:10px">{buttons}</td></tr>'
    )
    out.append(table_open("all-rules"))
    out.append(header_cells([("Status", "70"), ("Rule", "220"), ("Level", "110"), ("Expected", ""), ("Actual", ""), ("Issues", "180")]))
    for row in rows:
        out.append(
            f'<tr data-status="{esc(str(row.get("status")).upper())}">'
            + cell(badge(row.get("status")))
            + cell(
                f'<span style="{font(13, INK, bold=True)}">{esc(row.get("rule_name"))}</span><br>'
                f'<span style="{font(11, MUTED, mono=True)}">{esc(row.get("path") or row.get("rule_file"))}</span>'
            )
            + cell(esc(row.get("test_level", "")), style="font-size:12px")
            + cell(esc(_short(row.get("expected_output", ""), 220)), style="font-size:12px")
            + cell(esc(_short(row.get("actual_output", ""), 220)), style="font-size:12px")
            + cell(chips(codes_of(row, catalog_by_code), catalog_by_code))
            + "</tr>"
        )
    out.append(TABLE_CLOSE)
    return "".join(out)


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


def _self_tests(tests: list[dict], title: str) -> str:
    if not tests:
        return ""
    out = [section(title, "Fixtures in schema-tests/ that check the validator itself."), table_open()]
    out.append(header_cells([("Result", "70"), ("Case", "220"), ("Expected", ""), ("Actual", "")]))
    for test in tests:
        out.append(
            "<tr>"
            + cell(badge(test.get("status")))
            + cell(f'<span style="{font(13, INK, bold=True)}">{esc(test.get("rule_name"))}</span>')
            + cell(esc(test.get("expected_output", "")), style="font-size:12px")
            + cell(esc(_short(test.get("actual_output", ""), 200)), style="font-size:12px")
            + "</tr>"
        )
    out.append(TABLE_CLOSE)
    return "".join(out)


FILTER_SCRIPT = """<script>
var activeStatus = 'ALL';
function filterStatus(button) { activeStatus = button.getAttribute('data-status'); applyFilters(); }
function applyFilters() {
  var q = (document.getElementById('q').value || '').toLowerCase();
  var rows = document.querySelectorAll('#all-rules tr[data-status]');
  for (var i = 0; i < rows.length; i++) {
    var row = rows[i];
    var okStatus = activeStatus === 'ALL' || row.getAttribute('data-status') === activeStatus;
    var okText = !q || row.textContent.toLowerCase().indexOf(q) !== -1;
    row.style.display = okStatus && okText ? '' : 'none';
  }
}
</script>"""

HEAD = """<!DOCTYPE html PUBLIC "-//W3C//DTD XHTML 1.0 Transitional//EN" "http://www.w3.org/TR/xhtml1/DTD/xhtml1-transitional.dtd">
<html xmlns="http://www.w3.org/1999/xhtml" xmlns:v="urn:schemas-microsoft-com:vml" xmlns:o="urn:schemas-microsoft-com:office:office">
<head>
<meta http-equiv="Content-Type" content="text/html; charset=utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<meta name="color-scheme" content="light dark">
<meta name="supported-color-schemes" content="light dark">
<title>ElastAlert2 Rule Validation</title>
<!--[if gte mso 9]><xml><o:OfficeDocumentSettings><o:AllowPNG/><o:PixelsPerInch>96</o:PixelsPerInch></o:OfficeDocumentSettings></xml><![endif]-->
<style type="text/css">
body{margin:0;padding:0;-webkit-text-size-adjust:100%;-ms-text-size-adjust:100%}
table,td{border-collapse:collapse;mso-table-lspace:0pt;mso-table-rspace:0pt}
td{font-family:Arial,Helvetica,sans-serif}
a{color:#1565c0}
__DARK_MODE_CSS__
</style>
</head>"""


def dark_mode_css() -> str:
    rules_bg = [f".{cls}{{background-color:{color} !important}}" for cls, color in DARK_BACKGROUNDS.values()]
    rules_text = [f".{cls}{{color:{color} !important}}" for cls, color in DARK_TEXT.values()]
    line = f".{DARK_LINE[0]}{{border-color:{DARK_LINE[1]} !important}}"
    media = (
        "@media (prefers-color-scheme: dark){"
        + "".join(rules_bg + rules_text + [line])
        + f"a{{color:{DARK_LINK} !important}}}}"
    )
    ogsb = "".join(f"[data-ogsb] {rule}" for rule in rules_bg + [line])
    ogsc = "".join(f"[data-ogsc] {rule}" for rule in rules_text)
    return ":root{color-scheme:light dark;supported-color-schemes:light dark}" + media + ogsb + ogsc


_TAG_RE = re.compile(r"<(td|span|table|body|a|button|input)\b([^>]*)>")
_BG_RE = re.compile(r"(?:^|;)\s*background(?:-color)?:\s*(#[0-9a-fA-F]{6})")
_COLOR_RE = re.compile(r"(?:^|;)\s*color:\s*(#[0-9a-fA-F]{6})")


def add_dark_classes(markup: str) -> str:
    """Add dark-mode classes to every tag that uses a light background or text colour."""

    def tag(match: "re.Match[str]") -> str:
        name, attrs = match.group(1), match.group(2)
        style_match = re.search(r'style="([^"]*)"', attrs)
        style = style_match.group(1) if style_match else ""
        classes: list[str] = []
        bgcolor = re.search(r'bgcolor="(#[0-9a-fA-F]{6})"', attrs)
        for color in [bgcolor.group(1) if bgcolor else None, *_BG_RE.findall(style)]:
            if color and color.lower() in DARK_BACKGROUNDS:
                classes.append(DARK_BACKGROUNDS[color.lower()][0])
        for color in _COLOR_RE.findall(style):
            if color.lower() in DARK_TEXT:
                classes.append(DARK_TEXT[color.lower()][0])
        if LINE in style and "solid" in style:
            classes.append(DARK_LINE[0])
        if not classes:
            return match.group(0)
        unique = " ".join(dict.fromkeys(classes))
        if 'class="' in attrs:
            attrs = attrs.replace('class="', f'class="{unique} ', 1)
        else:
            attrs = f' class="{unique}"' + attrs
        return f"<{name}{attrs}>"

    return _TAG_RE.sub(tag, markup)


def render_html(
    report: dict,
    catalog: list[dict],
    rank: dict,
    variant: str = "summary",
    max_rows: int | None = 200,
    footer_note: str = "",
) -> str:
    """Render the report. variant: "summary" (e-mail) or "full" (artifact)."""
    catalog_by_code = {entry["code"]: entry for entry in catalog}
    summary = report.get("summary") or {}
    rows = report.get("rules") or []
    rules_checked = sum(1 for r in rows if not str(r.get("rule_name", "")).startswith("(no rule)"))
    full = variant == "full"
    width = 1100 if full else 800
    attachments = (
        ""
        if full
        else "validation-report.html (every rule, searchable in a browser), "
        "validation-report.csv (opens in Excel), validation-report.md."
    )
    body = [
        _header(report, variant),
        _banner(summary),
        _kpis(summary, rules_checked, len(rows) - rules_checked),
        _status_bar(summary),
        _issues_by_type(rows, catalog_by_code, rank, full),
        _action_rows(rows, catalog_by_code, None if full else max_rows),
        _coverage(rows),
        _definitions(rows, catalog, catalog_by_code, rank, only_seen=not full),
    ]
    if full:
        body.append(_all_rules(rows, catalog_by_code))
        body.append(_self_tests(report.get("schema_tests") or [], "Validator self-tests"))
    else:
        failed = [t for t in report.get("schema_tests") or [] if t.get("status") == "FAIL"]
        body.append(_self_tests(failed, "Failed validator self-tests"))
    body.append(
        f'<tr><td style="padding:22px 20px 18px 20px;border-top:1px solid {LINE};{font(11, MUTED, family=True)}">'
        + "<br>".join(
            f"<b>{esc(label)}</b> {esc(text)}"
            for label, text in (
                ("How this check works.", HOW_IT_WORKS),
                ("Sample logs:", SAMPLE_LOGS_NOTE),
                ("Load limits:", footer_note),
                ("Attached:", attachments),
            )
            if text
        )
        + "</td></tr>"
    )
    return add_dark_classes("".join(
        [
            HEAD.replace("__DARK_MODE_CSS__", dark_mode_css()),
            f'<body bgcolor="{PAGE_BG}" style="margin:0;padding:0;background-color:{PAGE_BG}">',
            f'<table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" bgcolor="{PAGE_BG}">'
            '<tr><td align="center" style="padding:16px 8px">',
            # Ghost table: Outlook (Word engine) ignores max-width, so it gets a fixed width.
            f'<!--[if mso]><table role="presentation" width="{width}" align="center" cellpadding="0" '
            f'cellspacing="0" border="0"><tr><td><![endif]-->',
            f'<table role="presentation" width="100%" align="center" cellpadding="0" cellspacing="0" border="0" '
            f'bgcolor="#ffffff" style="max-width:{width}px;border:1px solid {LINE}">',
            *body,
            "</table>",
            "<!--[if mso]></td></tr></table><![endif]-->",
            "</td></tr></table>",
            FILTER_SCRIPT if full else "",
            "</body></html>",
        ]
    ))
