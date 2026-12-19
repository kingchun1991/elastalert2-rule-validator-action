#!/usr/bin/env python3
"""Email the ElastAlert2 validation report using an SMTP relay.

Standard library only (smtplib + email), so no extra OS packages are needed in
the ElastAlert2 image. Configuration is read from CLI flags or CI/CD variables:

  REPORT_EMAIL_ENABLED          true/false (default: true)
  REPORT_EMAIL_TO               comma-separated recipients
  REPORT_EMAIL_FROM             From header, e.g. "Name <addr@example.com>"
  REPORT_EMAIL_SMTP_HOST        SMTP relay hostname
  REPORT_EMAIL_SMTP_PORT        SMTP port (default: 25)
  REPORT_EMAIL_SMTP_STARTTLS    true/false (default: false)
  REPORT_EMAIL_SMTP_SSL         true/false (default: false, implicit TLS)
  REPORT_EMAIL_SMTP_SSL_VERIFY  true/false (default: true)
  REPORT_EMAIL_SMTP_USERNAME    optional SMTP auth username
  REPORT_EMAIL_SMTP_PASSWORD    optional SMTP auth password (masked CI variable)
  REPORT_EMAIL_TIMEOUT          seconds (default: 30)

The email contains a plain-text part (Markdown source) and an HTML part where
the Markdown tables are rendered as styled HTML tables for mail clients.

Attachments:
  validation-report.md and validation-report.json when present.
"""

from __future__ import annotations

import argparse
import html
import json
import os
import re
import smtplib
import ssl
import sys
from email.message import EmailMessage
from email.utils import formataddr, getaddresses, parseaddr
from pathlib import Path

DEBUG = False


def log(message: str) -> None:
    print(message, flush=True)


def warn(message: str) -> None:
    """A warning the CI shows: an annotation on GitHub, a [warn] line elsewhere."""
    if os.environ.get("GITHUB_ACTIONS") == "true":
        print(f"::warning title=Report e-mail::{message}", flush=True)
    else:
        log(f"[warn] {message}")


def debug(message: str) -> None:
    if DEBUG:
        print(f"  [debug] {message}", flush=True)


def env_bool(name: str, default: bool = False) -> bool:
    raw = os.environ.get(name)
    if raw is None or not raw.strip():
        return default
    return raw.strip().lower() in ("1", "true", "yes", "on")


def env_int(name: str, default: int) -> int:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    try:
        return int(raw)
    except ValueError:
        debug(f"invalid {name}={raw!r}; using default {default}")
        return default


def parse_recipients(value: str) -> list[tuple[str, str]]:
    entries = getaddresses([value or ""])
    recipients: list[tuple[str, str]] = []
    for name, address in entries:
        address = address.strip()
        if address:
            recipients.append((name.strip(), address))
    return recipients


def load_report_summary(json_path: Path) -> dict:
    if not json_path.is_file():
        return {}
    try:
        data = json.loads(json_path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        debug(f"could not parse {json_path}: {exc}")
        return {}
    return data if isinstance(data, dict) else {}


def ci_metadata() -> dict:
    """Project/ref/commit/run for the e-mail, from GitHub Actions or GitLab CI."""
    env = os.environ
    if env.get("GITHUB_ACTIONS") == "true":
        server = env.get("GITHUB_SERVER_URL", "https://github.com")
        repo = env.get("GITHUB_REPOSITORY", "n/a")
        run_id = env.get("GITHUB_RUN_ID", "n/a")
        return {
            "project": repo,
            "ref": env.get("GITHUB_REF_NAME", "n/a"),
            "tag": env.get("GITHUB_REF_NAME", "") if env.get("GITHUB_REF_TYPE") == "tag" else "",
            "commit": env.get("GITHUB_SHA", "n/a"),
            "pipeline": run_id,
            "job": env.get("GITHUB_JOB", "n/a"),
            "url": f"{server}/{repo}/actions/runs/{run_id}",
        }
    return {
        "project": env.get("CI_PROJECT_PATH", "n/a"),
        "ref": env.get("CI_COMMIT_TAG") or env.get("CI_COMMIT_REF_NAME", "n/a"),
        "tag": env.get("CI_COMMIT_TAG", ""),
        "commit": env.get("CI_COMMIT_SHA", "n/a"),
        "pipeline": env.get("CI_PIPELINE_ID", "n/a"),
        "job": env.get("CI_JOB_ID", "n/a"),
        "url": env.get("CI_JOB_URL", ""),
    }


def job_status() -> str:
    """CI job status for after_script/always() steps: GitLab CI_JOB_STATUS, or JOB_STATUS."""
    return (os.environ.get("CI_JOB_STATUS") or os.environ.get("JOB_STATUS") or "").strip().lower()


def build_subject(summary: dict) -> str:
    stats = summary.get("summary") if isinstance(summary.get("summary"), dict) else {}
    meta = ci_metadata()
    context = (
        meta["tag"]
        or (meta["ref"] if meta["ref"] != "n/a" else "")
        or os.environ.get("MODULES_REPO_REF")
        or "unknown"
    )
    if not stats:
        # No JSON report: the job failed before or during validation (for
        # example the modules repository fetch). Never report this as PASSED.
        status = job_status()
        suffix = f" (job {status})" if status else ""
        return f"[ElastAlert2 Rule Validation] {context} - NO REPORT{suffix}"
    total = stats.get("total")
    passed = stats.get("pass", 0)
    failed = stats.get("error", stats.get("fail", 0))
    warned = stats.get("warn", 0)
    self_total = stats.get("schema_tests_total", 0)
    self_failed = stats.get("schema_tests_fail", 0)
    blocked = bool(failed or self_failed)
    status = "ERROR - gate blocked" if blocked else "PASSED - gate open"
    subject = f"[ElastAlert2 Rule Validation] {context} - {status}"
    if total is not None:
        subject += f" ({failed} ERROR, {warned} WARN, {passed} PASS"
        if self_total:
            subject += f"; self-tests: {self_total - self_failed}/{self_total} passed"
        subject += ")"
    return subject


def build_body(markdown_text: str, summary: dict) -> str:
    stats = summary.get("summary") if isinstance(summary.get("summary"), dict) else {}
    meta = ci_metadata()
    lines = [
        "ElastAlert2 rule validation report",
        "",
        f"Project: {meta['project']}",
        f"Tag/Ref: {meta['ref']}",
        f"Commit: {meta['commit']}",
        f"Pipeline: {meta['pipeline']} | Job: {meta['job']}",
    ]
    if meta.get("url"):
        lines.append(f"Link: {meta['url']}")
    lines.append("")
    if stats:
        summary_line = (
            "Summary: "
            f"ERROR={stats.get('error', stats.get('fail', 0))} "
            f"WARN={stats.get('warn', 0)} "
            f"PASS={stats.get('pass', 0)} "
            f"(total {stats.get('total', 0)})"
        )
        lines.extend([summary_line, ""])
    if markdown_text.strip():
        lines.append(markdown_text.strip())
    elif not stats:
        status = job_status()
        lines.append(
            "Validation report files were not produced"
            + (f" (job status: {status})" if status else "")
            + ". Nothing was validated; check the job log."
        )
    lines.append("")
    return "\n".join(lines)


def _split_table_row(line: str) -> list[str]:
    row = line.strip()
    if row.startswith("|"):
        row = row[1:]
    if row.endswith("|") and not row.endswith("\\|"):
        row = row[:-1]
    cells: list[str] = []
    current: list[str] = []
    i = 0
    while i < len(row):
        ch = row[i]
        if ch == "\\" and i + 1 < len(row) and row[i + 1] == "|":
            current.append("|")
            i += 2
            continue
        if ch == "|":
            cells.append("".join(current).strip())
            current = []
            i += 1
            continue
        current.append(ch)
        i += 1
    cells.append("".join(current).strip())
    return cells


def _is_table_separator(line: str) -> bool:
    cells = _split_table_row(line)
    if not cells:
        return False
    for cell in cells:
        stripped = cell.strip()
        if not stripped or "-" not in stripped or set(stripped) - set(":-"):
            return False
    return True


_STATUS_STYLES = {
    "PASS": {"text": "#1a7f37", "bg": "#dafbe1", "border": "#1a7f37"},
    "ERROR": {"text": "#ffffff", "bg": "#cf222e", "border": "#a40e26"},
    "FAIL": {"text": "#ffffff", "bg": "#cf222e", "border": "#a40e26"},
    "WARN": {"text": "#7d4e00", "bg": "#fff8c5", "border": "#d4a72c"},
}


def _inline_md_html(text: str) -> str:
    escaped = html.escape(text)
    escaped = re.sub(r"`([^`]+)`", r"<code>\1</code>", escaped)
    return re.sub(r"\*\*([^*]+)\*\*", r"<strong>\1</strong>", escaped)


# Columns that must stay readable next to long Expected/Actual cells.
_COLUMN_MIN_WIDTH = {
    "rule name": "140px",
    "case": "140px",
    "test level": "80px",
    "error code": "150px",
    "message (shown in notes)": "110px",
    "notes": "220px",
    "expected output": "170px",
    "actual output": "170px",
    "meaning": "220px",
    "file": "150px",
    "issues": "150px",
    "key detail": "240px",
    "examples": "200px",
    "message": "130px",
    "developer fix": "170px",
}


# Identifiers that should not be split mid-word.
_KEEP_WORDS_COLUMNS = {"rule name", "case", "error code", "file", "issues", "test level"}


def _table_cell_html(
    text: str, row_status: str = "", is_status_cell: bool = False, column: str = ""
) -> str:
    escaped = _inline_md_html(text)
    style = "border:1px solid #ccc;padding:4px 6px;vertical-align:top;word-break:break-word"
    min_width = _COLUMN_MIN_WIDTH.get(column.strip().lower())
    if min_width:
        style += f";min-width:{min_width}"
    if column.strip().lower() in _KEEP_WORDS_COLUMNS:
        style += ";word-break:normal"
    else:
        style += ";overflow-wrap:anywhere"
    if column.strip().lower() in ("status", "severity", "no."):
        style += ";white-space:nowrap"
    if is_status_cell and row_status in _STATUS_STYLES:
        colors = _STATUS_STYLES[row_status]
        style += (
            f";background:{colors['bg']};border-color:{colors['border']}"
            f";color:{colors['text']};font-weight:bold;text-align:center"
        )
    elif row_status in ("ERROR", "FAIL"):
        style += ";background:#fff5f5"
    return f'<td style="{style}">{escaped}</td>'


def markdown_to_html(markdown_text: str) -> str:
    body_parts: list[str] = []
    lines = markdown_text.splitlines()
    list_items: list[str] = []

    def flush_list() -> None:
        if list_items:
            items = "".join(f"<li>{_inline_md_html(item)}</li>" for item in list_items)
            body_parts.append(
                f'<ul style="margin:4px 0 8px 0;padding-left:20px">{items}</ul>'
            )
            list_items.clear()

    i = 0
    while i < len(lines):
        stripped = lines[i].strip()
        if not stripped:
            flush_list()
            i += 1
            continue
        if (
            stripped.startswith("|")
            and i + 1 < len(lines)
            and _is_table_separator(lines[i + 1])
        ):
            flush_list()
            header = _split_table_row(stripped)
            i += 2
            rows: list[list[str]] = []
            while i < len(lines) and lines[i].strip().startswith("|"):
                rows.append(_split_table_row(lines[i]))
                i += 1
            th_style = (
                "border:1px solid #ccc;background:#f2f2f2;padding:4px 6px;text-align:left"
            )
            table = [
                '<table style="border-collapse:collapse;width:100%;font-size:12px;'
                'margin:8px 0 16px 0">',
                "<thead><tr>",
            ]
            table.extend(
                f'<th style="{th_style}">{_inline_md_html(cell)}</th>' for cell in header
            )
            table.append("</tr></thead><tbody>")
            status_idx = next(
                (idx for idx, cell in enumerate(header) if cell.strip().lower() == "status"),
                None,
            )
            # The error-code reference table lists severities, not results:
            # do not colour its rows as failures.
            is_reference = bool(header) and header[0].strip().lower() == "error code"
            for row in rows:
                row_status = ""
                if is_reference:
                    status_idx = None
                if status_idx is not None and status_idx < len(row):
                    row_status = row[status_idx].strip().upper()
                if row_status not in _STATUS_STYLES and not is_reference:
                    row_status = next(
                        (
                            cell.strip().upper()
                            for cell in row
                            if cell.strip().upper() in _STATUS_STYLES
                        ),
                        "",
                    )
                cells_html = "".join(
                    _table_cell_html(
                        cell,
                        row_status=row_status,
                        is_status_cell=cell.strip().upper() == row_status
                        and cell.strip().upper() in _STATUS_STYLES,
                        column=header[idx] if idx < len(header) else "",
                    )
                    for idx, cell in enumerate(row)
                )
                table.append(f"<tr>{cells_html}</tr>")
            table.append("</tbody></table>")
            body_parts.append("".join(table))
            continue
        if stripped.startswith("#"):
            flush_list()
            level = min(max(len(stripped) - len(stripped.lstrip("#")), 1), 6)
            title = stripped[level:].strip()
            body_parts.append(
                f'<h{level} style="margin:14px 0 6px 0;font-size:{18 - level}px">'
                f"{_inline_md_html(title)}</h{level}>"
            )
            i += 1
            continue
        if stripped.startswith("- "):
            list_items.append(stripped[2:].strip())
            i += 1
            continue
        flush_list()
        if stripped.startswith(("**Gate:", "**Deploy gate:")):
            blocked = "BLOCKED" in stripped.split("**")[1]
            colors = _STATUS_STYLES["ERROR" if blocked else "PASS"]
            banner_style = (
                "margin:8px 0;padding:8px 10px;font-size:14px;"
                f"background:{colors['bg']};color:{colors['text']};"
                f"border:1px solid {colors['border']}"
            )
            body_parts.append(f'<p style="{banner_style}">{_inline_md_html(stripped)}</p>')
        else:
            body_parts.append(f"<p style=\"margin:4px 0\">{_inline_md_html(stripped)}</p>")
        i += 1
    flush_list()
    return "\n".join(body_parts)


def build_html_body(markdown_text: str, summary: dict) -> str:
    stats = summary.get("summary") if isinstance(summary.get("summary"), dict) else {}
    meta = ci_metadata()
    meta_rows = [
        ("Project", meta["project"]),
        ("Tag/Ref", meta["ref"]),
        ("Commit", meta["commit"]),
        ("Pipeline / Job", f"{meta['pipeline']} / {meta['job']}"),
    ]
    if meta.get("url"):
        meta_rows.append(("Link", meta["url"]))
    parts = [
        '<html><head><meta charset="utf-8"></head>',
        '<body style="font-family:Segoe UI,Arial,sans-serif;font-size:13px;color:#222">',
        '<h2 style="margin:0 0 8px 0;font-size:18px">ElastAlert2 rule validation report</h2>',
        '<table style="border-collapse:collapse;font-size:12px;margin:0 0 10px 0">',
    ]
    parts.extend(
        "<tr>"
        f'<th style="border:1px solid #ccc;background:#f2f2f2;padding:4px 6px;text-align:left">{html.escape(k)}</th>'
        f'<td style="border:1px solid #ccc;padding:4px 6px">{html.escape(str(v))}</td>'
        "</tr>"
        for k, v in meta_rows
    )
    parts.append("</table>")
    if stats and not markdown_text.strip():
        summary_line = (
            "Summary: "
            f"ERROR={stats.get('error', stats.get('fail', 0))} "
            f"WARN={stats.get('warn', 0)} "
            f"PASS={stats.get('pass', 0)} "
            f"(total {stats.get('total', 0)})"
        )
        parts.append(f'<p style="margin:4px 0;font-weight:bold">{html.escape(summary_line)}</p>')
    if markdown_text.strip():
        # The e-mail already has a title: drop the report's own H1.
        body_md = "\n".join(
            line for line in markdown_text.splitlines()
            if not line.startswith("# ElastAlert2 Rule Validation")
        )
        parts.append(markdown_to_html(body_md))
    elif not stats:
        status = job_status()
        parts.append(
            '<p style="font-weight:bold;color:#cf222e">Validation report files were not produced'
            + (f" (job status: {html.escape(status)})" if status else "")
            + ". Nothing was validated; check the job log.</p>"
        )
    parts.append("</body></html>")
    return "\n".join(parts)


def build_message(
    subject: str,
    body: str,
    from_header: str,
    from_address: str,
    recipients: list[tuple[str, str]],
    attachments: list[tuple[Path, str, str]],
    html_body: str = "",
) -> EmailMessage:
    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = from_header
    msg["To"] = ", ".join(formataddr((name, addr)) if name else addr for name, addr in recipients)
    msg.set_content(body)
    if html_body.strip():
        msg.add_alternative(html_body, subtype="html")
    for path, maintype, subtype in attachments:
        if not path.is_file():
            debug(f"attachment not found, skipped: {path}")
            continue
        payload = path.read_text(encoding="utf-8")
        msg.add_attachment(
            payload.encode("utf-8"),
            maintype=maintype,
            subtype=subtype,
            filename=path.name,
        )
    return msg


def build_ssl_context(verify: bool) -> ssl.SSLContext:
    if verify:
        context = ssl.create_default_context()
        ca_file = os.environ.get("CI_SERVER_TLS_CA_FILE") or os.environ.get("SSL_CERT_FILE")
        if ca_file and Path(ca_file).is_file():
            context = ssl.create_default_context(cafile=ca_file)
        return context
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    return context


def send_email(
    host: str,
    port: int,
    timeout: int,
    use_ssl: bool,
    use_starttls: bool,
    ssl_verify: bool,
    username: str,
    password: str,
    msg: EmailMessage,
    from_address: str,
    to_addresses: list[str],
) -> None:
    if use_ssl:
        smtp: smtplib.SMTP = smtplib.SMTP_SSL(
            host, port, timeout=timeout, context=build_ssl_context(ssl_verify)
        )
    else:
        smtp = smtplib.SMTP(host, port, timeout=timeout)

    try:
        smtp.ehlo()
        if use_starttls and not use_ssl:
            smtp.starttls(context=build_ssl_context(ssl_verify))
            smtp.ehlo()
        if username:
            smtp.login(username, password)
        smtp.send_message(msg, from_addr=from_address, to_addrs=to_addresses)
    finally:
        try:
            smtp.quit()
        except Exception:  # noqa: BLE001 - best effort close
            smtp.close()


def main() -> int:
    parser = argparse.ArgumentParser(description="Send the ElastAlert2 validation report by email")
    parser.add_argument("--report-md", default="validation-report.md", help="Markdown report path")
    parser.add_argument("--report-json", default="validation-report.json", help="JSON report path")
    parser.add_argument(
        "--summary-md",
        default="validation-summary.md",
        help="Summary used as the e-mail body (key information; scales to 500+ rules)",
    )
    parser.add_argument("--report-csv", default="validation-report.csv", help="CSV report path")
    parser.add_argument(
        "--summary-html",
        default="validation-summary.html",
        help="Designed HTML summary used as the e-mail body when present",
    )
    parser.add_argument(
        "--report-html",
        default="validation-report.html",
        help="Full searchable HTML report, attached when present",
    )
    parser.add_argument(
        "--attach-json",
        action="store_true",
        default=env_bool("REPORT_EMAIL_ATTACH_JSON", False),
        help="Also attach validation-report.json (large for many rules; it is in the CI artifacts)",
    )
    parser.add_argument("--to", default=os.environ.get("REPORT_EMAIL_TO", ""), help="Recipients (comma-separated)")
    parser.add_argument("--from", dest="from_addr", default=os.environ.get("REPORT_EMAIL_FROM", ""), help="From header")
    parser.add_argument(
        "--smtp-host", default=os.environ.get("REPORT_EMAIL_SMTP_HOST", ""), help="SMTP relay host"
    )
    parser.add_argument(
        "--smtp-port",
        type=int,
        default=env_int("REPORT_EMAIL_SMTP_PORT", 25),
        help="SMTP port (default: 25)",
    )
    parser.add_argument(
        "--starttls",
        action="store_true",
        default=env_bool("REPORT_EMAIL_SMTP_STARTTLS", False),
        help="Use STARTTLS",
    )
    parser.add_argument(
        "--ssl",
        action="store_true",
        default=env_bool("REPORT_EMAIL_SMTP_SSL", False),
        help="Use implicit TLS (SMTPS)",
    )
    parser.add_argument(
        "--ssl-verify",
        action="store_true",
        default=env_bool("REPORT_EMAIL_SMTP_SSL_VERIFY", True),
        help="Verify SMTP TLS certificates (default: true)",
    )
    parser.add_argument(
        "--no-ssl-verify",
        dest="ssl_verify",
        action="store_false",
        help="Disable SMTP TLS certificate verification",
    )
    parser.add_argument(
        "--username",
        default=os.environ.get("REPORT_EMAIL_SMTP_USERNAME", ""),
        help="SMTP auth username (optional)",
    )
    parser.add_argument(
        "--password",
        default=os.environ.get("REPORT_EMAIL_SMTP_PASSWORD", ""),
        help="SMTP auth password (optional; prefer masked CI variable)",
    )
    parser.add_argument(
        "--timeout",
        type=int,
        default=env_int("REPORT_EMAIL_TIMEOUT", 30),
        help="SMTP timeout in seconds (default: 30)",
    )
    parser.add_argument("--dry-run", action="store_true", help="Build and print the email without sending")
    parser.add_argument("--debug", action="store_true", help="Enable debug output")
    args = parser.parse_args()

    global DEBUG
    if args.debug:
        DEBUG = True

    if not env_bool("REPORT_EMAIL_ENABLED", True) and not args.dry_run:
        log("[skip] report email disabled (REPORT_EMAIL_ENABLED is not true)")
        return 0

    recipients = parse_recipients(args.to)
    if not recipients:
        if env_bool("REPORT_EMAIL_ENABLED", False) and os.environ.get("REPORT_EMAIL_ENABLED"):
            warn("report e-mail is enabled but REPORT_EMAIL_TO is empty; no e-mail sent")
        else:
            log("[skip] no report email recipients configured (REPORT_EMAIL_TO is empty)")
        return 0
    missing = [
        name
        for name, value in (("REPORT_EMAIL_FROM", args.from_addr), ("REPORT_EMAIL_SMTP_HOST", args.smtp_host))
        if not value.strip()
    ]
    if missing:
        # Recipients are set, so an e-mail is expected: say why none is sent.
        warn(f"report e-mail not sent: {' and '.join(missing)} empty (recipients are set)")
        return 0

    from_name, from_address = parseaddr(args.from_addr)
    if not from_address:
        log(f"[error] invalid REPORT_EMAIL_FROM: {args.from_addr!r}")
        return 1
    from_header = formataddr((from_name, from_address)) if from_name else from_address
    to_addresses = [addr for _, addr in recipients]

    report_md = Path(args.report_md)
    report_json = Path(args.report_json)
    summary = load_report_summary(report_json)
    summary_md = Path(args.summary_md)
    body_source = summary_md if summary_md.is_file() else report_md
    markdown_text = body_source.read_text(encoding="utf-8") if body_source.is_file() else ""
    subject = build_subject(summary)
    body = build_body(markdown_text, summary)
    summary_html = Path(args.summary_html)
    if summary_html.is_file():
        html_body = summary_html.read_text(encoding="utf-8")
    else:
        html_body = build_html_body(markdown_text, summary)

    if not report_md.is_file() and not report_json.is_file():
        log("[warn] validation report files not found; sending a notice without attachments")

    attachments: list[tuple[Path, str, str]] = []
    report_html_path = Path(args.report_html)
    if report_html_path.is_file():
        attachments.append((report_html_path, "text", "html"))
    report_csv = Path(args.report_csv)
    if report_csv.is_file():
        attachments.append((report_csv, "text", "csv"))
    if report_md.is_file():
        attachments.append((report_md, "text", "markdown"))
    if report_json.is_file() and (args.attach_json or not report_html_path.is_file()):
        attachments.append((report_json, "application", "json"))

    msg = build_message(
        subject, body, from_header, from_address, recipients, attachments, html_body
    )
    debug(
        f"smtp={args.smtp_host}:{args.smtp_port} starttls={args.starttls} ssl={args.ssl} "
        f"auth={'yes' if args.username else 'no'} tls_verify={args.ssl_verify}"
    )
    debug(f"from={from_header} to={to_addresses} attachments={[str(p) for p, _, _ in attachments]}")

    if args.dry_run:
        log(
            f"[dry-run] would email report to {', '.join(to_addresses)} via "
            f"{args.smtp_host}:{args.smtp_port}: {subject}"
        )
        return 0

    log(f"[step] Sending report email to {', '.join(to_addresses)} via {args.smtp_host}:{args.smtp_port}")
    try:
        send_email(
            host=args.smtp_host,
            port=args.smtp_port,
            timeout=args.timeout,
            use_ssl=args.ssl,
            use_starttls=args.starttls,
            ssl_verify=args.ssl_verify,
            username=args.username,
            password=args.password,
            msg=msg,
            from_address=from_address,
            to_addresses=to_addresses,
        )
    except Exception as exc:  # noqa: BLE001 - report transport/SMTP errors clearly
        log(f"[error] report email failed: {type(exc).__name__}: {exc}")
        return 1

    log(f"[ok] report email sent: {subject}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
