"""Unit tests for validator/fetch_repo.py and scripts/send_report_email.py.

The pure-Python git client is exercised against a local `git upload-pack
--stateless-rpc` (the same protocol GitLab/GitHub serve over HTTPS), so no
network is used. Skipped when git is not installed.
"""

import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
# validator/ in the action repository; scripts/ where the files are vendored
# (for example a GitLab repository that keeps them in scripts/).
VALIDATOR = ROOT / "validator" if (ROOT / "validator" / "validate_rules.py").is_file() else ROOT / "scripts"
sys.path.insert(0, str(VALIDATOR))

import fetch_repo as f  # noqa: E402
import send_report_email as s  # noqa: E402

GIT = shutil.which("git")


def git(*args, cwd):
    subprocess.run(
        ["git", "-c", "commit.gpgsign=false", "-c", "tag.gpgsign=false", *args],
        cwd=cwd,
        check=True,
        capture_output=True,
        env={**os.environ, "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.com",
             "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@example.com"},
    )


@unittest.skipUnless(GIT, "git not installed")
class PackClientTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = Path(tempfile.mkdtemp())
        src = cls.tmp / "src"
        (src / "custom_filters").mkdir(parents=True)
        git("init", "-q", "-b", "main", cwd=src)
        for version in ("v1", "v2", "v3"):
            (src / "custom_filters" / "alerter.py").write_text(f"VERSION = '{version}'\n")
            (src / f"history_{version}.txt").write_text(version * 1000)
            git("add", "-A", cwd=src)
            git("commit", "-qm", version, cwd=src)
            if version == "v2":
                git("tag", "-a", "i0.0.2", "-m", "release", cwd=src)
        git("branch", "same-name", cwd=src)
        git("tag", "same-name", "HEAD~2", cwd=src)  # tag and branch with one name
        cls.server = cls.tmp / "srv.git"
        git("clone", "-q", "--bare", str(src), str(cls.server), cwd=cls.tmp)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def fake_http(self, url, headers, context, data=None, timeout=180):
        if url.endswith("info/refs?service=git-upload-pack"):
            out = subprocess.run(
                ["git", "upload-pack", "--stateless-rpc", "--http-backend-info-refs", str(self.server)],
                capture_output=True,
            ).stdout
            return 200, {"Content-Type": "application/x-git-upload-pack-advertisement"}, (
                f.pkt_line(b"# service=git-upload-pack\n") + b"0000" + out
            )
        out = subprocess.run(
            ["git", "upload-pack", "--stateless-rpc", str(self.server)], input=data, capture_output=True
        ).stdout
        return 200, {"Content-Type": "application/x-git-upload-pack-result"}, out

    def fetch(self, ref):
        dest = Path(tempfile.mkdtemp(dir=self.tmp)) / "out"
        with mock.patch.object(f, "http_request", self.fake_http), mock.patch("builtins.print"):
            f.pack_fetch("https://example.invalid/g/deploy.git", "u", "t", ref, None, dest)
        return dest

    def test_annotated_tag_shallow(self):
        dest = self.fetch("i0.0.2")
        self.assertEqual((dest / "custom_filters" / "alerter.py").read_text(), "VERSION = 'v2'\n")
        self.assertFalse((dest / "history_v3.txt").exists())

    def test_default_branch(self):
        dest = self.fetch("HEAD")
        self.assertEqual((dest / "custom_filters" / "alerter.py").read_text(), "VERSION = 'v3'\n")

    def test_branch_wins_over_tag_like_git_clone(self):
        dest = self.fetch("same-name")
        self.assertEqual((dest / "custom_filters" / "alerter.py").read_text(), "VERSION = 'v3'\n")

    def test_request_is_shallow(self):
        captured = {}

        def spy(url, headers, context, data=None, timeout=180):
            if data is not None:
                captured["body"] = data
            return self.fake_http(url, headers, context, data, timeout)

        with mock.patch.object(f, "http_request", spy), mock.patch("builtins.print"):
            f.pack_fetch("https://example.invalid/g/deploy.git", "u", "t", "HEAD", None, self.tmp / "spy")
        self.assertIn(b"deepen 1", captured["body"])


class FetchArgsTests(unittest.TestCase):
    def test_default_ref_order(self):
        # Independent of the CI run the tests are in (a tag run sets GITHUB_REF_*).
        clean = {"MODULES_REPO_REF": "", "CI_COMMIT_TAG": "", "GITHUB_REF_TYPE": "", "GITHUB_REF_NAME": ""}
        with mock.patch.dict(os.environ, dict(clean, CI_COMMIT_TAG="i1.2.3")):
            self.assertEqual(f.default_ref(""), "i1.2.3")
            self.assertEqual(f.default_ref("pinned"), "pinned")
        with mock.patch.dict(os.environ, dict(clean, GITHUB_REF_TYPE="tag", GITHUB_REF_NAME="v2.0.0")):
            self.assertEqual(f.default_ref(""), "v2.0.0")
        with mock.patch.dict(os.environ, clean):
            self.assertEqual(f.default_ref(""), "HEAD")

    def test_invalid_method_from_env_is_rejected(self):
        env = {**os.environ, "MODULES_FETCH_METHOD": "gti", "CI_JOB_TOKEN": "x", "CI_SERVER_URL": "https://gitlab.invalid"}
        proc = subprocess.run(
            [sys.executable, str(VALIDATOR / "fetch_repo.py"), "--project", "g/p", "--dest", "/tmp/x"],
            env=env, capture_output=True, text=True,
        )
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("invalid fetch method", proc.stderr + proc.stdout)


class RedirectTests(unittest.TestCase):
    """The token stays on the server it was given for."""

    def test_same_server(self):
        for old, new, same in (
            ("https://git.example.com/a", "https://git.example.com/b", True),
            ("https://git.example.com/a", "https://GIT.example.com:443/b", True),
            ("http://git.example.com/a", "https://git.example.com/a", True),
            ("https://git.example.com/a", "http://git.example.com/a", False),
            ("https://git.example.com/a", "https://git.example.com:8443/a", False),
            ("https://git.example.com/a", "https://sso.example.com/login", False),
        ):
            self.assertEqual(f._same_server(old, new), same, (old, new))

    def test_token_is_not_sent_to_another_host(self):
        import http.server
        import threading

        seen = {}

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                seen[self.path] = self.headers.get("Authorization")
                target = {
                    "/other": f"http://localhost:{self.server.server_port}/on-other",
                    "/same": f"http://127.0.0.1:{self.server.server_port}/on-same",
                }.get(self.path)
                self.send_response(302 if target else 200)
                if target:
                    self.send_header("Location", target)
                self.end_headers()

            def log_message(self, *args):
                pass

        with http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
            threading.Thread(target=server.serve_forever, daemon=True).start()
            for path in ("/other", "/same"):
                status, _headers, _body = f.http_request(
                    f"http://127.0.0.1:{server.server_port}{path}", {"Authorization": "Basic dummy"}, f.build_ssl_context()
                )
                self.assertEqual(status, 200)
            server.shutdown()
        self.assertEqual(seen, {"/other": "Basic dummy", "/on-other": None, "/same": "Basic dummy", "/on-same": "Basic dummy"})


class EmailTests(unittest.TestCase):
    def test_no_report_is_never_passed(self):
        with mock.patch.dict(os.environ, {"CI_JOB_STATUS": "failed", "CI_COMMIT_TAG": "i0.0.7"}):
            subject = s.build_subject({})
        self.assertIn("NO REPORT", subject)
        self.assertNotIn("PASSED", subject)

    def test_self_test_failure_in_subject(self):
        with mock.patch.dict(os.environ, {"CI_COMMIT_TAG": "t"}):
            subject = s.build_subject(
                {"summary": {"total": 2, "pass": 2, "fail": 0, "warn": 0, "schema_tests_total": 5, "schema_tests_fail": 1}}
            )
        self.assertIn("ERROR - gate blocked", subject)
        self.assertIn("(0 ERROR, 0 WARN, 2 PASS; self-tests: 4/5 passed)", subject)

    def test_incomplete_settings_warn(self):
        import contextlib
        import io

        env = {"REPORT_EMAIL_TO": "ops@example.invalid", "REPORT_EMAIL_FROM": "", "REPORT_EMAIL_SMTP_HOST": "",
               "GITHUB_ACTIONS": "true"}
        out = io.StringIO()
        with mock.patch.dict(os.environ, env), mock.patch.object(sys, "argv", ["send_report_email.py"]), \
                contextlib.redirect_stdout(out):
            code = s.main()
        self.assertEqual(code, 0)
        self.assertIn("::warning title=Report e-mail::report e-mail not sent: REPORT_EMAIL_FROM and "
                      "REPORT_EMAIL_SMTP_HOST empty", out.getvalue())

    def test_reference_table_not_coloured_as_failure(self):
        html = s.markdown_to_html("| Error Code | Status |\n| --- | --- |\n| X | FAIL |\n")
        self.assertNotIn("#fff5f5", html)
        self.assertNotIn("#cf222e", html)


class OutlookSafeHtmlTests(unittest.TestCase):
    """The e-mail HTML must render in old Outlook desktop (Word engine)."""

    def render(self, variant="summary", self_tests_total=2):
        import report_html
        import validate_rules as v

        rows = [
            {"status": "ERROR", "rule_name": "bad", "path": "rules/bad.yml", "test_level": "Static",
             "notes": v.error_note("RULE_NO_FILTER"), "notes_detail": "no filter", "expected_output": "", "actual_output": ""},
            {"status": "WARN", "rule_name": "w", "path": "rules/w.yml", "test_level": "Count",
             "notes": v.error_note("NO_EXPECT"), "notes_detail": "", "expected_output": "", "actual_output": "1 alert(s)"},
            {"status": "PASS", "rule_name": "ok", "path": "rules/ok.yml", "test_level": "Count",
             "notes": "", "notes_detail": "", "expected_output": "", "actual_output": ""},
        ]
        report = {"summary": {"error": 1, "warn": 1, "pass": 1, "total": 3, "deploy_allowed": False,
                              "schema_tests_total": self_tests_total, "schema_tests_pass": self_tests_total,
                              "schema_tests_fail": 0, "duration_seconds": 1.9},
                  "rules": rows, "schema_tests": [], "ci": {"project": "g/p", "tag": "i1", "url": "https://ci.example/job/1"},
                  "generated_at": "2026-12-18T00:00:00+00:00"}
        return report_html.render_html(report, v.ERROR_CATALOG, v.STATUS_RANK, variant, 200, "limits")

    def test_no_css_that_old_outlook_drops_for_layout(self):
        html_text = self.render().lower()
        for forbidden in ("display:inline-block", "display:flex", "border-radius", "text-transform",
                          "position:", "float:", "<script", "font:", "<img", "<div"):
            self.assertNotIn(forbidden, html_text, forbidden)

    def test_fixed_width_for_outlook_and_dpi_fix(self):
        html_text = self.render()
        self.assertIn('<!--[if mso]><table role="presentation" width="800"', html_text)
        self.assertIn("<o:PixelsPerInch>96</o:PixelsPerInch>", html_text)
        self.assertIn('bgcolor="#c62828"', html_text)  # colours as attributes, not only CSS

    def test_content_present(self):
        html_text = self.render()
        for text in ("BLOCKED - 1 ERROR", "RULE_NO_FILTER", "rules/bad.yml", "Open CI job", "What the codes mean"):
            self.assertIn(text, html_text)
        self.assertNotIn("rules/ok.yml", html_text)  # PASS rules are only counted in the e-mail

    def test_dark_mode_declared_for_apple_and_outlook_com(self):
        html_text = self.render()
        self.assertIn('<meta name="color-scheme" content="light dark">', html_text)
        self.assertIn("@media (prefers-color-scheme: dark)", html_text)  # Outlook Mac/iOS, Apple Mail
        self.assertIn("[data-ogsb] .ea-card", html_text)                 # Outlook.com / OWA backgrounds
        self.assertIn("[data-ogsc] .ea-text", html_text)                 # Outlook.com / OWA text

    def test_every_light_colour_has_a_dark_class(self):
        import re
        import report_html

        html_text = self.render()
        light_backgrounds = {c.lower() for c in report_html.DARK_BACKGROUNDS}
        light_texts = {c.lower() for c in report_html.DARK_TEXT}
        for tag in re.findall(r"<(?:td|span|table|body|a)\b[^>]*>", html_text):
            bg = re.search(r'bgcolor="(#[0-9a-fA-F]{6})"', tag)
            if bg and bg.group(1).lower() in light_backgrounds:
                self.assertIn("class=", tag, tag)
            for color in re.findall(r'(?:"|;)\s*color:(#[0-9a-fA-F]{6})', tag):
                if color.lower() in light_texts:
                    self.assertIn("class=", tag, tag)

    def test_status_is_text_not_only_colour(self):
        # Forced inversion (classic Outlook for Windows, Gmail apps) changes colours:
        # every status must still be readable as a word.
        html_text = self.render()
        for word in (">ERROR<", ">WARN<", "BLOCKED"):
            self.assertIn(word, html_text)

    def test_self_tests_tile_only_when_self_tests_ran(self):
        normal = self.render(self_tests_total=0)
        self.assertNotIn("SELF-TESTS", normal)
        self.assertEqual(normal.count('width="24%"'), 4)   # four tiles fill the row
        self.assertIn("checked in 1.9 s", normal)           # run time moves to RULES
        with_tests = self.render(self_tests_total=2)
        self.assertIn("SELF-TESTS", with_tests)
        self.assertIn("2/2", with_tests)
        self.assertEqual(with_tests.count('width="19%"'), 5)

    def test_issue_counts_explained_and_footer_in_plain_parts(self):
        import report_html
        import validate_rules as v

        html_text = self.render()
        self.assertIn("One rule can have more than one code", html_text)
        for label in ("How this check works.", "Sample logs:", "Load limits:", "Attached:"):
            self.assertIn(f"<b>{label}</b>", html_text)
        self.assertNotIn("<b>Attached:</b>", self.render("full"))  # the full report has no attachments
        # One wording for the e-mail and the Markdown reports.
        self.assertEqual(report_html.HOW_IT_WORKS, v.HOW_IT_WORKS)
        self.assertEqual(report_html.COUNTED_ONCE, v.COUNTED_ONCE)
        self.assertIn("Each rule counts once, under its worst result", html_text)
        self.assertEqual(report_html.SAMPLE_LOGS_NOTE, v.SAMPLE_LOGS_NOTE)

    def test_shares_add_up_to_100(self):
        import random
        import report_html
        import validate_rules as v

        self.assertEqual(report_html.shares([15, 8, 5]), [54, 28, 18])  # not 54 + 29 + 18 = 101
        self.assertEqual(report_html.shares([1, 1, 1]), [34, 33, 33])
        self.assertEqual(report_html.shares([0, 0, 0]), [0, 0, 0])
        self.assertEqual(report_html.shares([0, 3, 0]), [0, 100, 0])
        self.assertEqual(report_html.bar_widths([1, 0, 499]), [1, 0, 99])  # visible, still 100
        rng = random.Random(7)
        for _ in range(500):
            counts = [rng.choice([0, 0, 1, 2, 3, 7, 50, 499]) for _ in range(rng.randint(1, 6))]
            got = report_html.shares(counts)
            self.assertEqual(got, v.shares(counts))
            self.assertEqual(sum(got), 100 if sum(counts) else 0, counts)
            self.assertTrue(all(p == 0 for c, p in zip(counts, got) if c == 0), counts)
            if sum(counts):
                self.assertEqual(sum(report_html.bar_widths(counts)), 100, counts)

    def test_status_legend_adds_up_to_100(self):
        import re
        import report_html

        legend = report_html._status_bar({"error": 15, "warn": 8, "pass": 5})
        self.assertEqual([int(n) for n in re.findall(r"\((\d+)%\)", legend)], [54, 28, 18])
        self.assertEqual(sum(int(n) for n in re.findall(r'width="(\d+)%" height="10"', legend)), 100)

    def test_orphan_test_folders_explained_on_rules_tile(self):
        import report_html

        html_text = report_html._kpis({"error": 1, "warn": 2, "pass": 1}, rules_checked=3, orphans=1)
        self.assertIn("+1 test folder(s) with no rule", html_text)
        self.assertNotIn("with no rule", report_html._kpis({"error": 1}, rules_checked=1))

    def test_full_variant_has_every_rule_and_search(self):
        html_text = self.render("full")
        self.assertIn("rules/ok.yml", html_text)
        self.assertIn('id="all-rules"', html_text)


if __name__ == "__main__":
    unittest.main()
