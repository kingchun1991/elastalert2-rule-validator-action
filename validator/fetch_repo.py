#!/usr/bin/env python3
"""Fetch a companion repository (custom ElastAlert modules) from GitLab or GitHub.

The repository is fetched over git smart-HTTP, which GitLab and GitHub both serve:

    GET  {server}/{project}.git/info/refs?service=git-upload-pack
    POST {server}/{project}.git/git-upload-pack

Why git and not the REST API: on GitLab the REST archive endpoint
(GET /api/v4/projects/:id/repository/archive) returns 404 for CI_JOB_TOKEN, while
git smart-HTTP works and advertises the tag.

Two transports are implemented:

  git   `git clone --depth 1 [--branch <ref>]` with the git CLI when the image
        provides it.
  pack  Pure-Python git smart-HTTP client (standard library only): reads
        info/refs, requests a depth-1 packfile for one commit, unpacks it and
        writes the tree. Used when the image has no git binary (the ElastAlert2
        image has none) or as fallback if git clone fails.

--method auto (default) tries git first and falls back to pack.
--overlay-only skips fetching and only copies --overlay paths from an existing
checkout in --dest (GitHub Actions checks the modules repository out with
actions/checkout).

Ref: --ref, else $MODULES_REPO_REF, else this pipeline's/workflow's tag, else the
default branch (HEAD).

Authentication
--------------
  MODULES_REPO_TOKEN  Optional token for the modules repository; wins over the CI token.
                     GitLab: Project Access Token (Reporter, read_repository),
                     user "oauth2". GitHub: fine-grained token with Contents:
                     read, user "x-access-token".
  CI_JOB_TOKEN       GitLab: injected into every job - do NOT create it as a
                     variable. User "gitlab-ci-token". One-time setup in the
                     modules repository: Settings > CI/CD > Job token permissions >
                     allowlist this project (or its parent group).
  GITHUB_TOKEN       GitHub: the workflow token; reads only its own repository.
  MODULES_REPO_USERNAME  Overrides the HTTP user name.

Provider: --provider / $MODULES_GIT_PROVIDER, else from --server-url, else github
inside GitHub Actions, else gitlab.

TLS
---
MODULES_SSL_VERIFY=false disables certificate verification (only for an
self-signed GitLab without a CA bundle). CI_SERVER_TLS_CA_FILE and
SSL_CERT_FILE are used when present.

Usage
-----
  python3 validator/fetch_repo.py \
    --project my-group/elastalert-modules \
    --ref v1.2.0 \
    --dest .deps/modules \
    --overlay custom_filters
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import os
import re
import shutil
import ssl
import stat
import struct
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request
import zlib
from pathlib import Path

DEBUG = os.environ.get("VALIDATE_DEBUG", "").strip().lower() in ("1", "true", "yes", "on")

OBJ_TYPES = {1: "commit", 2: "tree", 3: "blob", 4: "tag"}
FETCH_METHODS = ("auto", "git", "pack")


def default_ref(cli_value: str) -> str:
    """--ref, else $MODULES_REPO_REF, else this pipeline's/workflow's tag, else HEAD."""
    github_tag = (
        os.environ.get("GITHUB_REF_NAME", "")
        if os.environ.get("GITHUB_REF_TYPE") == "tag"
        else ""
    )
    for value in (
        cli_value,
        os.environ.get("MODULES_REPO_REF", ""),
        os.environ.get("CI_COMMIT_TAG", ""),
        github_tag,
    ):
        if value and value.strip():
            return value.strip()
    return "HEAD"


class FetchError(Exception):
    def __init__(self, code: int | None, message: str):
        super().__init__(message)
        self.code = code


def ssl_verify_enabled() -> bool:
    return os.environ.get("MODULES_SSL_VERIFY", "true").strip().lower() not in (
        "0",
        "false",
        "no",
        "off",
    )


def log_debug(message: str) -> None:
    if DEBUG:
        print(f"[DEBUG] {message}", flush=True)


def step(message: str) -> None:
    print(f"[step] {message}", flush=True)


def ok(message: str) -> None:
    print(f"[ok]   {message}", flush=True)


def warn(message: str) -> None:
    print(f"WARN: {message}", flush=True)


def compact(value: str, limit: int = 300) -> str:
    single = " ".join((value or "").split())
    return single if len(single) <= limit else single[:limit] + "..."


def build_ssl_context() -> ssl.SSLContext:
    if not ssl_verify_enabled():
        context = ssl.create_default_context()
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        log_debug("TLS verification disabled (MODULES_SSL_VERIFY=false)")
        return context
    ca_file = os.environ.get("CI_SERVER_TLS_CA_FILE") or os.environ.get("SSL_CERT_FILE")
    if ca_file and Path(ca_file).is_file():
        log_debug(f"using CA bundle: {ca_file}")
        return ssl.create_default_context(cafile=ca_file)
    return ssl.create_default_context()


def detect_provider(cli_value: str, explicit_server: str) -> str:
    """gitlab or github: --provider/$MODULES_GIT_PROVIDER, else the server URL, else the CI."""
    value = (cli_value or os.environ.get("MODULES_GIT_PROVIDER") or "auto").strip().lower()
    if value in ("gitlab", "github"):
        return value
    if value != "auto":
        raise SystemExit(f"ERROR: unknown provider {value!r} (use auto, gitlab or github)")
    if explicit_server:
        host = urllib.parse.urlsplit(explicit_server).netloc.lower()
        return "github" if "github" in host else "gitlab"
    if os.environ.get("GITHUB_ACTIONS") == "true":
        return "github"
    return "gitlab"


def resolve_server_url(cli_value: str, provider: str = "gitlab") -> str:
    value = (cli_value or "").strip() or (os.environ.get("MODULES_GIT_SERVER_URL") or "").strip()
    if not value and provider == "github":
        value = (os.environ.get("GITHUB_SERVER_URL") or "https://github.com").strip()
    if not value:
        value = (os.environ.get("CI_SERVER_URL") or "").strip()
    if not value:
        host = (os.environ.get("CI_SERVER_HOST") or "").strip()
        value = f"https://{host}" if host else ""
    value = value.strip().rstrip("/")
    if value.endswith("/api/v4"):
        value = value[: -len("/api/v4")]
    return value


TOKEN_SOURCES = {"private": "MODULES_REPO_TOKEN", "job": "CI_JOB_TOKEN", "github": "GITHUB_TOKEN"}


def resolve_token(provider: str = "gitlab") -> tuple[str, str]:
    """Return (token, kind). MODULES_REPO_TOKEN wins over the CI's own token."""
    private_token = (os.environ.get("MODULES_REPO_TOKEN") or "").strip()
    if private_token:
        return private_token, "private"
    if provider == "github":
        github_token = (os.environ.get("GITHUB_TOKEN") or "").strip()
        if github_token:
            return github_token, "github"
        raise SystemExit(
            "ERROR: no GitHub token available. The workflow's GITHUB_TOKEN can only "
            "read the repository it runs in: for another private repository set "
            "MODULES_REPO_TOKEN to a fine-grained token with Contents: read on it."
        )
    job_token = (os.environ.get("CI_JOB_TOKEN") or "").strip()
    if job_token:
        return job_token, "job"
    raise SystemExit(
        "ERROR: no GitLab token available. Inside GitLab CI the runner injects "
        "CI_JOB_TOKEN automatically - do not create it as a variable. Make sure the "
        "target project allowlists this project (Settings > CI/CD > Job token "
        "permissions). For local runs, set MODULES_REPO_TOKEN to a Project Access "
        "Token with read_repository scope."
    )


def repo_web_url(server: str, project: str) -> str:
    return f"{server}/{project.strip('/')}.git"


PROVIDER = "gitlab"  # set in main(); decides the HTTP basic-auth user name
# GitHub's git smart-HTTP serves only clients whose User-Agent starts with "git/".
USER_AGENT = "git/2.0 (elastalert2-rule-ci)"


def auth_username(token_kind: str) -> str:
    override = (os.environ.get("MODULES_REPO_USERNAME") or "").strip()
    if override:
        return override
    if PROVIDER == "github":
        return "x-access-token"
    return "oauth2" if token_kind == "private" else "gitlab-ci-token"


def clone_url(web_url: str, username: str, token: str) -> str:
    parsed = urllib.parse.urlsplit(web_url)
    credentials = (
        f"{urllib.parse.quote(username, safe='')}:"
        f"{urllib.parse.quote(token, safe='')}"
    )
    netloc = f"{credentials}@{parsed.netloc}"
    return urllib.parse.urlunsplit((parsed.scheme, netloc, parsed.path, parsed.query, parsed.fragment))


def redact(text: str, token: str) -> str:
    if not token:
        return text or ""
    out = (text or "").replace(token, "***")
    return out.replace(urllib.parse.quote(token, safe=""), "***")


def basic_auth_header(username: str, token: str) -> str:
    raw = f"{username}:{token}".encode()
    return "Basic " + base64.b64encode(raw).decode()


def force_rmtree(path: Path) -> None:
    """Remove a directory tree even if it contains read-only files (git objects)."""
    if not path.exists():
        return
    for root, dirs, files in os.walk(path):
        for name in dirs + files:
            try:
                os.chmod(Path(root) / name, stat.S_IRWXU)
            except OSError:
                pass
    try:
        os.chmod(path, stat.S_IRWXU)
    except OSError:
        pass
    shutil.rmtree(path, ignore_errors=True)
    if path.exists():
        shutil.rmtree(path)


# ---------------------------------------------------------------------------
# HTTP helper (shared by the pure-Python git client and the debug probes)
# ---------------------------------------------------------------------------


def _same_server(old_url: str, new_url: str) -> bool:
    """Same scheme, host and port (or the usual http -> https upgrade of one host)."""

    def server(url: str) -> tuple:
        parts = urllib.parse.urlsplit(url)
        return parts.scheme, (parts.hostname or "").lower(), parts.port or {"http": 80, "https": 443}.get(parts.scheme)

    old, new = server(old_url), server(new_url)
    return old == new or (old[1] == new[1] and (old[0], old[2], new[0], new[2]) == ("http", 80, "https", 443))


class _KeepTokenOnServer(urllib.request.HTTPRedirectHandler):
    """urllib repeats every header after a redirect: drop the token for another server."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        new = super().redirect_request(req, fp, code, msg, headers, newurl)
        if new is not None and not _same_server(req.full_url, new.full_url):
            new.remove_header("Authorization")
        return new


def http_request(
    url: str,
    headers: dict[str, str],
    context: ssl.SSLContext,
    data: bytes | None = None,
    timeout: int = 180,
) -> tuple[int, object, bytes]:
    request = urllib.request.Request(url, data=data, headers=headers)
    opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=context), _KeepTokenOnServer())
    try:
        with opener.open(request, timeout=timeout) as response:
            return getattr(response, "status", 200), response.headers, response.read()
    except urllib.error.HTTPError as exc:
        body = b""
        try:
            body = exc.read(65536)
        except Exception:
            pass
        return exc.code, exc.headers, body
    except urllib.error.URLError as exc:
        reason = exc.reason
        if isinstance(reason, ssl.SSLCertVerificationError) or "CERTIFICATE_VERIFY_FAILED" in str(reason):
            raise FetchError(
                0,
                "TLS certificate verification failed - set MODULES_SSL_VERIFY=false "
                "(internal network only) or provide SSL_CERT_FILE / "
                f"CI_SERVER_TLS_CA_FILE ({reason})",
            )
        raise FetchError(None, f"cannot reach {url}: {reason}")


def header_value(headers, name: str, default: str = "?") -> str:
    if headers is None:
        return default
    try:
        return headers.get(name, default) or default
    except Exception:
        return default


def looks_like_html(content_type: str, body: bytes) -> bool:
    if "html" in (content_type or "").lower():
        return True
    head = (body or b"")[:256].lstrip().lower()
    return head.startswith(b"<!doctype html") or head.startswith(b"<html")


def pkt_line(payload: bytes) -> bytes:
    return f"{len(payload) + 4:04x}".encode() + payload


def parse_pkt_lines(data: bytes) -> list[bytes]:
    lines: list[bytes] = []
    pos = 0
    while pos + 4 <= len(data):
        header = data[pos : pos + 4]
        if header == b"PACK":
            break
        try:
            length = int(header, 16)
        except ValueError:
            break
        if length == 0:
            pos += 4
            continue
        if length in (1, 2):
            pos += 4
            continue
        if length < 4:
            break
        pos += 4
        lines.append(data[pos : pos + length - 4])
        pos += length - 4
    return lines


# ---------------------------------------------------------------------------
# Method 1: git CLI
# ---------------------------------------------------------------------------


def git_supports_env_config(git: str) -> bool:
    """True when git reads GIT_CONFIG_COUNT/KEY/VALUE (git 2.31 or newer)."""
    try:
        out = subprocess.run(
            [git, "--version"], capture_output=True, text=True, timeout=30
        ).stdout
    except (OSError, subprocess.SubprocessError):
        return False
    match = re.search(r"(\d+)\.(\d+)", out or "")
    return bool(match) and (int(match.group(1)), int(match.group(2))) >= (2, 31)


def git_clone_fetch(
    web_url: str,
    username: str,
    token: str,
    ref: str,
    dest: Path,
) -> str | None:
    """Clone `<ref>` (depth 1) into dest with the git CLI. Returns an error or None."""
    git = shutil.which("git")
    if not git:
        return "git executable not found in this image"

    verify = "true" if ssl_verify_enabled() else "false"
    env = dict(os.environ)
    # Never prompt, and never fall back to an askpass helper (GIT_ASKPASS=echo
    # would answer prompts with the prompt text as the credential).
    env["GIT_TERMINAL_PROMPT"] = "0"
    for name in ("GIT_ASKPASS", "SSH_ASKPASS"):
        env.pop(name, None)
    # Tracing variables would print the Authorization header to the job log.
    for name in (
        "GIT_TRACE",
        "GIT_TRACE_CURL",
        "GIT_TRACE_CURL_NO_DATA",
        "GIT_CURL_VERBOSE",
        "GIT_TRACE_PACKET",
        "GIT_TRACE2",
        "GIT_TRACE2_EVENT",
        "GIT_TRACE2_PERF",
    ):
        env.pop(name, None)
    if git_supports_env_config(git):
        # Pass the token as an HTTP header through environment config (git >=
        # 2.31), so it is not visible in the process list or in .git/config.
        url = web_url
        env["GIT_CONFIG_COUNT"] = "1"
        env["GIT_CONFIG_KEY_0"] = "http.extraHeader"
        env["GIT_CONFIG_VALUE_0"] = f"Authorization: {basic_auth_header(username, token)}"
    else:
        url = clone_url(web_url, username, token)
    branch_args = [] if ref.upper() == "HEAD" else ["--branch", ref]
    cmd = [
        git,
        "-c",
        "credential.helper=",
        "-c",
        "core.askPass=",
        "-c",
        f"http.sslVerify={verify}",
        "clone",
        "--depth",
        "1",
        "--single-branch",
        *branch_args,
        url,
        str(dest),
    ]
    if not ssl_verify_enabled():
        env["GIT_SSL_NO_VERIFY"] = "true"
    else:
        ca_file = os.environ.get("CI_SERVER_TLS_CA_FILE") or os.environ.get("SSL_CERT_FILE")
        if ca_file and Path(ca_file).is_file():
            env["GIT_SSL_CAINFO"] = ca_file

    log_debug(
        "git cmd: git clone --depth 1 --single-branch "
        f"{' '.join(branch_args)} {redact(url, token)} {dest} (sslVerify={verify}, "
        f"auth={'header' if url == web_url else 'url'})"
    )
    force_rmtree(dest)
    dest.parent.mkdir(parents=True, exist_ok=True)
    try:
        proc = subprocess.run(
            cmd,
            env=env,
            capture_output=True,
            text=True,
            timeout=600,
        )
    except subprocess.TimeoutExpired:
        force_rmtree(dest)
        return "git clone timed out after 600s"
    except (OSError, subprocess.SubprocessError) as exc:
        force_rmtree(dest)
        return f"git clone could not start: {redact(str(exc), token)}"

    stderr = redact((proc.stderr or "").strip(), token)
    stdout = redact((proc.stdout or "").strip(), token)
    log_debug(f"git clone exit={proc.returncode}")
    if stdout:
        log_debug(f"git stdout: {stdout}")
    if stderr:
        log_debug(f"git stderr: {stderr}")
    if proc.returncode != 0:
        force_rmtree(dest)
        return f"git clone failed (exit {proc.returncode}): {compact(stderr or stdout, 400)}"

    force_rmtree(dest / ".git")
    return None


# ---------------------------------------------------------------------------
# Method 2: pure-Python git smart-HTTP (no git binary required)
# ---------------------------------------------------------------------------


def advertised_refs(
    web_url: str,
    username: str,
    token: str,
    context: ssl.SSLContext,
) -> tuple[dict[str, str], str]:
    url = f"{web_url}/info/refs?service=git-upload-pack"
    status, headers, body = http_request(
        url,
        {
            "Authorization": basic_auth_header(username, token),
            "User-Agent": USER_AGENT,
        },
        context,
    )
    content_type = header_value(headers, "Content-Type")
    if status != 200:
        raise FetchError(
            status,
            f"GET info/refs failed ({status}) | body: {compact(body.decode('utf-8', 'replace'), 200)}",
        )
    if looks_like_html(content_type, body):
        raise FetchError(
            None,
            f"GET info/refs returned {content_type} (HTML) - the host redirected to "
            f"a login/SSO page: {compact(body.decode('utf-8', 'replace'), 200)}",
        )

    refs: dict[str, str] = {}
    capabilities = ""
    for line in parse_pkt_lines(body):
        text = line.decode("utf-8", "replace")
        if text.startswith("# service="):
            continue
        if "\0" in text:
            text, capabilities = text.split("\0", 1)
        text = text.strip("\n")
        if not text:
            continue
        parts = text.split(" ", 1)
        if len(parts) != 2:
            continue
        sha, name = parts
        refs[name.strip()] = sha.strip()
    return refs, capabilities


def resolve_ref(refs: dict[str, str], ref: str) -> tuple[str, str]:
    # Same precedence as `git clone --branch`: a branch wins over a tag of the
    # same name, so both fetch methods check out the same commit.
    candidates = [f"refs/heads/{ref}", f"refs/tags/{ref}", ref]
    for candidate in candidates:
        if candidate in refs:
            return refs[candidate], candidate
    lowered = ref.lower()
    if len(lowered) in (40, 64) and all(c in "0123456789abcdef" for c in lowered):
        return lowered, ref
    available = sorted(
        name[len("refs/tags/") :]
        for name in refs
        if name.startswith("refs/tags/") and not name.endswith("^{}")
    )[:20]
    raise FetchError(
        404,
        f"ref '{ref}' not found in repository. Available tags: "
        f"{', '.join(available) if available else '(none)'}",
    )


def request_pack(
    web_url: str,
    commit_sha: str,
    username: str,
    token: str,
    capabilities: str,
    context: ssl.SSLContext,
) -> bytes:
    available = set(capabilities.split())
    wanted = [cap for cap in ("ofs-delta", "no-progress") if cap in available]
    want_line = f"want {commit_sha}"
    if wanted:
        want_line += " " + " ".join(wanted)
    body = pkt_line((want_line + "\n").encode())
    if "shallow" in available:
        # Depth 1, like `git clone --depth 1`: only the wanted commit's tree,
        # not the whole history. The server answers with "shallow" lines and a
        # flush before NAK, which the response parser below skips.
        body += pkt_line(b"deepen 1\n")
    body += b"0000" + pkt_line(b"done\n")
    url = f"{web_url}/git-upload-pack"
    status, headers, data = http_request(
        url,
        {
            "Authorization": basic_auth_header(username, token),
            "Content-Type": "application/x-git-upload-pack-request",
            "Accept": "application/x-git-upload-pack-result",
            "User-Agent": USER_AGENT,
        },
        context,
        data=body,
    )
    if status != 200:
        raise FetchError(
            status,
            f"POST git-upload-pack failed ({status}) | body: "
            f"{compact(data.decode('utf-8', 'replace'), 200)}",
        )
    content_type = header_value(headers, "Content-Type")
    if looks_like_html(content_type, data):
        raise FetchError(
            None,
            f"POST git-upload-pack returned {content_type} (HTML) - login/SSO redirect",
        )

    # Response: optional pkt-lines (NAK / ACK / ERR) followed by the raw packfile.
    pos = 0
    while pos + 4 <= len(data):
        if data[pos : pos + 4] == b"PACK":
            break
        try:
            length = int(data[pos : pos + 4], 16)
        except ValueError:
            break
        if length == 0:
            pos += 4
            continue
        if length < 4 or pos + length > len(data):
            break
        payload = data[pos + 4 : pos + length]
        if payload.startswith(b"ERR "):
            raise FetchError(
                None,
                "server rejected upload-pack request: "
                f"{compact(payload.decode('utf-8', 'replace'), 200)}",
            )
        pos += length
    if data[pos : pos + 4] != b"PACK":
        raise FetchError(
            None,
            "unexpected upload-pack response (no packfile): "
            f"{compact(data[:200].decode('utf-8', 'replace'), 200)}",
        )
    return data[pos:]


def inflate_at(data: bytes, pos: int) -> tuple[bytes, int]:
    decompressor = zlib.decompressobj()
    chunks: list[bytes] = []
    total = len(data)
    view = memoryview(data)  # slicing a memoryview does not copy the pack
    while True:
        if pos >= total:
            raise FetchError(None, "truncated packfile stream")
        block = view[pos : pos + 65536]
        pos += len(block)
        chunks.append(decompressor.decompress(block))
        if decompressor.eof:
            pos -= len(decompressor.unused_data)
            break
    return b"".join(chunks), pos


def _read_delta_varint(delta: bytes, pos: int) -> tuple[int, int]:
    value = 0
    shift = 0
    while True:
        byte = delta[pos]
        pos += 1
        value |= (byte & 0x7F) << shift
        shift += 7
        if not byte & 0x80:
            break
    return value, pos


def apply_delta(base: bytes, delta: bytes) -> bytes:
    base_size, pos = _read_delta_varint(delta, 0)
    result_size, pos = _read_delta_varint(delta, pos)
    if base_size != len(base):
        raise FetchError(None, "delta base size mismatch")
    out = bytearray()
    total = len(delta)
    while pos < total:
        cmd = delta[pos]
        pos += 1
        if cmd & 0x80:
            copy_offset = 0
            copy_size = 0
            if cmd & 0x01:
                copy_offset |= delta[pos]
                pos += 1
            if cmd & 0x02:
                copy_offset |= delta[pos] << 8
                pos += 1
            if cmd & 0x04:
                copy_offset |= delta[pos] << 16
                pos += 1
            if cmd & 0x08:
                copy_offset |= delta[pos] << 24
                pos += 1
            if cmd & 0x10:
                copy_size |= delta[pos]
                pos += 1
            if cmd & 0x20:
                copy_size |= delta[pos] << 8
                pos += 1
            if cmd & 0x40:
                copy_size |= delta[pos] << 16
                pos += 1
            if copy_size == 0:
                copy_size = 0x10000
            if copy_offset + copy_size > len(base):
                raise FetchError(None, "delta copy out of range")
            out += base[copy_offset : copy_offset + copy_size]
        elif cmd:
            out += delta[pos : pos + cmd]
            pos += cmd
        else:
            raise FetchError(None, "invalid delta opcode 0")
    if len(out) != result_size:
        raise FetchError(None, "delta result size mismatch")
    return bytes(out)


def parse_pack(pack: bytes, hash_len: int = 20) -> dict[str, tuple[str, bytes]]:
    if pack[:4] != b"PACK":
        raise FetchError(None, "not a git packfile")
    version, count = struct.unpack(">II", pack[4:12])
    if version not in (2, 3):
        raise FetchError(None, f"unsupported packfile version {version}")

    pos = 12
    entries: list[tuple[int, int, int | None, bytes | None, bytes]] = []
    for _ in range(count):
        offset = pos
        byte = pack[pos]
        pos += 1
        type_num = (byte >> 4) & 0x07
        size = byte & 0x0F
        shift = 4
        while byte & 0x80:
            byte = pack[pos]
            pos += 1
            size |= (byte & 0x7F) << shift
            shift += 7

        base_offset: int | None = None
        base_sha: bytes | None = None
        if type_num == 6:  # OBJ_OFS_DELTA
            byte = pack[pos]
            pos += 1
            negative = byte & 0x7F
            while byte & 0x80:
                byte = pack[pos]
                pos += 1
                negative = ((negative + 1) << 7) | (byte & 0x7F)
            base_offset = offset - negative
        elif type_num == 7:  # OBJ_REF_DELTA
            base_sha = pack[pos : pos + hash_len]
            pos += hash_len
        elif type_num not in OBJ_TYPES:
            raise FetchError(None, f"unknown pack object type {type_num}")

        payload, pos = inflate_at(pack, pos)
        if len(payload) != size:
            raise FetchError(None, f"object size mismatch at pack offset {offset}")
        entries.append((offset, type_num, base_offset, base_sha, payload))

    resolved: dict[int, tuple[str, bytes]] = {}
    by_sha: dict[bytes, tuple[str, bytes]] = {}

    def store(offset: int, type_name: str, content: bytes) -> None:
        resolved[offset] = (type_name, content)
        digest = hashlib.sha1(
            f"{type_name} {len(content)}\0".encode() + content
        ).digest()
        by_sha[digest] = (type_name, content)

    pending: list[tuple[int, int, int | None, bytes | None, bytes]] = []
    for entry in entries:
        offset, type_num, _base_offset, _base_sha, payload = entry
        if type_num in OBJ_TYPES:
            store(offset, OBJ_TYPES[type_num], payload)
        else:
            pending.append(entry)

    while pending:
        remaining: list[tuple[int, int, int | None, bytes | None, bytes]] = []
        progress = False
        for entry in pending:
            offset, type_num, base_offset, base_sha, payload = entry
            base: tuple[str, bytes] | None = None
            if type_num == 6 and base_offset is not None:
                base = resolved.get(base_offset)
            elif type_num == 7 and base_sha is not None:
                base = by_sha.get(base_sha)
            if base is None:
                remaining.append(entry)
                continue
            type_name, base_content = base
            store(offset, type_name, apply_delta(base_content, payload))
            progress = True
        if not progress:
            raise FetchError(
                None,
                f"could not resolve {len(remaining)} delta object(s): base object missing",
            )
        pending = remaining

    return {digest.hex(): value for digest, value in by_sha.items()}


def peel_to_commit(
    objects: dict[str, tuple[str, bytes]],
    sha: str,
) -> tuple[str, bytes]:
    seen: set[str] = set()
    current = sha
    while True:
        if current in seen:
            raise FetchError(None, f"tag/commit cycle at {current}")
        seen.add(current)
        if current not in objects:
            raise FetchError(None, f"object {current} missing from packfile")
        type_name, content = objects[current]
        if type_name == "commit":
            return current, content
        if type_name == "tag":
            first_line = content.split(b"\n", 1)[0].decode("utf-8", "replace")
            if not first_line.startswith("object "):
                raise FetchError(None, f"malformed tag object {current}")
            current = first_line.split(" ", 1)[1].strip()
            continue
        raise FetchError(None, f"expected commit, got {type_name} for {current}")


def commit_tree_sha(commit_content: bytes) -> str:
    first_line = commit_content.split(b"\n", 1)[0].decode("utf-8", "replace")
    if not first_line.startswith("tree "):
        raise FetchError(None, "malformed commit object (no tree line)")
    return first_line.split(" ", 1)[1].strip()


def parse_tree(content: bytes, hash_len: int = 20) -> list[tuple[str, str, str]]:
    entries: list[tuple[str, str, str]] = []
    pos = 0
    total = len(content)
    while pos < total:
        space = content.index(b" ", pos)
        mode = content[pos:space].decode()
        nul = content.index(b"\0", space)
        name = content[space + 1 : nul].decode("utf-8", "surrogateescape")
        sha = content[nul + 1 : nul + 1 + hash_len].hex()
        pos = nul + 1 + hash_len
        entries.append((mode, name, sha))
    return entries


def checkout_tree(
    objects: dict[str, tuple[str, bytes]],
    tree_sha: str,
    target: Path,
) -> int:
    target.mkdir(parents=True, exist_ok=True)
    count = 0
    for mode, name, sha in parse_tree(objects[tree_sha][1]):
        if name in (".", "..") or "/" in name or "\\" in name:
            raise FetchError(None, f"unsafe tree entry name: {name}")
        path = target / name
        if mode in ("40000", "040000"):
            count += checkout_tree(objects, sha, path)
        elif mode == "160000":
            log_debug(f"skip submodule entry: {name} ({sha})")
        else:
            if sha not in objects:
                raise FetchError(None, f"blob {sha} for {name} missing from packfile")
            content = objects[sha][1]
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(content)
            if mode.endswith("755"):
                try:
                    os.chmod(path, 0o755)
                except OSError:
                    pass
            count += 1
    return count


def pack_fetch(
    web_url: str,
    username: str,
    token: str,
    ref: str,
    context: ssl.SSLContext,
    dest: Path,
) -> None:
    step(f"reading refs: GET {web_url}/info/refs?service=git-upload-pack")
    refs, capabilities = advertised_refs(web_url, username, token, context)
    log_debug(f"advertised refs: {len(refs)} | capabilities: {compact(capabilities, 200)}")
    if "object-format=sha256" in capabilities:
        raise FetchError(None, "repository uses sha256 object format; use --method git")
    sha, matched_name = resolve_ref(refs, ref)
    ok(f"ref '{ref}' -> {matched_name} @ {sha[:12]}")

    step(f"requesting packfile: POST {web_url}/git-upload-pack")
    pack = request_pack(web_url, sha, username, token, capabilities, context)
    ok(f"packfile received ({len(pack)} bytes)")

    objects = parse_pack(pack)
    ok(f"packfile unpacked ({len(objects)} object(s))")

    _commit_sha, commit_content = peel_to_commit(objects, sha)
    tree_sha = commit_tree_sha(commit_content)
    force_rmtree(dest)
    files = checkout_tree(objects, tree_sha, dest)
    ok(f"checked out {files} file(s) to {dest}")


# ---------------------------------------------------------------------------
# Debug probes / diagnostics
# ---------------------------------------------------------------------------


def print_shell_equivalents(
    project: str, ref: str, token_kind: str, force: bool = False, dest: str = ".deps/modules"
) -> None:
    if not (DEBUG or force):
        return
    username = auth_username(token_kind)
    token_var = "$" + TOKEN_SOURCES.get(token_kind, "MODULES_REPO_TOKEN")
    host_var = "github.com" if PROVIDER == "github" else "$CI_SERVER_HOST"
    print(
        "[DEBUG] shell equivalent 1: git ls-remote "
        f'"https://{username}:{token_var}@{host_var}/{project.strip("/")}.git" '
        f"refs/tags/{ref}",
        flush=True,
    )
    print(
        "[DEBUG] shell equivalent 2: git clone --depth 1 --branch "
        f'{ref} "https://{username}:{token_var}@{host_var}/{project.strip("/")}.git" '
        f"{dest}",
        flush=True,
    )
    if not ssl_verify_enabled():
        print(
            "[DEBUG] self-signed TLS in the image: prefix the commands with "
            "GIT_SSL_NO_VERIFY=true (or -c http.sslVerify=false)",
            flush=True,
        )


def probe_git_endpoint(
    web_url: str,
    username: str,
    token: str,
    ref: str,
    context: ssl.SSLContext,
) -> None:
    """Print HTTP status and tag presence for the git smart-HTTP endpoint."""
    try:
        refs, capabilities = advertised_refs(web_url, username, token, context)
    except FetchError as exc:
        print(f"git smart-HTTP (info/refs): FAILED - {redact(str(exc), token)}", flush=True)
        return
    tag_name = f"refs/tags/{ref}"
    present = tag_name in refs or f"{tag_name}^{{}}" in refs
    print(
        f"git smart-HTTP (info/refs): HTTP 200 | refs: {len(refs)} | "
        f"tag '{ref}' present: {'yes' if present else 'no'}",
        flush=True,
    )
    log_debug(f"server capabilities: {compact(capabilities, 300)}")
    tags = sorted(
        name[len("refs/tags/") :]
        for name in refs
        if name.startswith("refs/tags/") and not name.endswith("^{}")
    )
    if tags:
        print(f"Available tags (first 20): {', '.join(tags[:20])}", flush=True)


def print_diagnostics(
    server: str,
    project: str,
    ref: str,
    token_kind: str,
    token: str,
    context: ssl.SSLContext,
    errors: list[tuple[str, str]],
    dest: str = ".deps/modules",
) -> None:
    username = auth_username(token_kind)
    web_url = repo_web_url(server, project)
    print("--- Diagnostics ---", flush=True)
    print(f"Git server    : {server}", flush=True)
    print(f"Project path  : {project}", flush=True)
    print(f"Repository URL: {web_url}", flush=True)
    print(f"Ref           : {ref}", flush=True)
    print(
        f"Token source  : {TOKEN_SOURCES.get(token_kind, token_kind)} (provider {PROVIDER})"
        f" (clone user '{username}', length {len(token)})",
        flush=True,
    )
    print(
        f"TLS verify    : {'on' if ssl_verify_enabled() else 'off'} | "
        f"git binary: {shutil.which('git') or 'not available'}",
        flush=True,
    )
    if PROVIDER == "github":
        print(
            f"GITHUB_REPOSITORY: {os.environ.get('GITHUB_REPOSITORY', '(unset)')} | "
            f"GITHUB_ACTOR: {os.environ.get('GITHUB_ACTOR', '(unset)')}",
            flush=True,
        )
    else:
        print(
            f"CI_PROJECT_PATH: {os.environ.get('CI_PROJECT_PATH', '(unset)')} | "
            f"GITLAB_USER_LOGIN: {os.environ.get('GITLAB_USER_LOGIN', '(unset)')}",
            flush=True,
        )
    for method, message in errors:
        print(f"Method '{method}' failed: {redact(message, token)}", flush=True)

    probe_git_endpoint(web_url, username, token, ref, context)
    print_shell_equivalents(project, ref, token_kind, force=True, dest=dest)
    print("Hints:", flush=True)
    if PROVIDER == "github":
        print(
            "  - 401/403/404 on github.com: GITHUB_TOKEN reads only the repository the "
            "workflow runs in. For another private repository create a fine-grained "
            "personal access token (or GitHub App token) with Contents: read on it and "
            "store it as secret MODULES_REPO_TOKEN.",
            flush=True,
        )
        return
    print(
        "  - 404/403 on git endpoints with CI_JOB_TOKEN: in the modules repository go to "
        "Settings > CI/CD > Job token permissions > CI/CD job token allowlist and add "
        f"project {os.environ.get('CI_PROJECT_PATH', '<this project>')} (or the parent "
        "parent group). The user who triggered the pipeline must also "
        "be a member (Reporter+) of the modules repository.",
        flush=True,
    )
    print(
        "  - Alternative: create a Project Access Token in the modules repository "
        "(Reporter, scope read_repository) and save it as masked CI/CD variable "
        "MODULES_REPO_TOKEN in this project.",
        flush=True,
    )
    print(
        "  - TLS errors: set MODULES_SSL_VERIFY=false for a self-signed "
        "certificate, or provide a CA bundle via SSL_CERT_FILE.",
        flush=True,
    )


# ---------------------------------------------------------------------------
# Overlay
# ---------------------------------------------------------------------------


def overlay_path(source_root: Path, relative: str, target_root: Path) -> tuple[int, str]:
    rel = Path(relative)
    if rel.is_absolute() or ".." in rel.parts:
        raise SystemExit(f"ERROR: invalid overlay path: {relative}")

    source = source_root / rel
    if not source.exists():
        return 0, f"skip (not found in {source_root.name}): {relative}"

    target = target_root / rel
    if source.is_dir():
        shutil.copytree(source, target, dirs_exist_ok=True)
        count = sum(1 for p in source.rglob("*") if p.is_file())
    else:
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(source, target)
        count = 1
    return count, f"overlaid {relative}: {count} file(s)"


def parse_overlay_args(values: list[str]) -> list[str]:
    paths: list[str] = []
    for value in values:
        paths.extend(value.split())
    return paths


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Fetch a modules repository (GitLab or GitHub) with git smart-HTTP and overlay paths."
    )
    parser.add_argument(
        "--project",
        default=os.environ.get("MODULES_PROJECT_PATH") or os.environ.get("MODULES_REPO") or "",
        help="GitLab project path (e.g. my-group/elastalert-modules). "
        "Default: $MODULES_PROJECT_PATH or $MODULES_REPO",
    )
    parser.add_argument(
        "--ref",
        default="",
        help="Tag, branch or commit SHA. Default: $MODULES_REPO_REF, else this "
        "pipeline's tag ($CI_COMMIT_TAG), else the default branch (HEAD)",
    )
    parser.add_argument("--dest", required=True, help="Directory to check out the repo into")
    parser.add_argument(
        "--overlay",
        nargs="*",
        default=[],
        help="Space-separated paths inside the fetched repo to copy into the current directory",
    )
    parser.add_argument(
        "--server-url",
        default="",
        help=(
            "GitLab server base URL (default: $MODULES_GIT_SERVER_URL, then "
            "$CI_SERVER_URL, then https://$CI_SERVER_HOST). An /api/v4 suffix is "
            "stripped automatically."
        ),
    )
    parser.add_argument(
        "--method",
        choices=FETCH_METHODS,
        default=os.environ.get("MODULES_FETCH_METHOD", "auto").strip() or "auto",
        help=(
            "Fetch method: git (git CLI), pack (pure-Python git smart-HTTP), "
            "or auto (git first, pack fallback). Default: auto or "
            "$MODULES_FETCH_METHOD."
        ),
    )
    parser.add_argument(
        "--debug",
        action="store_true",
        help="Print debug details (or set VALIDATE_DEBUG=true)",
    )
    parser.add_argument(
        "--provider",
        default="",
        help="gitlab, github or auto (default: $MODULES_GIT_PROVIDER, else from "
        "--server-url, else github inside GitHub Actions, else gitlab)",
    )
    parser.add_argument(
        "--overlay-only",
        action="store_true",
        help="Do not fetch: overlay --overlay paths from an existing checkout in --dest "
        "(for example one made by actions/checkout)",
    )
    args = parser.parse_args()

    global DEBUG, PROVIDER
    if args.debug:
        DEBUG = True

    if args.overlay_only:
        dest = Path(args.dest)
        if not dest.is_dir():
            raise SystemExit(f"ERROR: --overlay-only: {dest} is not a directory")
        return apply_overlays(dest, args.overlay)

    # argparse does not apply `choices` to defaults, so check the env value too.
    if args.method not in FETCH_METHODS:
        raise SystemExit(
            f"ERROR: invalid fetch method {args.method!r} (from MODULES_FETCH_METHOD); "
            f"use one of: {', '.join(FETCH_METHODS)}"
        )
    args.project = args.project.strip()
    if not args.project:
        raise SystemExit("ERROR: --project (or MODULES_PROJECT_PATH) must not be empty")
    args.ref = default_ref(args.ref)

    explicit_server = (args.server_url or os.environ.get("MODULES_GIT_SERVER_URL") or "").strip()
    PROVIDER = detect_provider(args.provider, explicit_server)
    token, token_kind = resolve_token(PROVIDER)
    username = auth_username(token_kind)
    server = resolve_server_url(args.server_url, PROVIDER)
    if not server:
        raise SystemExit(
            "ERROR: cannot determine the git server URL. Set CI_SERVER_URL "
            "(provided by GitLab CI) or pass --server-url / MODULES_GIT_SERVER_URL."
        )
    web_url = repo_web_url(server, args.project)
    context = build_ssl_context()

    git_binary = shutil.which("git")
    step(
        f"Fetching {args.project} @ {args.ref} via git smart-HTTP "
        f"(server={server}, TLS verify={'on' if ssl_verify_enabled() else 'off'}, "
        f"method={args.method})"
    )
    print(
        f"Token: {TOKEN_SOURCES.get(token_kind, token_kind)} (provider {PROVIDER}, "
        f"clone user '{username}', length {len(token)})",
        flush=True,
    )
    print(
        f"git binary: {git_binary or 'not available (pure-Python pack fallback)'}",
        flush=True,
    )

    if DEBUG:
        print_shell_equivalents(args.project, args.ref, token_kind, dest=str(args.dest))
        probe_git_endpoint(web_url, username, token, args.ref, context)

    if args.method == "auto":
        methods = ["git", "pack"] if git_binary else ["pack"]
    else:
        methods = [args.method]

    dest = Path(args.dest)
    errors: list[tuple[str, str]] = []
    succeeded: str | None = None

    for method in methods:
        if method == "git":
            step(f"git clone {args.project} @ {args.ref}")
            error = git_clone_fetch(web_url, username, token, args.ref, dest)
            if error is None:
                ok(f"git clone completed ({args.project} @ {args.ref})")
                succeeded = method
                break
            warn(f"git clone failed: {redact(error, token)}")
            errors.append((method, error))
        else:
            step("fetching packfile with the pure-Python git client")
            try:
                pack_fetch(web_url, username, token, args.ref, context, dest)
                succeeded = method
                break
            except FetchError as exc:
                warn(f"pack fetch failed: {redact(str(exc), token)}")
                errors.append((method, str(exc)))
        if args.method != "auto":
            break

    if succeeded is None:
        print_diagnostics(
            server, args.project, args.ref, token_kind, token, context, errors, dest=str(args.dest)
        )
        raise SystemExit(
            f"ERROR: could not fetch {args.project} @ {args.ref} "
            f"(methods tried: {', '.join(methods)})"
        )

    ok(f"modules repository ready at {dest} (method={succeeded})")
    return apply_overlays(dest, args.overlay)


def apply_overlays(dest: Path, overlay_args: list[str]) -> int:
    cwd = Path.cwd()
    overlay_paths = parse_overlay_args(overlay_args)
    log_debug(f"overlay paths: {overlay_paths}")
    for item in overlay_paths:
        count, message = overlay_path(dest, item, cwd)
        prefix = "" if count else "WARN: "
        print(f"{prefix}{message}", flush=True)

    ok("modules repository load complete")
    return 0


if __name__ == "__main__":
    sys.exit(main())
