"""Unit tests for header_scanner. Run with: pytest"""
from pathlib import Path

import pytest

from header_scanner import grade_of, parse_raw, scan_headers
from header_scanner.cli import main

EXAMPLES = Path(__file__).resolve().parent.parent / "examples"


def scan_text(text: str):
    headers, status, redirects = parse_raw(text)
    return scan_headers(headers, "test", status, redirects)


def find(result, name):
    return next(f for f in result.findings if f.name == name)


# --- parsing ---------------------------------------------------------------

def test_parse_uses_last_response_after_redirect():
    headers, status, redirects = parse_raw((EXAMPLES / "typical.txt").read_text())
    assert status == "HTTP/1.1 200 OK"
    assert redirects == 1
    assert "location" not in headers          # belongs to the 301, not the final page
    assert headers["server"] == ["nginx/1.18.0 (Ubuntu)"]


def test_parse_lowercases_names_and_keeps_repeated_headers():
    headers, _, _ = parse_raw("HTTP/2 200\nSet-Cookie: a=1\nSET-COOKIE: b=2\n")
    assert headers["set-cookie"] == ["a=1", "b=2"]


def test_parse_handles_crlf_and_no_status_line():
    headers, status, redirects = parse_raw("X-Content-Type-Options: nosniff\r\nServer: x\r\n")
    assert status is None and redirects == 0
    assert headers["x-content-type-options"] == ["nosniff"]


# --- grading ---------------------------------------------------------------

@pytest.mark.parametrize("score,grade", [(100, "A+"), (95, "A+"), (94, "A"), (85, "A"), (70, "B"),
                                         (55, "C"), (40, "D"), (39, "F"), (0, "F")])
def test_grade_boundaries(score, grade):
    assert grade_of(score) == grade


def test_hardened_site_gets_top_grade():
    r = scan_text((EXAMPLES / "hardened.txt").read_text())
    assert r.grade == "A+"
    assert not [f for f in r.findings if f.status in ("fail", "warn")]


def test_typical_site_fails():
    r = scan_text((EXAMPLES / "typical.txt").read_text())
    assert r.grade == "F"


def test_bare_server_scores_zero():
    assert scan_text((EXAMPLES / "bare.txt").read_text()).score == 0


# --- individual checks -----------------------------------------------------

def test_short_hsts_is_weak():
    f = find(scan_text("Strict-Transport-Security: max-age=86400"), "Strict-Transport-Security")
    assert f.status == "warn"


def test_csp_unsafe_inline_flagged_but_nonce_allowed():
    weak = find(scan_text("Content-Security-Policy: default-src 'self' 'unsafe-inline'"), "Content-Security-Policy")
    assert "unsafe-inline" in weak.message
    ok = find(scan_text("Content-Security-Policy: default-src 'self'; script-src 'self' 'unsafe-inline' 'nonce-abc'; "
                        "object-src 'none'; base-uri 'none'"), "Content-Security-Policy")
    assert ok.status == "pass"


def test_frame_ancestors_satisfies_clickjacking_check():
    r = scan_text("Content-Security-Policy: default-src 'self'; frame-ancestors 'none'")
    assert find(r, "Clickjacking protection").status == "pass"


def test_server_version_leak_is_flagged():
    assert find(scan_text("Server: nginx/1.25.3"), "Server").status == "warn"
    assert find(scan_text("Server: nginx"), "Server").status == "pass"


def test_insecure_cookie_lists_missing_flags():
    f = find(scan_text("Set-Cookie: sid=1; Path=/"), 'Cookie "sid"')
    assert all(flag in f.message for flag in ("Secure", "HttpOnly", "SameSite"))


def test_wildcard_cors_with_credentials_fails():
    r = scan_text("Access-Control-Allow-Origin: *\nAccess-Control-Allow-Credentials: true")
    assert find(r, "Access-Control-Allow-Origin").status == "fail"


# --- CLI -------------------------------------------------------------------

def test_cli_min_grade_sets_exit_code():
    assert main(["--file", str(EXAMPLES / "typical.txt"), "--min-grade", "B", "--no-color"]) == 1
    assert main(["--file", str(EXAMPLES / "hardened.txt"), "--min-grade", "B", "--no-color"]) == 0


def test_cli_json_output(capsys):
    import json
    main(["--file", str(EXAMPLES / "hardened.txt"), "--json"])
    data = json.loads(capsys.readouterr().out)
    assert data[0]["grade"] == "A+"


def test_package_imports_without_ssl():
    """The browser demo runs under Pyodide, where ssl is missing; importing must not need it."""
    import subprocess
    import sys

    code = "import sys; sys.modules['ssl'] = None; import header_scanner, header_scanner.cli; print('ok')"
    src = Path(__file__).resolve().parent.parent / "src"
    out = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, env={"PYTHONPATH": str(src)})
    assert out.stdout.strip() == "ok", out.stderr
