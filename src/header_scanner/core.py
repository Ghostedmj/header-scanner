"""Core logic: fetch or parse HTTP headers, analyze them, and grade the result."""
from __future__ import annotations

import re
from dataclasses import dataclass, field

USER_AGENT = "Mozilla/5.0 (compatible; HeaderScanner/1.0)"
GRADES = ["F", "D", "C", "B", "A", "A+"]  # worst to best
LABEL = {"pass": "Pass", "warn": "Weak", "fail": "Missing", "info": "Note"}


# --------------------------------------------------------------------------- #
# Data
# --------------------------------------------------------------------------- #
@dataclass
class Finding:
    group: str
    name: str
    status: str          # pass | warn | fail | info
    points: float
    max_points: float
    message: str
    value: str | None = None
    fix: str | None = None


@dataclass
class ScanResult:
    target: str
    status_line: str | None
    redirects: int
    score: int
    grade: str
    findings: list[Finding] = field(default_factory=list)
    header_count: int = 0
    error: str | None = None


Headers = dict[str, list[str]]   # lower-cased name -> list of values


# --------------------------------------------------------------------------- #
# Getting headers
# --------------------------------------------------------------------------- #
def parse_raw(text: str) -> tuple[Headers, str | None, int]:
    """Parse raw header text (curl -I output, DevTools copy). Uses the last response block."""
    blocks: list[list[tuple[str, str]]] = [[]]
    statuses: list[str] = []
    for line in text.replace("\r", "").split("\n"):
        s = line.strip()
        if re.match(r"^HTTP/[\d.]+\s+\d{3}", s, re.I):
            if blocks[-1]:
                blocks.append([])
            statuses.append(s)
            continue
        m = re.match(r"^\s*([A-Za-z0-9!#$%&'*+.^_`|~-]+)\s*:\s*(.*)$", line)
        if m:
            blocks[-1].append((m.group(1).lower(), m.group(2).strip()))
    filled = [b for b in blocks if b]
    last = filled[-1] if filled else []
    headers: Headers = {}
    for k, v in last:
        headers.setdefault(k, []).append(v)
    return headers, (statuses[-1] if statuses else None), max(0, len(statuses) - 1)


def fetch(url: str, timeout: float, insecure: bool) -> tuple[Headers, str, int, str]:
    """Fetch a URL (following redirects) and return its final response headers."""
    # Imported here so the rest of the module works where ssl is unavailable (e.g. Pyodide in the browser demo).
    import ssl
    import urllib.error
    import urllib.request

    class _CountRedirects(urllib.request.HTTPRedirectHandler):
        def __init__(self):
            self.count = 0

        def redirect_request(self, req, fp, code, msg, headers, newurl):
            self.count += 1
            return super().redirect_request(req, fp, code, msg, headers, newurl)

    if not re.match(r"^https?://", url, re.I):
        url = "https://" + url
    ctx = ssl.create_default_context()
    if insecure:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    redir = _CountRedirects()
    opener = urllib.request.build_opener(redir, urllib.request.HTTPSHandler(context=ctx))

    def _open(method: str):
        req = urllib.request.Request(url, method=method, headers={"User-Agent": USER_AGENT})
        try:
            return opener.open(req, timeout=timeout)
        except urllib.error.HTTPError as e:   # 4xx/5xx still carry headers worth grading
            return e

    resp = _open("HEAD")
    if getattr(resp, "status", None) in (405, 501):   # some servers refuse HEAD
        redir.count = 0
        resp = _open("GET")

    headers: Headers = {}
    for k, v in resp.headers.items():
        headers.setdefault(k.lower(), []).append(v.strip())
    status = f"HTTP {resp.status} {getattr(resp, 'reason', '') or ''}".strip()
    final_url = resp.geturl() if hasattr(resp, "geturl") else url
    resp.close()
    return headers, status, redir.count, final_url


# --------------------------------------------------------------------------- #
# Analysis
# --------------------------------------------------------------------------- #
def analyze(h: Headers) -> tuple[list[Finding], float, float]:
    f: list[Finding] = []

    def g(k: str) -> str | None:
        return ", ".join(h[k]) if k in h else None

    def add(*a, **kw):
        f.append(Finding(*a, **kw))

    S = "Security headers"

    # --- HSTS
    v = g("strict-transport-security")
    if not v:
        add(S, "Strict-Transport-Security", "fail", 0, 20,
            "Browsers may load the site over plain HTTP, opening the door to downgrade attacks.",
            fix="Strict-Transport-Security: max-age=31536000; includeSubDomains")
    else:
        m = re.search(r'max-age\s*=\s*"?(\d+)', v, re.I)
        ma = int(m.group(1)) if m else 0
        sub = bool(re.search(r"includesubdomains", v, re.I))
        pre = bool(re.search(r"preload", v, re.I))
        if ma < 15768000:
            days = ma / 86400
            add(S, "Strict-Transport-Security", "warn", 8, 20,
                f"max-age is {ma:,} seconds ({days:.2f} days). Use at least 6 months, ideally a year.",
                v, "Strict-Transport-Security: max-age=31536000; includeSubDomains")
        elif sub:
            add(S, "Strict-Transport-Security", "pass", 20, 20,
                f"Enforces HTTPS for {round(ma / 86400)} days, subdomains included"
                f"{', preload-ready' if pre else ''}.", v)
        else:
            add(S, "Strict-Transport-Security", "warn", 16, 20,
                "Long max-age, but subdomains are not covered.", v,
                "Add includeSubDomains once every subdomain serves HTTPS.")

    # --- CSP
    v = g("content-security-policy")
    ro = g("content-security-policy-report-only")
    frame_ancestors = bool(v and re.search(r"frame-ancestors", v, re.I))
    if not v:
        add(S, "Content-Security-Policy", "fail", 0, 25,
            "Only a Report-Only policy is set, so nothing is enforced." if ro else
            "No policy limits where scripts, styles and frames can load from, so injected scripts run freely.",
            ro,
            "Content-Security-Policy: default-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'")
    else:
        d: dict[str, str] = {}
        for part in v.split(";"):
            bits = part.strip().split()
            if bits:
                d[bits[0].lower()] = " ".join(bits[1:])
        scr = d.get("script-src", d.get("default-src", ""))
        issues, pts = [], 25
        if "default-src" not in d:
            issues.append("no default-src fallback")
            pts -= 5
        if "'unsafe-inline'" in scr and not re.search(r"'nonce-|'sha(256|384|512)-|'strict-dynamic'", scr):
            issues.append("scripts allow 'unsafe-inline'")
            pts -= 8
        if "'unsafe-eval'" in scr:
            issues.append("scripts allow 'unsafe-eval'")
            pts -= 5
        if re.search(r"(^|\s)(\*|https?:|data:)(\s|$)", scr):
            issues.append("scripts load from any host")
            pts -= 8
        if "object-src" not in d and "'none'" not in d.get("default-src", ""):
            issues.append("object-src not set to 'none'")
            pts -= 2
        if "base-uri" not in d:
            issues.append("base-uri not set")
            pts -= 1
        pts = max(5, pts)
        if issues:
            add(S, "Content-Security-Policy", "warn", pts, 25,
                "Policy is present but " + "; ".join(issues) + ".", v,
                "Move inline scripts to files or nonces, and drop 'unsafe-inline', 'unsafe-eval' and wildcard sources.")
        else:
            add(S, "Content-Security-Policy", "pass", pts, 25,
                "Policy restricts script sources without unsafe keywords.", v)

    # --- Framing
    v = g("x-frame-options")
    if frame_ancestors:
        add(S, "Clickjacking protection", "pass", 10, 10, "CSP frame-ancestors controls who can frame the page.", v)
    elif v and re.fullmatch(r"\s*(deny|sameorigin)\s*", v, re.I):
        add(S, "X-Frame-Options", "pass", 10, 10, f"Framing limited ({v.strip().upper()}).", v)
    else:
        add(S, "X-Frame-Options", "fail", 0, 10,
            f'Value "{v}" is not valid; browsers ignore it.' if v else
            "Any site can load this page in a frame and trick users into clicking (clickjacking).",
            v, "X-Frame-Options: DENY   (or CSP frame-ancestors 'none')")

    # --- nosniff
    v = g("x-content-type-options")
    if v and "nosniff" in v.lower():
        add(S, "X-Content-Type-Options", "pass", 10, 10, "MIME sniffing is off.", v)
    else:
        add(S, "X-Content-Type-Options", "fail", 0, 10,
            "Browsers may guess content types and run an uploaded file as script.", v,
            "X-Content-Type-Options: nosniff")

    # --- Referrer-Policy
    v = g("referrer-policy")
    strict = {"no-referrer", "same-origin", "strict-origin", "strict-origin-when-cross-origin"}
    okish = {"no-referrer-when-downgrade", "origin", "origin-when-cross-origin"}
    if not v:
        add(S, "Referrer-Policy", "fail", 0, 10,
            "Full URLs, including paths and query strings, may leak to other sites. Modern browsers default to "
            "strict-origin-when-cross-origin, but setting it is explicit.",
            fix="Referrer-Policy: strict-origin-when-cross-origin")
    else:
        last = v.split(",")[-1].strip().lower()
        if last in strict:
            add(S, "Referrer-Policy", "pass", 10, 10, f"Set to {last}.", v)
        else:
            add(S, "Referrer-Policy", "warn", 5 if last in okish else 2, 10,
                "unsafe-url sends the full URL everywhere, even over HTTP." if last == "unsafe-url"
                else f"{last} still shares more than needed.",
                v, "Referrer-Policy: strict-origin-when-cross-origin")

    # --- Permissions-Policy
    v = g("permissions-policy")
    if v:
        add(S, "Permissions-Policy", "pass", 10, 10, "Browser features are restricted.", v)
    else:
        fp = g("feature-policy")
        add(S, "Permissions-Policy", "fail", 0, 10,
            "Only the old Feature-Policy is set; browsers have moved to Permissions-Policy." if fp else
            "Embedded content can request camera, mic, location and other features.",
            fp, "Permissions-Policy: camera=(), microphone=(), geolocation=()")

    # --- COOP / CORP
    v = g("cross-origin-opener-policy")
    if v and "same-origin" in v.lower():
        add(S, "Cross-Origin-Opener-Policy", "pass", 5, 5, "Page is isolated from windows it opens or that open it.", v)
    else:
        add(S, "Cross-Origin-Opener-Policy", "warn" if v else "fail", 2 if v else 0, 5,
            f"Set to {v}, which leaves some cross-window access." if v else
            "Other sites that open this page can keep a handle to it (cross-window attacks).",
            v, "Cross-Origin-Opener-Policy: same-origin")
    v = g("cross-origin-resource-policy")
    if v:
        add(S, "Cross-Origin-Resource-Policy", "pass", 0, 0, f"Set to {v}.", v)
    else:
        add(S, "Cross-Origin-Resource-Policy", "info", 0, 0,
            "Not set. Optional, but same-origin stops other sites embedding your resources.",
            fix="Cross-Origin-Resource-Policy: same-origin")

    # --- Information leaks
    LK, leak_pen = "Information leaks", 0
    v = g("server")
    if v and re.search(r"\d", v):
        add(LK, "Server", "warn", 0, 0,
            "Reveals software and version, which helps attackers match known exploits.", v,
            "Hide the version (nginx: server_tokens off; Apache: ServerTokens Prod).")
        leak_pen += 3
    elif v:
        add(LK, "Server", "pass", 0, 0, "Names the server but no version.", v)
    pretty = {"x-powered-by": "X-Powered-By", "x-aspnet-version": "X-AspNet-Version",
              "x-aspnetmvc-version": "X-AspNetMvc-Version", "x-generator": "X-Generator",
              "x-runtime": "X-Runtime", "x-version": "X-Version"}
    for k, name in pretty.items():
        v = g(k)
        if v:
            add(LK, name, "warn", 0, 0, "Advertises the framework behind the site.", v, f"Remove the {name} header.")
            leak_pen += 3

    # --- Outdated headers
    DP = "Outdated headers"
    v = g("x-xss-protection")
    if v and v.strip() != "0":
        add(DP, "X-XSS-Protection", "info", 0, 0,
            "Modern browsers ignore it, and old ones could be abused through the filter. "
            "Set it to 0 or remove it and rely on CSP.", v, "X-XSS-Protection: 0")
    deprecated = {"expect-ct": "Expect-CT", "public-key-pins": "Public-Key-Pins", "feature-policy": "Feature-Policy"}
    for k, name in deprecated.items():
        if g(k):
            add(DP, name, "info", 0, 0, "Deprecated; browsers no longer use it and it can be removed.", g(k))

    # --- Cookies and CORS
    CK, ck_pen = "Cookies and CORS", 0.0
    for c in h.get("set-cookie", []):
        name = c.split("=")[0].strip()
        miss = []
        if not re.search(r";\s*secure", c, re.I):
            miss.append("Secure")
        if not re.search(r";\s*httponly", c, re.I):
            miss.append("HttpOnly")
        if not re.search(r";\s*samesite", c, re.I):
            miss.append("SameSite")
        if miss:
            add(CK, f'Cookie "{name}"', "warn", 0, 0,
                f"Missing {', '.join(miss)}. Without these, the cookie can be sent over HTTP, "
                "read by scripts or sent on cross-site requests.",
                c, f"Set-Cookie: {name}=...; Path=/; Secure; HttpOnly; SameSite=Lax")
            ck_pen += min(4, len(miss) * 1.5)
        else:
            add(CK, f'Cookie "{name}"', "pass", 0, 0, "Secure, HttpOnly and SameSite are set.", c)
    v = g("access-control-allow-origin")
    if v and v.strip() == "*":
        creds = "true" in (g("access-control-allow-credentials") or "").lower()
        add(CK, "Access-Control-Allow-Origin", "fail" if creds else "info", 0, 0,
            "A wildcard origin with credentials is a misconfiguration; browsers reject it, "
            "but it signals loose CORS handling." if creds else
            "Any site can read this response. Fine for public APIs and assets; risky for pages with user data.",
            v, "Allow only specific trusted origins." if creds else None)
        if creds:
            ck_pen += 5

    return f, min(10, leak_pen), min(10, ck_pen)


def grade_of(score: int) -> str:
    return ("A+" if score >= 95 else "A" if score >= 85 else "B" if score >= 70
            else "C" if score >= 55 else "D" if score >= 40 else "F")


def scan_headers(h: Headers, target: str, status: str | None, redirects: int) -> ScanResult:
    findings, leak_pen, ck_pen = analyze(h)
    max_pts = sum(x.max_points for x in findings)
    got = sum(x.points for x in findings)
    score = max(0, round(got / max_pts * 100 - leak_pen - ck_pen))
    return ScanResult(target, status, redirects, score, grade_of(score), findings, len(h))
