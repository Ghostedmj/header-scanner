# Header Scanner

![CI](https://github.com/Ghostedmj/header-scanner/actions/workflows/ci.yml/badge.svg)
![Python](https://img.shields.io/badge/python-3.10%2B-blue)
![License](https://img.shields.io/badge/license-MIT-green)

A command-line tool that grades a website's HTTP security headers from **A+ to F** and explains how to fix each problem it finds.

I built this to learn how browser security headers actually protect users, and to practice building a complete, tested Python tool from scratch. It uses only the Python standard library, so there's nothing to install beyond Python itself.

**[Website](https://ghostedmj.github.io/header-scanner/)** · **[Try the live demo](https://ghostedmj.github.io/header-scanner/demo/)**: the real Python package running in your browser, nothing to install.

<p align="center">
  <img src="docs/screenshots/scan-hardened.png" alt="Header Scanner grading a well-configured site A+" width="800">
</p>

## Features

- **Fetches headers directly** from one or more URLs, following redirects and grading the final page
- **Reads raw headers** from a file or stdin, so it works with `curl -I` output or headers copied from browser DevTools
- **Checks 10+ security headers**, including HSTS, Content-Security-Policy, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy and the cross-origin policies
- **Looks inside the values**, not just whether a header exists (for example, a CSP with `'unsafe-inline'` or a 1-day HSTS max-age is marked weak)
- **Flags information leaks** like `Server: nginx/1.18.0` and `X-Powered-By: PHP/7.4.3`
- **Audits cookies** for missing `Secure`, `HttpOnly` and `SameSite` flags, and catches risky CORS settings
- **JSON output** for scripts and other tools
- **CI-friendly**: `--min-grade B` exits with code 1 if a site falls below the grade, so it can block a deploy

## Screenshots

**Scanning a site with common misconfigurations.** Each problem is explained and comes with the exact header to add:

<img src="docs/screenshots/scan-typical.png" alt="Scan of a misconfigured site graded F, with fixes listed under each finding" width="800">

**JSON output** for scripts, dashboards or other tools:

<img src="docs/screenshots/json-output.png" alt="JSON output of a scan" width="800">

**CI mode.** `--min-grade` returns a non-zero exit code when a site falls below the required grade, so it can fail a build:

<img src="docs/screenshots/min-grade.png" alt="Exit code 1 when a site is below the minimum grade" width="800">

**Test suite.** 24 tests cover parsing, scoring, every check and the CLI:

<img src="docs/screenshots/tests.png" alt="pytest run with 24 tests passing" width="800">

*Screenshots show real output from the sample files in [`examples/`](examples/).*

## Live demo

The [live demo](https://ghostedmj.github.io/header-scanner/demo/) runs this exact package in the browser using [Pyodide](https://pyodide.org) (CPython compiled to WebAssembly). Paste a site's headers or pick a sample, and it shows the same colored report, JSON output and `--min-grade` exit code as the terminal.

Browsers don't let a web page read another site's headers, so the demo works on pasted headers (for example from `curl -sIL https://yoursite.com`). The installed CLI fetches them for you.

The demo page is generated from the package source, so it never drifts from the real code:

```bash
python scripts/build_demo.py   # writes docs/demo/index.html
```

You can also open `docs/demo/index.html` directly in a browser.

## Installation

```bash
git clone https://github.com/Ghostedmj/header-scanner.git
cd header-scanner
pip install -e .
```

This adds a `header-scanner` command. You can also run it without installing: `python -m header_scanner` from inside `src/`.

## Usage

```bash
header-scanner https://yoursite.com                  # scan a site
header-scanner site-a.com site-b.com                 # scan several sites
header-scanner yoursite.com --json                   # JSON output
header-scanner yoursite.com --min-grade B            # exit 1 if below B
curl -sIL https://yoursite.com | header-scanner -    # scan piped headers
header-scanner --file examples/hardened.txt          # scan a saved file
```

| Option | Description |
| --- | --- |
| `--json` | Print results as JSON |
| `--file PATH` | Read raw headers from a file instead of fetching |
| `--min-grade G` | Exit with status 1 if any result is below grade G |
| `--timeout N` | Request timeout in seconds (default 10) |
| `--insecure` | Skip TLS certificate verification |
| `--no-color` | Disable colored output |

**Exit codes:** `0` success, `1` below `--min-grade`, `2` a site could not be reached.

## How scoring works

Each security header has a point value based on how much protection it adds:

| Header | Points | What it protects against |
| --- | ---: | --- |
| Content-Security-Policy | 25 | Cross-site scripting (XSS) and injected content |
| Strict-Transport-Security | 20 | HTTPS downgrade and man-in-the-middle attacks |
| X-Frame-Options / `frame-ancestors` | 10 | Clickjacking |
| X-Content-Type-Options | 10 | MIME-sniffing attacks |
| Referrer-Policy | 10 | Leaking URLs to other sites |
| Permissions-Policy | 10 | Unwanted access to camera, mic, location |
| Cross-Origin-Opener-Policy | 5 | Cross-window attacks |

A header that's present but misconfigured gets partial credit. The total is scaled to 100, then points are taken off for version leaks (up to 10) and insecure cookies or CORS (up to 10).

| Grade | A+ | A | B | C | D | F |
| --- | --- | --- | --- | --- | --- | --- |
| Score | 95+ | 85+ | 70+ | 55+ | 40+ | below 40 |

## Project structure

```
header-scanner/
├── src/header_scanner/
│   ├── core.py        # fetching, parsing, analysis and grading (no printing)
│   ├── cli.py         # argument parsing and terminal/JSON output
│   └── __main__.py    # enables `python -m header_scanner`
├── tests/
│   └── test_scanner.py
├── examples/          # sample header files used in tests and demos
├── scripts/           # build_demo.py and the demo page template
├── docs/index.html    # project website (download links, demo video)
├── docs/demo/         # the generated in-browser demo
├── docs/screenshots/  # images used in this README
└── .github/workflows/ci.yml
```

I kept the analysis logic in `core.py` separate from all of the printing in `cli.py`. That made the checks easy to unit test, and it means the same logic could power a web version later.

## Running the tests

```bash
pip install -e ".[dev]"
pytest -v
ruff check .
```

The test suite (24 tests) covers header parsing (redirect chains, repeated headers, Windows line endings), the grade boundaries, each individual check, and the CLI's exit codes and JSON output. GitHub Actions runs the tests and linter on Python 3.10, 3.12 and 3.13 on every push.

## What I learned

- **How the headers really work.** Writing the CSP check taught me that `'unsafe-inline'` is ignored when a nonce or hash is present, so a naive "does it contain unsafe-inline?" check gives false alarms.
- **Real-world HTTP is messy.** Some servers reject `HEAD` requests, error pages still carry headers worth grading, and `curl -IL` output contains several responses. The scanner falls back to `GET`, grades 4xx/5xx responses, and only grades the last response in a redirect chain.
- **Running Python in the browser.** Pyodide has no `ssl` module by default, so importing the package failed in the demo. Moving the networking imports inside `fetch()` fixed it, and a test now makes sure the package imports without `ssl`.
- **Designing for testability.** Separating pure logic from I/O made it possible to test every check without making a single network request.
- **Small details matter in CLI tools.** Piping the output into `head` crashed the program with a `BrokenPipeError` until I handled it, and long messages wrapped back to the left edge until I added indented wrapping with `textwrap`. I only spotted the second one while taking the screenshots for this README.

## Future improvements

- [ ] Check TLS certificate expiry and protocol version
- [x] Run in the browser (live demo with Pyodide)
- [ ] Export an HTML report
- [ ] Scan a list of URLs from a file with concurrent requests
- [ ] Publish to PyPI

## License

MIT. See [LICENSE](LICENSE).
