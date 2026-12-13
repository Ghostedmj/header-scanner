"""Build the browser demo (docs/demo/index.html) from the package source.

The demo runs the real header_scanner package with Pyodide, so the page embeds
src/header_scanner/*.py and the sample header files. Re-run this after changing
the package:

    python scripts/build_demo.py
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PYODIDE_URL = "https://cdn.jsdelivr.net/pyodide/v0.27.2/full/"


def build(pyodide_url: str = PYODIDE_URL, out: Path = ROOT / "docs" / "demo" / "index.html") -> Path:
    page = (ROOT / "scripts" / "demo_template.html").read_text(encoding="utf-8")
    pkg = ROOT / "src" / "header_scanner"
    files = {"INIT": "__init__.py", "CORE": "core.py", "CLI": "cli.py"}
    sources = {key: (pkg / name).read_text(encoding="utf-8") for key, name in files.items()}
    for name, code in sources.items():
        if "</script" in code.lower():
            sys.exit(f"{name} source contains '</script', which would break the page")
        page = page.replace("{{" + name + "}}", code)
    samples = {
        "Hardened site": (ROOT / "examples" / "hardened.txt").read_text(encoding="utf-8"),
        "Typical site": (ROOT / "examples" / "typical.txt").read_text(encoding="utf-8"),
        "Bare server": (ROOT / "examples" / "bare.txt").read_text(encoding="utf-8"),
    }
    page = page.replace("{{SAMPLES_JSON}}", json.dumps(samples).replace("</", "<\\/"))
    page = page.replace("{{PYODIDE_URL}}", pyodide_url)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(page, encoding="utf-8")
    return out


if __name__ == "__main__":
    url = sys.argv[1] if len(sys.argv) > 1 else PYODIDE_URL
    print(f"Wrote {build(url).relative_to(ROOT)}")
