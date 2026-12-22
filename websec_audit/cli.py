"""Command line: websec-audit scan <url> [--html FILE] [--pdf FILE] [--json FILE]"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from . import __version__
from .models import SEVERITIES
from .net import BlockedTarget, FetchError
from .report import render
from .scanner import scan

COLORS = {"critical": "\033[1;41;97m", "high": "\033[1;31m", "medium": "\033[1;33m",
          "low": "\033[1;34m", "info": "\033[2m"}
RESET = "\033[0m"


def find_chrome() -> str | None:
    for name in ("google-chrome", "google-chrome-stable", "chromium", "chromium-browser", "chrome"):
        path = shutil.which(name)
        if path:
            return path
    return None


def html_to_pdf(html_path: Path, pdf_path: Path) -> None:
    chrome = find_chrome()
    if not chrome:
        raise SystemExit("--pdf needs Google Chrome or Chromium installed (or open the --html file and print).")
    with tempfile.TemporaryDirectory() as profile:
        subprocess.run(
            [chrome, "--headless=new", "--disable-gpu", "--no-sandbox", f"--user-data-dir={profile}",
             "--no-pdf-header-footer", f"--print-to-pdf={pdf_path}", html_path.resolve().as_uri()],
            check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=120)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="websec-audit", description="Passive website security audit with a client-ready report.")
    ap.add_argument("--version", action="version", version=f"websec-audit {__version__}")
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("scan", help="scan one URL")
    s.add_argument("url")
    s.add_argument("--html", type=Path, help="write the HTML report here")
    s.add_argument("--pdf", type=Path, help="write a PDF report here (needs Chrome/Chromium)")
    s.add_argument("--json", type=Path, help="write raw results as JSON")
    s.add_argument("--allow-private", action="store_true",
                   help="allow localhost/private IPs (for your own lab targets)")
    s.add_argument("--timeout", type=float, default=8.0)
    s.add_argument("--fail-on", choices=SEVERITIES, help="exit 1 if any finding is at least this severe (for CI)")
    args = ap.parse_args(argv)

    use_color = sys.stdout.isatty() and not os.environ.get("NO_COLOR")
    try:
        rep = scan(args.url, allow_private=args.allow_private, timeout=args.timeout)
    except (ValueError, BlockedTarget, FetchError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    print(f"\n  {rep.final_url}\n  Grade {rep.grade}  ·  score {rep.score}/100  ·  "
          f"{rep.requests} requests in {rep.duration_s}s\n")
    for f in rep.findings:
        tag = f"[{f.severity.upper():8}]"
        if use_color:
            tag = COLORS[f.severity] + tag + RESET
        print(f"  {tag} {f.title}")
    print(f"\n  {len(rep.passed)} checks passed.")
    for err in rep.errors:
        print(f"  ! {err}")

    if args.json:
        args.json.write_text(json.dumps(rep.to_dict(), indent=2))
        print(f"  JSON  → {args.json}")
    if args.html or args.pdf:
        doc = render(rep)
        html_path = args.html or Path(tempfile.mkstemp(suffix=".html")[1])
        html_path.write_text(doc, encoding="utf-8")
        if args.html:
            print(f"  HTML  → {args.html}")
        if args.pdf:
            html_to_pdf(html_path, args.pdf)
            print(f"  PDF   → {args.pdf}")
            if not args.html:
                html_path.unlink(missing_ok=True)
    print()
    if args.fail_on:
        limit = SEVERITIES.index(args.fail_on)
        if any(SEVERITIES.index(f.severity) <= limit for f in rep.findings):
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
