"""Files and folders that should never be public.

Each candidate path has a content validator, and every hit is compared to a
"soft 404" baseline (what the server returns for a random missing page), so a
site that answers 200 to everything does not produce false alarms.
"""

from __future__ import annotations

import re
import secrets
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from typing import Callable
from urllib.parse import urljoin

from .. import fixes
from ..models import CheckResult, Finding
from ..net import Client, FetchError, Response

CAT = "Exposed files"


@dataclass
class Probe:
    path: str
    title: str
    severity: str
    impact: str
    match: Callable[[Response], bool]


def _text(r: Response) -> str:
    return r.body[:65536].decode("utf-8", errors="replace")


def _env_like(r: Response) -> bool:
    lines = [ln for ln in _text(r).splitlines() if ln.strip() and not ln.startswith("#")]
    hits = sum(1 for ln in lines[:50] if re.match(r"^[A-Z][A-Z0-9_]{1,60}=", ln))
    return hits >= 2 and "<html" not in _text(r).lower()


PROBES: list[Probe] = [
    Probe("/.git/HEAD", "Git repository is publicly downloadable", "critical",
          "The whole source code and its history can be downloaded with free tools (git-dumper), "
          "often including passwords, API keys and database credentials committed in the past.",
          lambda r: _text(r).startswith("ref: refs/") or bool(re.fullmatch(r"[0-9a-f]{40}\s*", _text(r)))),
    Probe("/.git/config", "Git configuration file exposed", "critical",
          "Confirms an exposed repository and may reveal remote URLs with embedded tokens.",
          lambda r: "[core]" in _text(r)),
    Probe("/.env", "Environment file (.env) exposed", "critical",
          ".env files hold database passwords, API keys and app secrets. Anyone can read them.",
          _env_like),
    Probe("/.env.production", "Production environment file exposed", "critical",
          "Production secrets are readable by anyone.", _env_like),
    Probe("/wp-config.php.bak", "WordPress config backup exposed", "critical",
          "Contains the database name, user and password in plain text.",
          lambda r: "DB_PASSWORD" in _text(r)),
    Probe("/wp-config.php~", "WordPress config editor backup exposed", "critical",
          "Contains the database name, user and password in plain text.",
          lambda r: "DB_PASSWORD" in _text(r)),
    Probe("/.htpasswd", "Password file (.htpasswd) exposed", "high",
          "Password hashes can be downloaded and cracked offline.",
          lambda r: bool(re.match(r"^[\w.-]+:(\$apr1\$|\$2[aby]\$|\{SHA\}|[./0-9A-Za-z]{13}$)", _text(r)))),
    Probe("/backup.sql", "Database dump exposed", "critical",
          "A database dump can contain every user, email and password hash.",
          lambda r: bool(re.search(r"CREATE TABLE|INSERT INTO|-- MySQL dump|PostgreSQL database dump", _text(r)))),
    Probe("/dump.sql", "Database dump exposed", "critical",
          "A database dump can contain every user, email and password hash.",
          lambda r: bool(re.search(r"CREATE TABLE|INSERT INTO|-- MySQL dump|PostgreSQL database dump", _text(r)))),
    Probe("/backup.zip", "Site backup archive exposed", "high",
          "Backups usually contain the full source code and configuration files.",
          lambda r: r.body[:4] == b"PK\x03\x04"),
    Probe("/.DS_Store", "macOS .DS_Store file exposed", "low",
          "Lists file and folder names in that directory, revealing hidden files to attackers.",
          lambda r: r.body[4:8] == b"Bud1"),
    Probe("/phpinfo.php", "phpinfo() page exposed", "medium",
          "Shows PHP version, modules, server paths and environment variables.",
          lambda r: "phpinfo()" in _text(r) or "PHP Version" in _text(r) and "<title>PHP" in _text(r)),
    Probe("/info.php", "phpinfo() page exposed", "medium",
          "Shows PHP version, modules, server paths and environment variables.",
          lambda r: "phpinfo()" in _text(r) or ("PHP Version" in _text(r) and "<title>PHP" in _text(r))),
    Probe("/server-status", "Apache server-status page exposed", "medium",
          "Shows live requests, client IPs and internal URLs.",
          lambda r: "Apache Server Status" in _text(r)),
    Probe("/composer.json", "composer.json exposed", "info",
          "Reveals PHP dependencies and versions, useful for finding known vulnerabilities.",
          lambda r: '"require"' in _text(r) and _text(r).lstrip().startswith("{")),
    Probe("/package.json", "package.json exposed", "info",
          "Reveals JavaScript dependencies and versions, useful for finding known vulnerabilities.",
          lambda r: '"dependencies"' in _text(r) and _text(r).lstrip().startswith("{")),
]

LISTING_DIRS = ["/", "/uploads/", "/backup/", "/backups/", "/files/", "/ftp/", "/wp-content/uploads/"]
LISTING_RE = re.compile(r"<title>\s*Index of /|<h1>\s*Index of /|listing directory /|Directory listing for /", re.I)


def _baseline(client: Client, base: str) -> Response | None:
    try:
        return client.request(urljoin(base, f"/{secrets.token_hex(8)}-websec-audit.txt"),
                              max_bytes=65536, follow=True)
    except FetchError:
        return None


def _looks_like_baseline(resp: Response, base: Response | None) -> bool:
    if base is None or base.status != resp.status:
        return False
    a, b = len(resp.body), len(base.body)
    return abs(a - b) <= max(64, int(0.05 * max(a, b)))


def check_exposed_files(client: Client, url: str, workers: int = 6) -> CheckResult:
    r = CheckResult()
    base = _baseline(client, url)

    def run(probe: Probe):
        try:
            resp = client.request(urljoin(url, probe.path), max_bytes=65536, follow=False)
        except FetchError:
            return probe, None
        if resp.status != 200 or _looks_like_baseline(resp, base):
            return probe, None
        try:
            return probe, resp if probe.match(resp) else None
        except Exception:  # noqa: BLE001 - a bad validator must not kill the scan
            return probe, None

    with ThreadPoolExecutor(max_workers=workers) as pool:
        results = list(pool.map(run, PROBES))

    seen_titles = set()
    for probe, resp in results:
        if resp is None or probe.title in seen_titles:
            continue
        seen_titles.add(probe.title)
        preview = _text(resp)[:160].replace("\r", "")
        if probe.severity in ("critical", "high"):
            preview = re.sub(r"(=|: ?)(\S{4})\S+", r"\1\2…[redacted]", preview)
        r.add(Finding(
            id="exposed" + re.sub(r"[^a-z0-9]+", "-", probe.path.lower()).rstrip("-"),
            title=probe.title, severity=probe.severity, category=CAT,
            description=probe.impact,
            recommendation="Delete the file from the web root (and rotate any secret it contained), "
                           "then block dotfiles and backup extensions at the web server.",
            evidence=f"GET {probe.path} → 200, {len(resp.body)} bytes\n{preview}",
            fixes=fixes.BLOCK_SENSITIVE_FILES,
            references=["https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/02-Configuration_and_Deployment_Management_Testing/04-Review_Old_Backup_and_Unreferenced_Files_for_Sensitive_Information"],
        ))
    if not seen_titles:
        r.ok("exposed-files", f"No exposed secrets, backups or repos ({len(PROBES)} paths checked)", CAT)

    def listing(path: str):
        try:
            resp = client.request(urljoin(url, path), max_bytes=32768, follow=False)
        except FetchError:
            return path, None
        return path, resp if resp.status == 200 and LISTING_RE.search(_text(resp)) else None

    with ThreadPoolExecutor(max_workers=workers) as pool:
        listed = [(p, resp) for p, resp in pool.map(listing, LISTING_DIRS) if resp is not None]
    if listed:
        r.add(Finding(
            id="directory-listing", title="Directory listing is enabled", severity="medium", category=CAT,
            description="Anyone can browse folder contents and find files that were never linked: "
                        "backups, documents, internal exports.",
            recommendation="Turn off automatic directory indexes.",
            evidence="\n".join(f"GET {p} → 200, server-generated index page" for p, _ in listed),
            fixes=fixes.DIRECTORY_LISTING,
        ))
    else:
        r.ok("directory-listing", "Directory listing is off on common folders", CAT)
    return r


def check_meta_files(client: Client, url: str) -> CheckResult:
    """robots.txt hints and security.txt presence."""
    r = CheckResult()
    try:
        robots = client.request(urljoin(url, "/robots.txt"), max_bytes=32768)
    except FetchError:
        robots = None
    if robots and robots.status == 200 and "disallow" in robots.text.lower():
        interesting = [ln.split(":", 1)[1].strip() for ln in robots.text.splitlines()
                       if ln.lower().startswith("disallow:")
                       and re.search(r"admin|backup|private|secret|internal|config|ftp|old|test|dev|staging",
                                     ln, re.I)]
        if interesting:
            r.add(Finding(
                id="robots-sensitive", title="robots.txt points to sensitive-looking paths",
                severity="info", category="Information disclosure",
                description="robots.txt is public. Listing private paths there tells attackers where to "
                            "look; it does not hide or protect anything.",
                recommendation="Protect those paths with authentication instead of relying on robots.txt.",
                evidence="Disallow: " + "\nDisallow: ".join(interesting[:10]),
            ))
    try:
        sec = client.request(urljoin(url, "/.well-known/security.txt"), max_bytes=8192)
        has_sec = sec.status == 200 and "contact:" in sec.text.lower()
    except FetchError:
        has_sec = False
    if has_sec:
        r.ok("security-txt", "security.txt publishes a security contact", "Information disclosure")
    else:
        r.add(Finding(
            id="security-txt-missing", title="No security.txt contact", severity="info",
            category="Information disclosure",
            description="security.txt (RFC 9116) tells researchers how to report a vulnerability to you "
                        "instead of publishing it or selling it.",
            recommendation="Publish /.well-known/security.txt with a Contact and Expires line.",
            evidence="GET /.well-known/security.txt → not found",
            fixes={"File: /.well-known/security.txt": "Contact: mailto:security@example.com\n"
                                                      "Expires: 2027-12-31T23:59:59Z\nPreferred-Languages: en"},
            references=["https://securitytxt.org/"],
        ))
    return r
