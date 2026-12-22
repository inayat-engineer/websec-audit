"""Runs every check against one URL and scores the result."""

from __future__ import annotations

import ssl
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import datetime, timezone
from urllib.parse import urlsplit, urlunsplit

from . import __version__
from .checks import content, exposure, headers, transport
from .models import SEVERITY_RANK, CheckResult, Finding, Passed
from .net import BlockedTarget, Client, FetchError

PENALTY = {"critical": 40, "high": 20, "medium": 8, "low": 3, "info": 0}


def normalize_url(raw: str) -> str:
    raw = raw.strip()
    if not raw:
        raise ValueError("empty URL")
    if "://" not in raw:
        raw = "https://" + raw
    parts = urlsplit(raw)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise ValueError(f"not a valid http(s) URL: {raw}")
    try:
        parts.port
    except ValueError as exc:
        raise ValueError(f"invalid port in {raw}") from exc
    if parts.username or parts.password:
        raise ValueError("URLs with credentials are not accepted")
    return urlunsplit((parts.scheme, parts.netloc.lower(), parts.path or "/", parts.query, ""))


def score(findings: list[Finding]) -> tuple[int, str]:
    s = 100
    for f in findings:
        s -= PENALTY[f.severity]
    s = max(0, s)
    if any(f.severity == "critical" for f in findings):
        s = min(s, 30)
    grade = "A" if s >= 90 else "B" if s >= 75 else "C" if s >= 60 else "D" if s >= 40 else "F"
    if grade == "A" and all(f.severity == "info" for f in findings):
        grade = "A+"
    return s, grade


@dataclass
class Report:
    target: str
    final_url: str
    started: str
    duration_s: float
    score: int
    grade: str
    findings: list[Finding]
    passed: list[Passed]
    tech: dict[str, str]
    errors: list[str] = field(default_factory=list)
    requests: int = 0
    tool_version: str = __version__

    def counts(self) -> dict[str, int]:
        c = {s: 0 for s in SEVERITY_RANK}
        for f in self.findings:
            c[f.severity] += 1
        return c

    def to_dict(self) -> dict:
        return {
            "target": self.target, "final_url": self.final_url, "started": self.started,
            "duration_s": self.duration_s, "score": self.score, "grade": self.grade,
            "counts": self.counts(), "findings": [f.to_dict() for f in self.findings],
            "passed": [p.to_dict() for p in self.passed], "tech": self.tech,
            "errors": self.errors, "requests": self.requests, "tool_version": self.tool_version,
        }


def scan(url: str, allow_private: bool = False, timeout: float = 8.0) -> Report:
    target = normalize_url(url)
    started = datetime.now(timezone.utc)
    t0 = time.monotonic()
    client = Client(allow_private=allow_private, timeout=timeout)
    total = CheckResult()

    try:
        main = client.request(target, max_bytes=1024 * 1024)
    except ssl.SSLCertVerificationError as exc:
        # Report the bad certificate, then continue without verification so
        # the rest of the site can still be assessed.
        total.add(Finding(
            id="tls-cert-invalid", title="TLS certificate is not trusted", severity="high",
            category=transport.CAT,
            description="Browsers show a full-page security warning for this site.",
            recommendation="Install a valid certificate from a trusted CA (Let's Encrypt is free).",
            evidence=f"Certificate verification failed: {exc.verify_message or exc}",
        ))
        client = Client(allow_private=allow_private, timeout=timeout, verify_tls=False)
        main = client.request(target, max_bytes=1024 * 1024)
    page = content.parse(main)

    jobs = [
        lambda: transport.check_tls(client, main.url),
        lambda: exposure.check_exposed_files(client, main.url),
        lambda: exposure.check_meta_files(client, main.url),
        lambda: headers.check_cors(client, main.url),
        lambda: content.check_js_libraries(client, main, page),
        lambda: content.check_wordpress(client, main, page),
    ]
    local = [
        transport.check_hsts(main),
        headers.check_security_headers(main, page.meta_csp, page.meta_referrer),
        headers.check_info_disclosure(main),
        headers.check_cookies(main),
        content.check_page_content(main, page),
    ]
    if main.url.startswith("https://"):
        jobs.append(lambda: transport.check_https_redirect(client, main.url))
    with ThreadPoolExecutor(max_workers=4) as pool:
        futures = [pool.submit(j) for j in jobs]
        for res in local:
            total.merge(res)
        for fut in futures:
            try:
                total.merge(fut.result())
            except (FetchError, BlockedTarget, OSError) as exc:
                total.errors.append(str(exc))

    # One finding per id (the main-request TLS error and check_tls can overlap).
    seen: set[str] = set()
    findings = []
    for f in sorted(total.findings, key=lambda f: (SEVERITY_RANK[f.severity], f.category, f.title)):
        if f.id not in seen:
            seen.add(f.id)
            findings.append(f)
    passed = [p for p in total.passed if p.id not in seen]
    s, grade = score(findings)
    return Report(
        target=target, final_url=main.url, started=started.isoformat(timespec="seconds"),
        duration_s=round(time.monotonic() - t0, 1), score=s, grade=grade,
        findings=findings, passed=passed, tech=total.tech, errors=total.errors,
        requests=client.requests_made,
    )
