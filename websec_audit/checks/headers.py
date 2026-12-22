"""Security headers, information disclosure, cookies and CORS."""

from __future__ import annotations

import re

from .. import fixes
from ..models import CheckResult, Finding
from ..net import Client, FetchError, Response

CAT_HDR = "Security headers"
CAT_INFO = "Information disclosure"
CAT_COOKIE = "Cookies & sessions"
CAT_CORS = "Cross-origin policy"

SESSIONISH = re.compile(r"sess|sid|auth|token|jwt|login|remember|connect\.|laravel|wordpress_logged", re.I)


def _csp_directives(csp: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for part in csp.split(";"):
        part = part.strip()
        if not part:
            continue
        name, _, value = part.partition(" ")
        out.setdefault(name.lower(), value.strip())
    return out


def check_security_headers(resp: Response, meta_csp: str | None = None,
                           meta_referrer: str | None = None) -> CheckResult:
    """`meta_*` come from the page's <meta> tags. Browsers enforce a CSP there too (static hosts such
    as GitHub Pages can't send headers), but ignore frame-ancestors in it."""
    r = CheckResult()

    header_csp = resp.header("content-security-policy")
    csp = header_csp or meta_csp
    if not csp:
        r.add(Finding(
            id="csp-missing", title="Content-Security-Policy header missing", severity="medium",
            category=CAT_HDR,
            description="A CSP is the main browser-side defence against cross-site scripting (XSS): "
                        "it decides which scripts may run. Without one, any injected script runs "
                        "with full access to the page and the visitor's session.",
            recommendation="Start with a report-only policy, watch what breaks, then enforce it. "
                           "Avoid 'unsafe-inline' for scripts; use nonces or hashes.",
            evidence="No Content-Security-Policy header or <meta> tag.",
            fixes=fixes.header_fix(
                "Content-Security-Policy",
                "default-src 'self'; img-src 'self' data: https:; object-src 'none'; "
                "base-uri 'self'; frame-ancestors 'self'"),
            references=["https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html"],
        ))
    else:
        d = _csp_directives(csp)
        script = d.get("script-src", d.get("default-src", ""))
        weak = []
        if "'unsafe-inline'" in script and "'nonce-" not in script and "'sha" not in script and "'strict-dynamic'" not in script:
            weak.append("'unsafe-inline' in script-src")
        if "'unsafe-eval'" in script:
            weak.append("'unsafe-eval' in script-src")
        if re.search(r"(^|\s)(\*|https?:|data:)(\s|$)", script):
            weak.append("wildcard/scheme source in script-src")
        if "script-src" not in d and "default-src" not in d:
            weak.append("no script-src or default-src")
        if weak:
            r.add(Finding(
                id="csp-weak", title="Content-Security-Policy is present but weak", severity="low",
                category=CAT_HDR,
                description="The policy exists but still lets injected scripts run, so it gives little "
                            "XSS protection.",
                recommendation="Remove the unsafe sources; move inline scripts to files or use nonces.",
                evidence="Problems: " + "; ".join(weak) + f"\nContent-Security-Policy: {csp[:300]}",
            ))
        else:
            r.ok("csp", "Content-Security-Policy restricts scripts" + ("" if header_csp else " (set in a <meta> tag)"), CAT_HDR)

    xfo = resp.header("x-frame-options")
    frame_anc = "frame-ancestors" in (header_csp or "").lower()
    if not xfo and not frame_anc:
        r.add(Finding(
            id="clickjacking", title="Page can be framed by any site (clickjacking)", severity="medium",
            category=CAT_HDR,
            description="Another site can load this page in an invisible frame and trick visitors "
                        "into clicking buttons on it (change settings, make purchases, like/follow).",
            recommendation="Send X-Frame-Options: SAMEORIGIN, or CSP frame-ancestors 'self'.",
            evidence="Neither X-Frame-Options nor CSP frame-ancestors is set.",
            fixes=fixes.header_fix("X-Frame-Options", "SAMEORIGIN"),
            references=["https://cheatsheetseries.owasp.org/cheatsheets/Clickjacking_Defense_Cheat_Sheet.html"],
        ))
    else:
        r.ok("clickjacking", "Framing is restricted (clickjacking protection)", CAT_HDR)

    if (resp.header("x-content-type-options") or "").lower().strip() != "nosniff":
        r.add(Finding(
            id="nosniff-missing", title="X-Content-Type-Options: nosniff missing", severity="low",
            category=CAT_HDR,
            description="Browsers may guess ('sniff') file types, so an uploaded file can be run as a "
                        "script or stylesheet.",
            recommendation="Send X-Content-Type-Options: nosniff on every response.",
            evidence=f"X-Content-Type-Options: {resp.header('x-content-type-options') or '(absent)'}",
            fixes=fixes.header_fix("X-Content-Type-Options", "nosniff"),
        ))
    else:
        r.ok("nosniff", "MIME sniffing disabled (nosniff)", CAT_HDR)

    if not (resp.header("referrer-policy") or meta_referrer):
        r.add(Finding(
            id="referrer-policy-missing", title="Referrer-Policy header missing", severity="low",
            category=CAT_HDR,
            description="Full page URLs, which can contain tokens, search terms or IDs, may be sent "
                        "to every third-party site the page links to or loads from.",
            recommendation="Send Referrer-Policy: strict-origin-when-cross-origin.",
            evidence="No Referrer-Policy header.",
            fixes=fixes.header_fix("Referrer-Policy", "strict-origin-when-cross-origin"),
        ))
    else:
        r.ok("referrer-policy", "Referrer-Policy is set", CAT_HDR)

    if not resp.header("permissions-policy"):
        r.add(Finding(
            id="permissions-policy-missing", title="Permissions-Policy header missing", severity="info",
            category=CAT_HDR,
            description="Permissions-Policy turns off browser features (camera, microphone, "
                        "geolocation) the site does not use, limiting what injected or third-party "
                        "code can ask for.",
            recommendation="Send a Permissions-Policy that disables unused features.",
            evidence="No Permissions-Policy header.",
            fixes=fixes.header_fix("Permissions-Policy", "camera=(), microphone=(), geolocation=()"),
        ))
    else:
        r.ok("permissions-policy", "Permissions-Policy is set", CAT_HDR)
    return r


def check_info_disclosure(resp: Response) -> CheckResult:
    r = CheckResult()
    leaks = []
    server = resp.header("server")
    if server:
        r.tech["Server"] = server
        if re.search(r"\d", server):
            leaks.append(("Server", server))
    for name in ("x-powered-by", "x-aspnet-version", "x-aspnetmvc-version", "x-generator"):
        value = resp.header(name)
        if value:
            r.tech[name.title()] = value
            leaks.append((name.title(), value))
    if leaks:
        first = leaks[0][0]
        r.add(Finding(
            id="version-disclosure", title="Server software and versions are disclosed",
            severity="low", category=CAT_INFO,
            description="Version numbers let an attacker look up known vulnerabilities for that exact "
                        "release without any probing. Hiding them is not a fix for outdated software, "
                        "but it removes free reconnaissance.",
            recommendation="Hide version banners, and keep the software itself updated.",
            evidence="\n".join(f"{k}: {v}" for k, v in leaks),
            fixes=fixes.remove_header_fix(first),
        ))
    else:
        r.ok("version-disclosure", "No software versions in response headers", CAT_INFO)
    return r


def check_cookies(resp: Response) -> CheckResult:
    r = CheckResult()
    raw = resp.header_all("set-cookie")
    if not raw:
        return r
    https = resp.url.startswith("https://")
    problems: list[str] = []
    worst = "low"
    for line in raw:
        name = line.split("=", 1)[0].strip()
        attrs = [a.strip().lower() for a in line.split(";")[1:]]
        flags = {a.split("=", 1)[0] for a in attrs}
        session = bool(SESSIONISH.search(name))
        missing = []
        if https and "secure" not in flags:
            missing.append("Secure")
        if "httponly" not in flags and session:
            missing.append("HttpOnly")
        if "samesite" not in flags:
            missing.append("SameSite")
        if missing:
            problems.append(f"{name}: missing {', '.join(missing)}" + (" (looks like a session cookie)" if session else ""))
            if session and ("Secure" in missing or "HttpOnly" in missing):
                worst = "medium"
    if problems:
        r.add(Finding(
            id="cookie-flags", title="Cookies are missing security flags", severity=worst,
            category=CAT_COOKIE,
            description="Secure keeps a cookie off plain HTTP; HttpOnly stops JavaScript (and so XSS) "
                        "from reading it; SameSite limits cross-site request forgery. A session cookie "
                        "without them is easier to steal or misuse.",
            recommendation="Set Secure, HttpOnly and SameSite=Lax (or Strict) on session cookies.",
            evidence="\n".join(problems[:8]),
            fixes=fixes.COOKIE_FLAGS,
            references=["https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html"],
        ))
    else:
        r.ok("cookie-flags", "Cookies set with Secure/HttpOnly/SameSite", CAT_COOKIE)
    return r


EVIL_ORIGIN = "https://websec-audit-cors-test.example"


def check_cors(client: Client, url: str) -> CheckResult:
    r = CheckResult()
    try:
        resp = client.request(url, headers={"Origin": EVIL_ORIGIN}, max_bytes=4096)
    except FetchError as exc:
        r.errors.append(str(exc))
        return r
    acao = (resp.header("access-control-allow-origin") or "").strip()
    creds = (resp.header("access-control-allow-credentials") or "").strip().lower() == "true"
    if acao == EVIL_ORIGIN or (acao == "null" and creds):
        r.add(Finding(
            id="cors-reflect",
            title="CORS trusts any origin" + (" with credentials" if creds else ""),
            severity="high" if creds else "medium", category=CAT_CORS,
            description="The server copies whatever Origin it receives into "
                        "Access-Control-Allow-Origin. " + (
                            "Because credentials are allowed too, any website a logged-in user visits "
                            "can read their private data from this site." if creds else
                            "Any website can read responses from this site in the visitor's browser."),
            recommendation="Allow only a fixed list of your own origins; never reflect the Origin header.",
            evidence=f"Request Origin: {EVIL_ORIGIN}\nAccess-Control-Allow-Origin: {acao}\n"
                     f"Access-Control-Allow-Credentials: {resp.header('access-control-allow-credentials') or '(absent)'}",
            fixes=fixes.CORS,
            references=["https://portswigger.net/web-security/cors"],
        ))
    elif acao == "*":
        r.add(Finding(
            id="cors-wildcard", title="CORS allows every origin (*)", severity="info", category=CAT_CORS,
            description="Fine for truly public content and APIs. A problem only if any response "
                        "contains data that depends on the visitor's network or identity.",
            recommendation="Confirm nothing private is served from this origin, or restrict it.",
            evidence="Access-Control-Allow-Origin: *",
        ))
    else:
        r.ok("cors", "CORS does not trust arbitrary origins", CAT_CORS)
    return r
