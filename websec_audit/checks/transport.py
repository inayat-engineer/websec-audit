"""HTTPS, certificate and HSTS checks."""

from __future__ import annotations

import ssl
from datetime import datetime, timezone
from urllib.parse import urlsplit, urlunsplit

from .. import fixes
from ..models import CheckResult, Finding
from ..net import Client, FetchError, Response, tls_probe

CAT = "Transport security"


def check_https_redirect(client: Client, url: str) -> CheckResult:
    r = CheckResult()
    parts = urlsplit(url)
    http_url = urlunsplit(("http", parts.netloc, parts.path or "/", "", ""))
    try:
        resp = client.request(http_url, follow=True)
    except FetchError:
        r.ok("https-redirect", "Plain HTTP is not served", CAT)
        return r
    except ssl.SSLError:
        r.ok("https-redirect", "HTTP redirects to HTTPS", CAT)
        return r
    if resp.url.startswith("https://"):
        r.ok("https-redirect", "HTTP redirects to HTTPS", CAT)
    else:
        r.add(Finding(
            id="https-redirect",
            title="Site is reachable over plain HTTP without redirect",
            severity="medium", category=CAT,
            description="Visitors who type the address without https:// get an unencrypted page. "
                        "Anyone on the same Wi-Fi or network path can read or change it, "
                        "including login forms and injected scripts.",
            recommendation="Redirect every HTTP request to HTTPS with a permanent (301) redirect, "
                           "then add HSTS so browsers stop trying HTTP.",
            evidence=f"GET {http_url} → {resp.status} (no redirect to https)",
            fixes=fixes.HTTPS_REDIRECT,
            references=["https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html"],
        ))
    return r


def _cert_expiry(cert: dict) -> datetime | None:
    raw = cert.get("notAfter")
    if not raw:
        return None
    return datetime.fromtimestamp(ssl.cert_time_to_seconds(raw), tz=timezone.utc)


def _cert_name(cert: dict, field: str) -> str:
    for rdn in cert.get(field, ()):
        for k, v in rdn:
            if k in ("organizationName", "commonName"):
                return v
    return "unknown"


def check_tls(client: Client, url: str, now: datetime | None = None) -> CheckResult:
    r = CheckResult()
    parts = urlsplit(url)
    if parts.scheme != "https":
        r.add(Finding(
            id="no-https", title="Site does not use HTTPS", severity="high", category=CAT,
            description="The scanned address uses plain HTTP. Everything, including passwords and "
                        "session cookies, travels unencrypted.",
            recommendation="Install a free certificate (Let's Encrypt, or your host's one-click SSL) "
                           "and serve the site only over HTTPS.",
            evidence=f"Target URL: {url}", fixes=fixes.HTTPS_REDIRECT,
        ))
        return r
    host, port = parts.hostname or "", parts.port or 443
    try:
        info = tls_probe(host, port, allow_private=client.allow_private, timeout=client.timeout)
    except FetchError as exc:
        r.errors.append(str(exc))
        return r

    if info.version:
        r.tech["TLS"] = f"{info.version} ({info.cipher})" if info.cipher else info.version

    if info.verify_error:
        r.add(Finding(
            id="tls-cert-invalid", title="TLS certificate is not trusted", severity="high", category=CAT,
            description="Browsers show a full-page security warning. Visitors either leave, or learn to "
                        "click through warnings, which is exactly what an attacker intercepting the "
                        "connection needs.",
            recommendation="Replace the certificate with one from a trusted CA that matches the domain "
                           "and includes the full chain (Let's Encrypt is free).",
            evidence=f"Certificate verification failed: {info.verify_error}",
        ))
    elif info.cert:
        expiry = _cert_expiry(info.cert)
        issuer = _cert_name(info.cert, "issuer")
        r.tech["Certificate issuer"] = issuer
        if expiry:
            days = ((expiry - (now or datetime.now(timezone.utc))).total_seconds()) / 86400
            r.tech["Certificate expires"] = expiry.strftime("%Y-%m-%d")
            if days < 14:
                r.add(Finding(
                    id="tls-cert-expiring", title=f"TLS certificate expires in {int(days)} days",
                    severity="medium", category=CAT,
                    description="When the certificate expires every visitor gets a browser error and "
                                "the site is effectively down.",
                    recommendation="Renew now and turn on automatic renewal (certbot renew timer, or "
                                   "your host's auto-SSL).",
                    evidence=f"notAfter = {info.cert.get('notAfter')} (issuer: {issuer})",
                ))
            else:
                r.ok("tls-cert", f"Trusted certificate, valid for {int(days)} more days", CAT)

    if info.version in ("TLSv1", "TLSv1.1"):
        r.add(Finding(
            id="tls-old-version", title=f"Server negotiates outdated {info.version}",
            severity="high", category=CAT,
            description="TLS 1.0 and 1.1 are deprecated (RFC 8996) and fail PCI-DSS.",
            recommendation="Allow only TLS 1.2 and TLS 1.3.",
            evidence=f"Negotiated protocol: {info.version}",
            fixes={"Nginx": "ssl_protocols TLSv1.2 TLSv1.3;",
                   "Apache": "SSLProtocol -all +TLSv1.2 +TLSv1.3"},
        ))
    elif info.legacy_protocols:
        r.add(Finding(
            id="tls-legacy-enabled",
            title="Deprecated TLS versions still accepted (" + ", ".join(info.legacy_protocols) + ")",
            severity="medium", category=CAT,
            description="Modern browsers will not use them, but leaving them on allows downgrade-style "
                        "attacks from old clients and fails compliance scans (PCI-DSS, RFC 8996).",
            recommendation="Disable TLS 1.0 and 1.1; allow only TLS 1.2 and 1.3.",
            evidence="Handshake succeeded with: " + ", ".join(info.legacy_protocols),
            fixes={"Nginx": "ssl_protocols TLSv1.2 TLSv1.3;",
                   "Apache": "SSLProtocol -all +TLSv1.2 +TLSv1.3",
                   "Cloudflare": "SSL/TLS → Edge Certificates → Minimum TLS Version: 1.2"},
        ))
    elif info.version:
        r.ok("tls-version", f"Modern TLS only ({info.version})", CAT)
    return r


def check_hsts(resp: Response) -> CheckResult:
    r = CheckResult()
    if not resp.url.startswith("https://"):
        return r
    value = resp.header("strict-transport-security")
    if not value:
        r.add(Finding(
            id="hsts-missing", title="HSTS header missing", severity="medium", category=CAT,
            description="Without Strict-Transport-Security, a visitor's first request can still go "
                        "over HTTP and be intercepted (SSL stripping) before the redirect happens.",
            recommendation="Send HSTS with at least a 6-month max-age once the whole site works on HTTPS.",
            evidence="No Strict-Transport-Security header in the HTTPS response.",
            fixes=fixes.header_fix("Strict-Transport-Security", "max-age=31536000; includeSubDomains"),
            references=["https://developer.mozilla.org/docs/Web/HTTP/Headers/Strict-Transport-Security"],
        ))
        return r
    max_age = 0
    for part in value.split(";"):
        part = part.strip().lower()
        if part.startswith("max-age="):
            try:
                max_age = int(part.split("=", 1)[1].strip('"'))
            except ValueError:
                pass
    if max_age < 15552000:
        r.add(Finding(
            id="hsts-short", title="HSTS max-age is shorter than 6 months", severity="low", category=CAT,
            description="A short max-age means browsers forget the HTTPS-only rule quickly.",
            recommendation="Use max-age=31536000 (one year).",
            evidence=f"Strict-Transport-Security: {value}",
            fixes=fixes.header_fix("Strict-Transport-Security", "max-age=31536000; includeSubDomains"),
        ))
    else:
        r.ok("hsts", "HSTS enabled with a long max-age", CAT)
    return r
