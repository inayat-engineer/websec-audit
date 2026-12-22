from __future__ import annotations

import pytest

from websec_audit import jsvulns
from websec_audit.checks import content, exposure, headers, transport
from websec_audit.models import Finding
from websec_audit.net import BlockedTarget, Client, Response, guard_host
from websec_audit.report import render
from websec_audit.scanner import normalize_url, scan, score


def resp(headers: dict[str, str] | list[tuple[str, str]], url="https://shop.example/", body=b"") -> Response:
    items = list(headers.items()) if isinstance(headers, dict) else headers
    return Response(url=url, status=200, headers=items, body=body)


def ids(result) -> set[str]:
    return {f.id for f in result.findings}


# --- headers -------------------------------------------------------------

def test_missing_headers_are_reported():
    r = headers.check_security_headers(resp({}))
    assert {"csp-missing", "clickjacking", "nosniff-missing", "referrer-policy-missing"} <= ids(r)


def test_good_headers_pass():
    r = headers.check_security_headers(resp({
        "Content-Security-Policy": "default-src 'self'; frame-ancestors 'self'",
        "X-Content-Type-Options": "nosniff",
        "Referrer-Policy": "no-referrer",
        "Permissions-Policy": "camera=()",
    }))
    assert r.findings == []
    assert {p.id for p in r.passed} >= {"csp", "clickjacking", "nosniff"}


def test_meta_csp_counts_but_cannot_stop_framing():
    page = content.parse(resp({}, body=b"""<head>
        <meta http-equiv="Content-Security-Policy" content="default-src 'self'; frame-ancestors 'none'">
        <meta name="referrer" content="no-referrer"></head>"""))
    r = headers.check_security_headers(resp({}), page.meta_csp, page.meta_referrer)
    assert not {"csp-missing", "csp-weak", "referrer-policy-missing"} & ids(r)
    assert "clickjacking" in ids(r)   # browsers ignore frame-ancestors in a <meta> policy


def test_weak_meta_csp_is_still_weak():
    r = headers.check_security_headers(resp({}), "script-src 'self' 'unsafe-inline'")
    assert "csp-weak" in ids(r)


def test_weak_csp_unsafe_inline():
    r = headers.check_security_headers(resp({"Content-Security-Policy": "script-src 'self' 'unsafe-inline'"}))
    assert "csp-weak" in ids(r)


def test_unsafe_inline_with_nonce_is_not_weak():
    r = headers.check_security_headers(resp({
        "Content-Security-Policy": "script-src 'self' 'nonce-abc' 'unsafe-inline'; frame-ancestors 'none'"}))
    assert "csp-weak" not in ids(r)


def test_version_disclosure():
    r = headers.check_info_disclosure(resp({"Server": "Apache/2.4.29 (Ubuntu)", "X-Powered-By": "PHP/7.2.24"}))
    f = r.findings[0]
    assert f.id == "version-disclosure" and "PHP/7.2.24" in f.evidence
    assert headers.check_info_disclosure(resp({"Server": "cloudflare"})).findings == []


def test_session_cookie_without_flags_is_medium():
    r = headers.check_cookies(resp([("Set-Cookie", "PHPSESSID=abc; path=/")]))
    assert r.findings[0].severity == "medium"
    ok = headers.check_cookies(resp([("Set-Cookie", "PHPSESSID=abc; Secure; HttpOnly; SameSite=Lax")]))
    assert ok.findings == []


def test_hsts():
    assert "hsts-missing" in ids(transport.check_hsts(resp({})))
    assert "hsts-short" in ids(transport.check_hsts(resp({"Strict-Transport-Security": "max-age=300"})))
    assert transport.check_hsts(resp({"Strict-Transport-Security": "max-age=31536000"})).findings == []


def test_cors_reflection_with_credentials(site):
    site.add("/", "<html></html>")
    site.reflect_origin = True
    r = headers.check_cors(Client(allow_private=True), site.base + "/")
    assert r.findings[0].id == "cors-reflect" and r.findings[0].severity == "high"


# --- exposed files -------------------------------------------------------

def test_exposed_git_and_env_found_and_secrets_redacted(site):
    site.add("/", "<html>home</html>")
    site.add("/.git/HEAD", "ref: refs/heads/main\n", Content_Type="text/plain")
    site.add("/.env", "APP_KEY=base64:supersecretvalue\nDB_PASSWORD=hunter2hunter2\n", Content_Type="text/plain")
    r = exposure.check_exposed_files(Client(allow_private=True), site.base + "/")
    found = ids(r)
    assert "exposed-git-head" in found and "exposed-env" in found
    env = next(f for f in r.findings if f.id == "exposed-env")
    assert env.severity == "critical"
    assert "hunter2hunter2" not in env.evidence and "supersecretvalue" not in env.evidence


def test_soft_404_does_not_cause_false_positives(site):
    # A site that answers 200 with the same page for every path.
    page = "<html><body>Welcome to our shop</body></html>"
    site.default = (200, {"Content-Type": "text/html"}, page.encode())
    r = exposure.check_exposed_files(Client(allow_private=True), site.base + "/")
    assert r.findings == []


def test_directory_listing(site):
    site.add("/", "<html>home</html>")
    site.add("/uploads/", "<html><head><title>Index of /uploads</title></head></html>")
    r = exposure.check_exposed_files(Client(allow_private=True), site.base + "/")
    assert "directory-listing" in ids(r)


# --- page content ------------------------------------------------------

def test_js_library_detected_from_url_and_banner(site):
    site.add("/js/app.js", "/*! jQuery v1.12.4 | (c) jQuery Foundation */\n!function(){}", Content_Type="application/javascript")
    html = '<html><script src="https://cdn.example/bootstrap/3.3.7/js/bootstrap.min.js"></script><script src="/js/app.js"></script></html>'
    site.add("/", html)
    client = Client(allow_private=True)
    main = client.request(site.base + "/")
    r = content.check_js_libraries(client, main, content.parse(main))
    assert {"vuln-lib-jquery", "vuln-lib-bootstrap"} <= ids(r)
    assert r.tech["jquery"] == "1.12.4"


def test_version_ranges():
    assert jsvulns.vulns_for("jquery", "3.7.1") == []
    assert len(jsvulns.vulns_for("jquery", "3.4.1")) == 1
    assert jsvulns.vulns_for("bootstrap", "4.3.1") == []
    assert jsvulns.vulns_for("bootstrap", "4.1.0")
    assert jsvulns.detect_from_url("https://code.jquery.com/jquery-3.3.1.min.js") == ("jquery", "3.3.1")
    assert jsvulns.detect_from_url("/wp-includes/js/jquery/jquery.min.js?ver=3.7.1") == ("jquery", "3.7.1")
    assert jsvulns.detect_from_url("/jquery-ui-1.12.1.min.js")[0] == "jquery-ui"


def test_mixed_content_and_insecure_form():
    html = (b'<html><script src="http://cdn.example/a.js"></script>'
            b'<form action="http://shop.example/login" method="post"><input type="password" name="p"></form></html>')
    r_ = resp({}, body=html)
    r = content.check_page_content(r_, content.parse(r_))
    assert {"mixed-content-active", "insecure-login-form"} <= ids(r)


def test_wordpress_user_enumeration(site):
    site.add("/", '<html><head><meta name="generator" content="WordPress 6.1.1"></head>'
                  '<link rel="stylesheet" href="/wp-content/themes/x/style.css"></html>')
    site.add("/wp-json/wp/v2/users", '[{"id":1,"slug":"admin"}]', Content_Type="application/json")
    site.add("/xmlrpc.php", "<?xml version=\"1.0\"?><methodResponse></methodResponse>", Content_Type="text/xml")
    client = Client(allow_private=True)
    main = client.request(site.base + "/")
    r = content.check_wordpress(client, main, content.parse(main))
    assert {"wp-version", "wp-user-enum", "wp-xmlrpc"} <= ids(r)


# --- safety --------------------------------------------------------------

@pytest.mark.parametrize("host", ["127.0.0.1", "10.0.0.5", "192.168.1.1", "169.254.169.254", "::1"])
def test_ssrf_guard_blocks_internal_addresses(host):
    with pytest.raises(BlockedTarget):
        guard_host(host, 80, allow_private=False)


def test_ssrf_guard_blocks_odd_ports():
    with pytest.raises(BlockedTarget):
        guard_host("example.com", 22, allow_private=False)


def test_scan_refuses_localhost_without_flag(site):
    site.add("/", "<html></html>")
    with pytest.raises(BlockedTarget):
        scan(site.base)


def test_redirect_to_internal_address_is_blocked(site, monkeypatch):
    """The guard runs on every redirect hop, so a public site cannot bounce
    the scanner to a cloud metadata address. The local test server stands in
    for the public site: only 127.0.0.1 is let through."""
    import websec_audit.net as net
    real_is_public = net._is_public

    def guard(host, port, allow_private):
        if host != "127.0.0.1" and not real_is_public(host):
            raise BlockedTarget(host)

    monkeypatch.setattr(net, "guard_host", guard)
    site.add("/", "", status=302, Location="http://169.254.169.254/latest/meta-data/")
    with pytest.raises(BlockedTarget):
        Client(allow_private=False).request(site.base + "/")


@pytest.mark.parametrize("raw,expected", [
    ("example.com", "https://example.com/"),
    ("HTTP://Example.com/shop?x=1#frag", "http://example.com/shop?x=1"),
])
def test_normalize_url(raw, expected):
    assert normalize_url(raw) == expected


@pytest.mark.parametrize("raw", ["", "ftp://example.com", "https://user:pw@example.com", "javascript:alert(1)"])
def test_normalize_url_rejects(raw):
    with pytest.raises(ValueError):
        normalize_url(raw)


# --- scoring & end to end ------------------------------------------------

def f(sev: str) -> Finding:
    return Finding(id=sev, title=sev, severity=sev, category="x", description="", recommendation="")


def test_score_and_grades():
    assert score([]) == (100, "A+")
    assert score([f("low")]) == (97, "A")
    assert score([f("critical")])[1] == "F"
    assert score([f("medium"), f("medium"), f("low")]) == (81, "B")


def test_full_scan_and_report(site):
    site.add("/", '<html><script src="/jquery-1.8.3.min.js"></script></html>',
             Server="nginx/1.14.0", Set_Cookie="sessionid=x; path=/")
    site.add("/.git/HEAD", "ref: refs/heads/master\n", Content_Type="text/plain")
    rep = scan(site.base, allow_private=True)
    found = {x.id for x in rep.findings}
    assert {"no-https", "exposed-git-head", "vuln-lib-jquery", "version-disclosure"} <= found
    assert rep.grade == "F"
    # Findings are ordered most severe first.
    assert rep.findings[0].severity == "critical"
    doc = render(rep)
    assert "<script" not in doc.split("<body>", 1)[1].replace("&lt;script", "")
    assert "Exposed files" in doc and rep.final_url in doc
