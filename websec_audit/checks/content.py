"""Checks on the HTML itself: libraries, mixed content, forms, WordPress."""

from __future__ import annotations

import json
import re
from concurrent.futures import ThreadPoolExecutor
from html.parser import HTMLParser
from urllib.parse import urljoin, urlsplit

from .. import fixes, jsvulns
from ..models import CheckResult, Finding
from ..net import Client, FetchError, Response

CAT_LIB = "Outdated components"
CAT_CONTENT = "Page content"
CAT_CMS = "WordPress"


class PageParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.scripts: list[str] = []
        self.resources: list[tuple[str, str]] = []  # (tag, url) loaded by the page
        self.forms: list[dict] = []
        self.generator: str | None = None
        self.meta_csp: str | None = None
        self.meta_referrer: str | None = None
        self._form: dict | None = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        a = {k.lower(): (v or "") for k, v in attrs}
        if tag == "script" and a.get("src"):
            self.scripts.append(a["src"])
            self.resources.append(("script", a["src"]))
        elif tag in ("img", "iframe", "audio", "video", "source") and a.get("src"):
            self.resources.append((tag, a["src"]))
        elif tag == "link" and a.get("href") and "stylesheet" in a.get("rel", "").lower():
            self.resources.append(("stylesheet", a["href"]))
        elif tag == "meta" and a.get("name", "").lower() == "generator":
            self.generator = a.get("content")
        elif tag == "meta" and a.get("http-equiv", "").strip().lower() == "content-security-policy":
            self.meta_csp = self.meta_csp or a.get("content")
        elif tag == "meta" and a.get("name", "").strip().lower() == "referrer":
            self.meta_referrer = a.get("content")
        elif tag == "form":
            self._form = {"action": a.get("action", ""), "method": a.get("method", "get").lower(), "password": False}
            self.forms.append(self._form)
        elif tag == "input" and a.get("type", "").lower() == "password":
            if self._form is not None:
                self._form["password"] = True
            else:
                self.forms.append({"action": "", "method": "post", "password": True})

    def handle_endtag(self, tag: str) -> None:
        if tag == "form":
            self._form = None


def parse(resp: Response) -> PageParser:
    p = PageParser()
    try:
        p.feed(resp.text)
    except Exception:  # noqa: BLE001 - broken HTML must not stop the scan
        pass
    return p


def check_js_libraries(client: Client, resp: Response, page: PageParser, max_fetch: int = 12) -> CheckResult:
    r = CheckResult()
    found: dict[str, tuple[str, str]] = {}  # lib -> (version, where)

    pending = []
    for src in page.scripts:
        full = urljoin(resp.url, src)
        hit = jsvulns.detect_from_url(full)
        if hit:
            found.setdefault(hit[0], (hit[1], full))
        else:
            pending.append(full)

    def fetch_head(u: str):
        try:
            return u, client.request(u, max_bytes=6144, headers={"Range": "bytes=0-6143"}).text
        except FetchError:
            return u, ""

    with ThreadPoolExecutor(max_workers=6) as pool:
        for u, head in pool.map(fetch_head, pending[:max_fetch]):
            hit = jsvulns.detect_from_banner(head)
            if hit:
                found.setdefault(hit[0], (hit[1], u))

    for lib, (version, where) in found.items():
        r.tech[lib] = version
        vulns = jsvulns.vulns_for(lib, version)
        if not vulns:
            continue
        order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
        sev = min((v["severity"] for v in vulns), key=order.__getitem__)
        fixed = max(vulns, key=lambda v: jsvulns.vtuple(v["fixed"]))["fixed"]
        ids = sorted({i for v in vulns for i in v["ids"]})
        r.add(Finding(
            id=f"vuln-lib-{lib}", title=f"{lib} {version} has known vulnerabilities",
            severity=sev, category=CAT_LIB,
            description=" ".join(v["summary"] for v in vulns),
            recommendation=(f"Upgrade {lib} to {fixed} or later and test the pages that use it." if "EOL" not in ids
                            else f"Plan a migration off {lib} {version.split('.')[0]}.x; it no longer receives fixes."),
            evidence=f"Loaded from: {where}\nDetected version: {version}\nAdvisories: {', '.join(ids)}",
            fixes={"WordPress": "Update WordPress core, the theme and all plugins; old jQuery usually "
                                "comes from an outdated theme or a 'jQuery Migrate' helper.",
                   "npm": f"npm install {lib.replace('angularjs', 'angular')}@latest && npm audit"},
            references=[f"https://nvd.nist.gov/vuln/detail/{i}" for i in ids if i.startswith("CVE")][:3],
        ))
    if found and not any(f.category == CAT_LIB for f in r.findings):
        r.ok("js-libs", "Detected JavaScript libraries have no known vulnerabilities", CAT_LIB)
    elif not found:
        r.ok("js-libs", "No known-vulnerable JavaScript library versions detected", CAT_LIB)
    return r


def check_page_content(resp: Response, page: PageParser) -> CheckResult:
    r = CheckResult()
    https = resp.url.startswith("https://")
    if https:
        active = [u for t, u in page.resources if u.startswith("http://") and t in ("script", "stylesheet", "iframe")]
        passive = [u for t, u in page.resources if u.startswith("http://") and t not in ("script", "stylesheet", "iframe")]
        if active:
            r.add(Finding(
                id="mixed-content-active", title="HTTPS page loads scripts or styles over HTTP",
                severity="medium", category=CAT_CONTENT,
                description="Browsers block these files (so parts of the page break), and older clients "
                            "that load them let a network attacker inject code into a secure page.",
                recommendation="Load every resource over https:// (or protocol-relative from your own domain).",
                evidence="\n".join(active[:6]),
                fixes={"Any": "Search the theme/templates for 'http://' and change to 'https://'.",
                       "Header": "Content-Security-Policy: upgrade-insecure-requests"},
            ))
        elif passive:
            r.add(Finding(
                id="mixed-content-passive", title="HTTPS page loads images or media over HTTP",
                severity="low", category=CAT_CONTENT,
                description="Shows a 'not fully secure' warning and lets an attacker swap the images.",
                recommendation="Serve all images and media over https://.",
                evidence="\n".join(passive[:6]),
            ))
        else:
            r.ok("mixed-content", "No mixed (HTTP) content on the HTTPS page", CAT_CONTENT)

    pw_forms = [f for f in page.forms if f["password"]]
    if pw_forms:
        insecure = []
        for f in pw_forms:
            target = urljoin(resp.url, f["action"] or resp.url)
            if not https or target.startswith("http://"):
                insecure.append(f"form action={f['action'] or '(same page)'} → {target}")
            elif f["method"] == "get":
                insecure.append(f"form uses GET, password ends up in the URL: action={f['action'] or '(same page)'}")
        if insecure:
            r.add(Finding(
                id="insecure-login-form", title="Password form is not protected",
                severity="high", category=CAT_CONTENT,
                description="Passwords typed into this form are sent unencrypted or placed in the URL, "
                            "where they are logged by servers, proxies and browser history.",
                recommendation="Serve the page and submit the form over HTTPS, using POST.",
                evidence="\n".join(insecure),
            ))
        else:
            r.ok("login-form", "Password forms submit over HTTPS with POST", CAT_CONTENT)
    return r


def check_wordpress(client: Client, resp: Response, page: PageParser) -> CheckResult:
    r = CheckResult()
    html = resp.text
    is_wp = bool(page.generator and "wordpress" in page.generator.lower()) or "/wp-content/" in html or "/wp-includes/" in html
    if not is_wp:
        return r
    r.tech["CMS"] = page.generator or "WordPress"
    base = f"{urlsplit(resp.url).scheme}://{urlsplit(resp.url).netloc}"

    if page.generator and re.search(r"\d", page.generator):
        r.add(Finding(
            id="wp-version", title="WordPress version is published in the page", severity="low",
            category=CAT_CMS,
            description="The exact WordPress version tells attackers which public exploits to try.",
            recommendation="Keep WordPress updated and remove the generator tag.",
            evidence=f'<meta name="generator" content="{page.generator}">',
            fixes={"WordPress (functions.php)": "remove_action('wp_head', 'wp_generator');"},
        ))

    try:
        users = client.request(base + "/wp-json/wp/v2/users", max_bytes=32768)
        data = json.loads(users.text) if users.status == 200 else None
    except (FetchError, ValueError):
        data = None
    if isinstance(data, list) and data and isinstance(data[0], dict) and "slug" in data[0]:
        r.add(Finding(
            id="wp-user-enum", title="WordPress usernames can be listed by anyone", severity="medium",
            category=CAT_CMS,
            description="The REST API lists author login names. Attackers then only need to guess "
                        "passwords, which is how most WordPress brute-force attacks start.",
            recommendation="Hide the users endpoint from anonymous visitors and enable login rate limiting / 2FA.",
            evidence="GET /wp-json/wp/v2/users → " + ", ".join(str(u.get("slug")) for u in data[:5]),
            fixes=fixes.WORDPRESS_USERS,
        ))
    else:
        r.ok("wp-user-enum", "WordPress user list is not public", CAT_CMS)

    try:
        x = client.request(base + "/xmlrpc.php", method="POST",
                           headers={"Content-Type": "text/xml"}, max_bytes=8192)
        xml_on = x.status == 200 and "methodResponse" in x.text
    except FetchError:
        xml_on = False
    if xml_on:
        r.add(Finding(
            id="wp-xmlrpc", title="WordPress XML-RPC is enabled", severity="low", category=CAT_CMS,
            description="xmlrpc.php lets attackers try hundreds of passwords in one request "
                        "(system.multicall) and can be abused for pingback DDoS.",
            recommendation="Disable XML-RPC unless Jetpack or the mobile app needs it.",
            evidence="POST /xmlrpc.php → 200 methodResponse",
            fixes=fixes.WORDPRESS_XMLRPC,
        ))
    else:
        r.ok("wp-xmlrpc", "WordPress XML-RPC is disabled", CAT_CMS)
    return r
