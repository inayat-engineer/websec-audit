"""Known-vulnerable front-end library versions.

A deliberately small, hand-checked list of the libraries that show up most
on small-business and WordPress sites. Each entry: versions below `fixed`
(and at or above `introduced`) are affected.
"""

from __future__ import annotations

import re

VULNS: dict[str, list[dict]] = {
    "jquery": [
        {"introduced": "1.2.0", "fixed": "3.5.0", "severity": "medium", "ids": ["CVE-2020-11022", "CVE-2020-11023"],
         "summary": "XSS when passing untrusted HTML to DOM manipulation methods (.html(), .append())."},
        {"introduced": "0", "fixed": "3.4.0", "severity": "medium", "ids": ["CVE-2019-11358"],
         "summary": "Prototype pollution in jQuery.extend(true, ...)."},
        {"introduced": "0", "fixed": "3.0.0", "severity": "medium", "ids": ["CVE-2015-9251"],
         "summary": "Cross-domain AJAX responses can execute as script (XSS)."},
        {"introduced": "0", "fixed": "1.9.0", "severity": "medium", "ids": ["CVE-2012-6708"],
         "summary": "Selector interpreted as HTML (XSS)."},
    ],
    "jquery-ui": [
        {"introduced": "0", "fixed": "1.13.0", "severity": "medium",
         "ids": ["CVE-2021-41182", "CVE-2021-41183", "CVE-2021-41184"],
         "summary": "XSS through several widget options (altField, *Text options, position 'of')."},
    ],
    "bootstrap": [
        {"introduced": "4.0.0", "fixed": "4.3.1", "severity": "medium", "ids": ["CVE-2019-8331"],
         "summary": "XSS in tooltip/popover data-template attribute."},
        {"introduced": "0", "fixed": "3.4.1", "severity": "medium", "ids": ["CVE-2019-8331", "CVE-2018-14042"],
         "summary": "XSS in tooltip/popover and data-* attributes."},
    ],
    "angularjs": [
        {"introduced": "1.0.0", "fixed": "2.0.0", "severity": "medium", "ids": ["EOL"],
         "summary": "AngularJS 1.x reached end of life in January 2022; known sandbox-escape/XSS issues "
                    "will not be patched."},
    ],
    "lodash": [
        {"introduced": "0", "fixed": "4.17.21", "severity": "medium", "ids": ["CVE-2021-23337", "CVE-2020-8203"],
         "summary": "Command injection via template(); prototype pollution in zipObjectDeep."},
    ],
    "moment": [
        {"introduced": "2.18.0", "fixed": "2.29.4", "severity": "low", "ids": ["CVE-2022-31129"],
         "summary": "Inefficient RFC 2822 parsing allows denial of service (ReDoS)."},
    ],
    "handlebars": [
        {"introduced": "0", "fixed": "4.7.7", "severity": "high", "ids": ["CVE-2021-23369", "CVE-2021-23383"],
         "summary": "Remote code execution when compiling untrusted templates."},
    ],
    "dompurify": [
        {"introduced": "0", "fixed": "2.0.17", "severity": "medium", "ids": ["CVE-2020-26870"],
         "summary": "Mutation XSS bypass of the sanitizer."},
    ],
    "vue": [
        {"introduced": "2.0.0", "fixed": "3.0.0", "severity": "low", "ids": ["EOL"],
         "summary": "Vue 2 reached end of life on 31 Dec 2023 and no longer gets security fixes."},
    ],
}

# How to recognise each library: (from URL, from file banner).
URL_PATTERNS = {
    "jquery-ui": [r"jquery[.-]ui[.-]?(\d+\.\d+\.\d+)", r"jqueryui/(\d+\.\d+\.\d+)/", r"jquery-ui@(\d+\.\d+\.\d+)"],
    "jquery": [r"jquery[.-](\d+\.\d+\.\d+)(?:\.min|\.slim)?\.js", r"/jquery/(\d+\.\d+\.\d+)/", r"jquery@(\d+\.\d+\.\d+)",
               r"jquery(?:\.min)?\.js\?ver=(\d+\.\d+\.\d+)"],
    "bootstrap": [r"bootstrap[.-](\d+\.\d+\.\d+)", r"/bootstrap/(\d+\.\d+\.\d+)/", r"bootstrap@(\d+\.\d+\.\d+)"],
    "angularjs": [r"angular(?:js)?[./-](1\.\d+\.\d+)", r"/angular\.js/(1\.\d+\.\d+)/", r"angular@(1\.\d+\.\d+)"],
    "lodash": [r"lodash[.-](\d+\.\d+\.\d+)", r"/lodash\.js/(\d+\.\d+\.\d+)/", r"lodash@(\d+\.\d+\.\d+)"],
    "moment": [r"moment[.-](\d+\.\d+\.\d+)", r"/moment\.js/(\d+\.\d+\.\d+)/", r"moment@(\d+\.\d+\.\d+)"],
    "handlebars": [r"handlebars[.-]v?(\d+\.\d+\.\d+)", r"handlebars@(\d+\.\d+\.\d+)"],
    "dompurify": [r"dompurify@(\d+\.\d+\.\d+)", r"/dompurify/(\d+\.\d+\.\d+)/"],
    "vue": [r"vue@(\d+\.\d+\.\d+)", r"/vue/(\d+\.\d+\.\d+)/"],
}
BANNER_PATTERNS = {
    "jquery-ui": [r"jQuery UI - v(\d+\.\d+\.\d+)"],
    "jquery": [r"jQuery (?:JavaScript Library )?v(\d+\.\d+\.\d+)", r"jQuery v(\d+\.\d+\.\d+)"],
    "bootstrap": [r"Bootstrap v(\d+\.\d+\.\d+)"],
    "angularjs": [r"AngularJS v(1\.\d+\.\d+)"],
    "lodash": [r"lodash (?:lodash\.com/license \| )?.*?(?:VERSION\s*=\s*['\"]|@license\s+Lodash\s+)(\d+\.\d+\.\d+)",
               r"@license\s+Lodash\s+(\d+\.\d+\.\d+)", r"Lodash <https://lodash\.com/>.*?(\d+\.\d+\.\d+)"],
    "moment": [r"//! moment\.js\s*\n//! version : (\d+\.\d+\.\d+)", r"moment\.js.{0,40}?version\s*:\s*(\d+\.\d+\.\d+)"],
    "handlebars": [r"Handlebars v(\d+\.\d+\.\d+)", r"@license\s+handlebars v(\d+\.\d+\.\d+)"],
    "dompurify": [r"DOMPurify (\d+\.\d+\.\d+)", r"@license DOMPurify (\d+\.\d+\.\d+)"],
    "vue": [r"Vue\.js v(\d+\.\d+\.\d+)"],
}


def vtuple(v: str) -> tuple[int, ...]:
    return tuple(int(x) for x in re.findall(r"\d+", v)[:3]) or (0,)


def detect_from_url(src: str) -> tuple[str, str] | None:
    s = src.lower()
    for lib, pats in URL_PATTERNS.items():
        for p in pats:
            m = re.search(p, s)
            if m:
                return lib, m.group(1)
    return None


def detect_from_banner(head: str) -> tuple[str, str] | None:
    for lib, pats in BANNER_PATTERNS.items():
        for p in pats:
            m = re.search(p, head, re.I | re.S)
            if m:
                return lib, m.group(1)
    return None


def vulns_for(lib: str, version: str) -> list[dict]:
    v = vtuple(version)
    return [e for e in VULNS.get(lib, []) if vtuple(e["introduced"]) <= v < vtuple(e["fixed"])]
