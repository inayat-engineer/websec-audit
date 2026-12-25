# websec-audit

**Website security audit with a client-ready report, plus a full manual penetration test of OWASP Juice Shop.**

**Live:** https://websecaudit.vercel.app · **Sample pentest report:** [web](https://websecaudit.vercel.app/pentest) · [PDF](https://websecaudit.vercel.app/juice-shop-pentest-report.pdf) · **Sample scan report:** [PDF](https://websecaudit.vercel.app/sample-report.pdf)

**Built with:** Python (standard library only) for the scanner and CLI, a Vercel serverless function for the web API, and a vanilla-JS front end. The manual pentest is reproduced with Python and headless Chrome.

![A scan of a live site: grade, findings and a copy-paste fix per platform](docs/scan.gif)

*Enter a URL → graded report in seconds → every finding comes with evidence and a copy-paste fix for Nginx, Apache, Vercel, Express or Cloudflare.*

This project has two parts:

1. **A scanner** (web app + CLI). You give it a URL. In about 10 seconds it checks TLS, security headers, cookies, CORS, exposed `.git`/`.env`/backup files, outdated JavaScript libraries and WordPress leaks. Every finding comes with evidence, a plain-English impact and a **copy-paste fix** for Nginx, Apache, Vercel, Express, Cloudflare, PHP or WordPress.
2. **A manual penetration test** of OWASP Juice Shop, written up the way a client would receive it: 15 findings with CVSS 3.1 scores, OWASP Top 10 mapping, reproducible proof-of-concept code, screenshots and remediation code.

## Pentest highlights

| ID | Finding | Severity | CVSS |
|----|---------|----------|------|
| JS-01 | SQL injection in login: authentication bypass as administrator | Critical | 9.8 |
| JS-02 | Mass assignment: anyone can register an administrator account | Critical | 9.1 |
| JS-03 | Unsigned JWT (`alg: none`) accepted as a valid session | Critical | 9.1 |
| JS-04 | UNION SQL injection in search dumps every user and password hash | High | 7.5 |
| JS-05 | Confidential documents in `/ftp`; file filter bypassed with a null byte | High | 7.5 |
| JS-06 | Password change without the current password, over GET | Medium | 6.5 |
| JS-07 | Any customer can download the full user list | Medium | 6.5 |
| JS-08 | Negative quantities: orders with a negative total | Medium | 6.5 |
| JS-09 | DOM-based XSS in search | Medium | 6.1 |
| JS-10 | Passwords stored as unsalted MD5 (admin hash cracked instantly) | Medium | 5.9 |
| JS-11 … JS-15 | No brute-force protection, raw DB errors, exposed internal endpoints, basket IDOR, password hash inside JWT | Medium / Low | 3.7–5.3 |

Attack chain in the report: a raw SQL error in search → UNION dump of all accounts → admin's MD5 hash cracked → a second admin account created for persistence.

![Pentest report](docs/pentest-report.png)

**Every claim is reproducible.** `pentest/poc.py` re-runs all 14 server-side tests and writes `pentest/evidence/evidence.json`; `pentest/screenshots.mjs` confirms the XSS in headless Chrome and takes the screenshots; `pentest/build_report.py` builds the HTML and PDF report **from that evidence**. Severity is not typed by hand: it is computed from each CVSS vector by `pentest/cvss.py`, which is tested against reference scores. Findings that do not reproduce are left out of the report.

## Scanner

![Scan results](docs/scanner-results.png)

| Area | Checks |
|------|--------|
| Transport | Certificate trust and expiry, TLS version, legacy TLS 1.0/1.1, HTTP→HTTPS redirect, HSTS |
| Headers | CSP presence and strength (`unsafe-inline`, wildcards), clickjacking, nosniff, Referrer-Policy, Permissions-Policy |
| Exposure | 16 sensitive paths (`.git`, `.env`, SQL dumps, `wp-config` backups, `.htpasswd`, phpinfo, server-status …), each validated by content and compared to a soft-404 baseline; directory listing; robots.txt hints; security.txt |
| Components | jQuery, jQuery UI, Bootstrap, AngularJS, Lodash, Moment, Handlebars, DOMPurify, Vue versions from URLs and file banners, checked against known CVEs |
| Sessions & CORS | Secure / HttpOnly / SameSite on session cookies; CORS that reflects any origin with credentials |
| Content | Mixed content, password forms over HTTP or GET |
| WordPress | Version leak, public user list (`/wp-json/wp/v2/users`), XML-RPC |

### CLI

Pure Python standard library, no dependencies.

```bash
pipx install git+https://github.com/inayat-engineer/websec-audit
websec-audit scan example.com --pdf report.pdf --json report.json
websec-audit scan staging.example.com --fail-on high     # exit code 1 in CI
websec-audit scan http://127.0.0.1:3000 --allow-private  # your own local lab
```

### Safety

The scanner is **passive**: no password guessing, no form submission, no exploit payloads. The public web version:

- refuses private, loopback, link-local and other reserved addresses, **re-checked on every redirect hop** (SSRF protection; tested with a redirect to `169.254.169.254`),
- only connects to ports 80, 443, 8080 and 8443,
- requires the user to confirm they own the site or have permission, and rate-limits each address,
- redacts secrets in evidence (an exposed `.env` shows `DB_PASSWORD=hunt…[redacted]`),
- builds the results page with `textContent` only, because evidence comes from untrusted sites.

The site practises what it checks: it scores **A+** on its own scanner (strict CSP, HSTS, frame-ancestors, nosniff, security.txt).

## Before and after: two of my own sites

I scanned my own live sites, fixed what the report listed, and scanned them again (23 December 2026).

| Site | Before | After | What changed |
|------|--------|-------|--------------|
| [leaveops.vercel.app](https://leaveops.vercel.app) (React + FastAPI) | B (78) | **A+ (100)** | CSP, X-Frame-Options, nosniff, Referrer-Policy and Permissions-Policy, all in `vercel.json` |
| [inayatshar.me](https://inayatshar.me) (GitHub Pages) | C (70) | B (81) | CSP and referrer policy in `<meta>` tags |

The second site stops at B because GitHub Pages can't send custom headers, and framing protection and HSTS only work as headers. Going further means putting a proxy such as Cloudflare in front, or changing host. It also exposed a gap in the scanner, which ignored a CSP set in a `<meta>` tag. It now reads it, and still reports clickjacking there because browsers ignore `frame-ancestors` in `<meta>`.

After each change I loaded the site in headless Chrome and checked that the new policy blocked nothing.

## Project layout

```
websec_audit/          scanner package (stdlib only)
  net.py               HTTP/TLS client with SSRF guard
  checks/              transport, headers, exposure, content checks
  jsvulns.py           known-vulnerable library versions
  report.py            HTML report (prints to PDF)
  cli.py               command line
api/scan.py            Vercel Python function for the web version
public/                web front end, pentest report page, sample PDFs
pentest/               Juice Shop engagement: poc.py, screenshots.mjs, findings.py, cvss.py, build_report.py
tests/                 42 tests against a local HTTP server (no internet needed)
```

## Run it locally

```bash
uv run --with pytest pytest -q          # 42 tests
python scripts/dev_server.py            # web UI on http://127.0.0.1:8765

# Rebuild the pentest report (needs Juice Shop on 127.0.0.1:3100)
python pentest/poc.py && node pentest/screenshots.mjs && python pentest/build_report.py
```

## Limitations

- An automated scan finds misconfigurations, not logic bugs. The Juice Shop report shows what a manual test adds.
- Legacy TLS detection depends on the local OpenSSL being able to offer TLS 1.0/1.1; when it cannot, the check is skipped rather than guessed.
- The library list is small and hand-checked on purpose (fewer false alarms); it is not a full software composition analysis.
- The rate limit is per serverless instance, so it slows abuse but is not a hard global limit.

## Ethics

Only scan websites you own or have written permission to test. OWASP Juice Shop is an intentionally vulnerable training application; it was run locally, bound to 127.0.0.1, and no third-party system was tested. The PoC script refuses to run against anything but localhost.

## License

MIT
