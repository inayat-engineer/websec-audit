"""Small HTTP/TLS client on the standard library.

Standard library only, so the same code runs in the CLI and in a Vercel
Python function without dependencies. Every request goes through
``guard_host`` so the public web version cannot be pointed at internal
addresses (SSRF).
"""

from __future__ import annotations

import http.client
import ipaddress
import socket
import ssl
from dataclasses import dataclass, field
from urllib.parse import urljoin, urlsplit

USER_AGENT = "websec-audit/1.0 (+https://github.com/inayat-engineer/websec-audit; passive security check)"
DEFAULT_TIMEOUT = 8.0


class BlockedTarget(Exception):
    """The target resolves to an address the scanner refuses to contact."""


class FetchError(Exception):
    pass


@dataclass
class Response:
    url: str
    status: int
    headers: list[tuple[str, str]]
    body: bytes
    redirects: list[str] = field(default_factory=list)

    def header(self, name: str) -> str | None:
        name = name.lower()
        for k, v in self.headers:
            if k.lower() == name:
                return v
        return None

    def header_all(self, name: str) -> list[str]:
        name = name.lower()
        return [v for k, v in self.headers if k.lower() == name]

    @property
    def text(self) -> str:
        return self.body.decode("utf-8", errors="replace")


def _is_public(ip: str) -> bool:
    addr = ipaddress.ip_address(ip)
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped:
        addr = addr.ipv4_mapped
    return addr.is_global and not addr.is_multicast


def guard_host(host: str, port: int, allow_private: bool) -> None:
    if allow_private:
        return
    if port not in (80, 443, 8080, 8443):
        raise BlockedTarget(f"port {port} is not allowed (only 80, 443, 8080, 8443)")
    try:
        infos = socket.getaddrinfo(host, port, proto=socket.IPPROTO_TCP)
    except socket.gaierror as exc:
        raise FetchError(f"could not resolve {host}: {exc}") from exc
    for info in infos:
        ip = info[4][0]
        if not _is_public(ip):
            raise BlockedTarget(f"{host} resolves to a private or reserved address ({ip})")


class Client:
    def __init__(self, allow_private: bool = False, timeout: float = DEFAULT_TIMEOUT,
                 verify_tls: bool = True):
        self.allow_private = allow_private
        self.timeout = timeout
        self.verify_tls = verify_tls
        self.requests_made = 0

    def _context(self) -> ssl.SSLContext:
        ctx = ssl.create_default_context()
        if not self.verify_tls:
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        return ctx

    def request(self, url: str, method: str = "GET", headers: dict | None = None,
                max_bytes: int = 512 * 1024, follow: bool = True,
                max_redirects: int = 5) -> Response:
        redirects: list[str] = []
        for _ in range(max_redirects + 1):
            resp = self._one(url, method, headers or {}, max_bytes)
            location = resp.header("location")
            if follow and resp.status in (301, 302, 303, 307, 308) and location:
                redirects.append(url)
                url = urljoin(url, location)
                if resp.status == 303:
                    method = "GET"
                continue
            resp.redirects = redirects
            return resp
        raise FetchError(f"too many redirects from {redirects[0]}")

    def _one(self, url: str, method: str, headers: dict, max_bytes: int) -> Response:
        parts = urlsplit(url)
        if parts.scheme not in ("http", "https"):
            raise FetchError(f"unsupported scheme in {url}")
        host = parts.hostname or ""
        port = parts.port or (443 if parts.scheme == "https" else 80)
        guard_host(host, port, self.allow_private)
        path = parts.path or "/"
        if parts.query:
            path += "?" + parts.query
        if parts.scheme == "https":
            conn: http.client.HTTPConnection = http.client.HTTPSConnection(
                host, port, timeout=self.timeout, context=self._context())
        else:
            conn = http.client.HTTPConnection(host, port, timeout=self.timeout)
        send = {"User-Agent": USER_AGENT, "Accept": "*/*", "Accept-Encoding": "identity"}
        send.update(headers)
        try:
            self.requests_made += 1
            conn.request(method, path, headers=send)
            raw = conn.getresponse()
            body = raw.read(max_bytes) if method != "HEAD" else b""
            return Response(url=url, status=raw.status, headers=list(raw.getheaders()), body=body)
        except ssl.SSLCertVerificationError:
            raise
        except (OSError, http.client.HTTPException) as exc:
            raise FetchError(f"{method} {url} failed: {exc}") from exc
        finally:
            conn.close()


@dataclass
class TlsInfo:
    version: str | None = None
    cipher: str | None = None
    cert: dict | None = None
    verify_error: str | None = None
    legacy_protocols: list[str] = field(default_factory=list)
    legacy_tested: bool = False


def tls_probe(host: str, port: int = 443, allow_private: bool = False,
              timeout: float = DEFAULT_TIMEOUT) -> TlsInfo:
    guard_host(host, port, allow_private)
    info = TlsInfo()
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as tls:
                info.version = tls.version()
                info.cipher = tls.cipher()[0] if tls.cipher() else None
                info.cert = tls.getpeercert()
    except ssl.SSLCertVerificationError as exc:
        info.verify_error = exc.verify_message or str(exc)
        # Still record protocol details with verification off.
        loose = ssl.create_default_context()
        loose.check_hostname = False
        loose.verify_mode = ssl.CERT_NONE
        try:
            with socket.create_connection((host, port), timeout=timeout) as sock:
                with loose.wrap_socket(sock, server_hostname=host) as tls:
                    info.version = tls.version()
                    info.cipher = tls.cipher()[0] if tls.cipher() else None
        except OSError:
            pass
    except OSError as exc:
        raise FetchError(f"TLS connection to {host}:{port} failed: {exc}") from exc

    # Legacy protocol support. The local OpenSSL may refuse to even offer
    # TLS 1.0/1.1; in that case we say "not tested" instead of guessing.
    for name, ver in (("TLSv1.0", ssl.TLSVersion.TLSv1), ("TLSv1.1", ssl.TLSVersion.TLSv1_1)):
        try:
            legacy = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            legacy.check_hostname = False
            legacy.verify_mode = ssl.CERT_NONE
            legacy.set_ciphers("ALL:@SECLEVEL=0")
            legacy.minimum_version = ver
            legacy.maximum_version = ver
        except (ValueError, ssl.SSLError):
            continue
        try:
            with socket.create_connection((host, port), timeout=timeout) as sock:
                with legacy.wrap_socket(sock, server_hostname=host) as tls:
                    if tls.version() == name:
                        info.legacy_protocols.append(name)
            info.legacy_tested = True
        except ssl.SSLError as exc:
            # "no protocols available" means our side cannot speak it at all.
            if "no protocols available" not in str(exc).lower() and "unsupported protocol" not in str(exc).lower():
                info.legacy_tested = True
        except OSError:
            pass
    return info
