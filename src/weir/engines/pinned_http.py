"""Public HTTP reads. Each hop owns a fresh connection to one vetted peer."""

from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import platform
import queue
import re
import socket
import threading
import time
from contextlib import closing
from dataclasses import dataclass
from importlib.metadata import version
from pathlib import Path
from urllib.parse import quote, urljoin, urlsplit, urlunsplit

from weir.engines.base import (
    EngineCannotRead,
    EngineFailure,
    EnginePolicyBlocked,
    EngineUnavailable,
    FailureClass,
)

MAX_BYTES = 5 * 1024 * 1024
TIME_LIMIT = 30
USER_AGENT = "weir-http-connector/1 (+https://github.com/mdn87/weir)"
DENIALS = {
    401: FailureClass.AUTH_REQUIRED,
    403: FailureClass.ACCESS_DENIED,
    429: FailureClass.RATE_LIMITED,
}
REDIRECTS = {301, 302, 303, 307, 308}
_DNS_SLOTS = threading.BoundedSemaphore(16)


def blocked(reason):
    return EnginePolicyBlocked(reason, reason_code=reason)


def canonical_url(raw):
    if (
        not isinstance(raw, str)
        or len(raw) > 8192
        or "\\" in raw
        or any(c.isspace() or ord(c) < 32 or ord(c) == 127 for c in raw)
    ):
        raise blocked("invalid_url")
    try:
        parts = urlsplit(raw)
        host, port = parts.hostname, parts.port
        if (
            parts.scheme not in {"https", "http"}
            or not host
            or "@" in parts.netloc
            or "%" in parts.netloc
            or port == 0
            or parts.netloc.endswith(":")
        ):
            raise ValueError
        if host.endswith("."):
            host = host[:-1]
        if ":" in host:
            host = "[" + ipaddress.IPv6Address(host).compressed + "]"
        else:
            if not host.isascii():
                try:
                    import idna
                except ImportError as exc:
                    raise EngineUnavailable(
                        "transport_unavailable", reason_code="transport_unavailable"
                    ) from exc
                host = idna.encode(host, uts46=True, std3_rules=True).decode()
            if len(host) > 253 or not all(
                re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", s)
                for s in host.lower().split(".")
            ):
                raise ValueError
            if re.fullmatch(r"(?:0x[0-9a-f]+|[0-9]+)(?:\.(?:0x[0-9a-f]+|[0-9]+))*", host, re.I):
                host = str(ipaddress.IPv4Address(host))
        if port and port != (443 if parts.scheme == "https" else 80):
            host += f":{port}"
        path = parts.path or "/"
        if (
            re.search(r"%(?![a-fA-F0-9]{2})", path + parts.query)
            or re.search(r"%(?:2e|2f|5c|00|0a|0d)", path, re.I)
            or any(s in {".", ".."} for s in path.split("/"))
        ):
            raise ValueError
        return urlunsplit(
            (
                parts.scheme,
                host.lower(),
                quote(path, safe="/%:@!$&'()*+,;=-._~"),
                quote(parts.query, safe="/?:@!$&'()*+,;=%-._~"),
                "",
            )
        )
    except (ValueError, UnicodeError) as exc:
        raise blocked("invalid_url") from exc


def public_address(raw):
    ip = ipaddress.ip_address(raw)
    if not ip.is_global or ip.is_multicast or ip.is_reserved or ip.is_loopback or ip.is_link_local:
        return False
    if ip.version == 6:
        # Transition/translation prefixes can conceal non-public IPv4 destinations.
        if ip.ipv4_mapped or ip.sixtofour or ip.teredo or any(ip in p for p in _TRANSLATION):
            return False
    return True


_TRANSLATION = tuple(ipaddress.ip_network(p) for p in ("64:ff9b::/96", "64:ff9b:1::/48", "::/96"))


def remaining(deadline):
    seconds = deadline - time.monotonic()
    if seconds <= 0:
        raise EngineFailure("deadline", FailureClass.NETWORK_FAILURE, reason_code="deadline")
    return seconds


def resolve(host, port, deadline):
    if not _DNS_SLOTS.acquire(timeout=remaining(deadline)):
        raise EngineFailure("DNS deadline", FailureClass.NETWORK_FAILURE, reason_code="deadline")
    answers = queue.Queue(maxsize=1)

    def lookup():
        try:
            answers.put(socket.getaddrinfo(host, port, type=socket.SOCK_STREAM))
        except OSError:
            answers.put(None)
        finally:
            _DNS_SLOTS.release()

    threading.Thread(target=lookup, daemon=True).start()
    try:
        info = answers.get(timeout=remaining(deadline))
    except queue.Empty as exc:
        raise EngineFailure(
            "DNS deadline", FailureClass.NETWORK_FAILURE, reason_code="deadline"
        ) from exc
    if not info:
        raise EngineFailure(
            "DNS unavailable", FailureClass.NETWORK_FAILURE, reason_code="dns_failed"
        )
    addresses = [item[4][0] for item in info]
    if not all(public_address(addr) for addr in addresses):
        raise blocked("nonpublic_address")
    return addresses[0]


def target(url, allowed_domains):
    parsed = urlsplit(canonical_url(url))
    host = parsed.hostname
    if allowed_domains and not any(host == d or host.endswith("." + d) for d in allowed_domains):
        raise blocked("domain_not_allowed")
    return host, parsed.port or (443 if parsed.scheme == "https" else 80)


def digest_file(path):
    with Path(path).open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def components():
    try:
        import certifi
        import curl_cffi._wrapper as wrapper
        import idna
        import lxml.etree as etree

        if version("curl_cffi") != "0.17.0":
            raise ImportError
    except (ImportError, OSError) as exc:
        raise EngineUnavailable(
            "transport_unavailable", reason_code="transport_unavailable"
        ) from exc
    ca = os.environ.get("WEIR_HTTP_CA_FILE") or certifi.where()
    try:
        identity = {
            "host": platform.node(),
            "platform": platform.system(),
            "machine": platform.machine(),
            "curl": version("curl_cffi"),
            "library": digest_file(wrapper.__file__),
            "ca": digest_file(ca),
            "parser": digest_file(etree.__file__),
            "idna": idna.__version__,
            "transport": digest_file(__file__),
            "reader": digest_file(Path(__file__).with_name("http_connector.py")),
            "extractor": digest_file(Path(__file__).with_name("html_content.py")),
        }
        native_dir = Path(wrapper.__file__).resolve().parents[1] / "curl_cffi.libs"
        identity["linked_libraries"] = {
            p.name: digest_file(p) for p in sorted(native_dir.glob("*")) if p.is_file()
        }
        package = Path(__file__).resolve().parents[1]
        identity["policy"] = {
            name: digest_file(package / name)
            for name in ("broker.py", "profiles.py", "http_cache.py", "persistence.py")
        }
    except OSError as exc:
        raise EngineUnavailable(
            "transport_unqualified", reason_code="transport_unqualified"
        ) from exc
    return ca, identity


def qualified():
    ca, identity = components()
    try:
        record = json.loads(Path(os.environ["WEIR_HTTP_QUALIFICATION"]).read_text(encoding="utf-8"))
        if (
            record["components"] != identity
            or record["gates"] != ["G1", "G2", "G3", "G4", "G5", "G6"]
            or record["qualified"] is not True
        ):
            raise ValueError
    except (KeyError, TypeError, OSError, ValueError) as exc:
        raise EngineUnavailable(
            "transport_unqualified", reason_code="transport_unqualified"
        ) from exc
    return ca, identity


@dataclass
class Response:
    status: int
    headers: dict[str, str]
    body: bytes


def transfer(url, ip, ca, deadline):
    from curl_cffi import Curl, CurlError, CurlInfo, CurlOpt
    from curl_cffi.curl import CURL_WRITEFUNC_ERROR

    host, port = target(url, [])
    address = f"[{ip}]" if ":" in ip else ip
    headers, body = {}, bytearray()
    status = 0
    abort = None
    header_bytes = 0

    def header(line):
        nonlocal status, abort, header_bytes
        header_bytes += len(line)
        if header_bytes > 65536:
            abort = EngineCannotRead(
                "response headers exceed limit", reason_code="headers_too_large"
            )
        elif line.startswith(b"HTTP/"):
            headers.clear()
            status = int(line.split()[1])
            if status in DENIALS:
                abort = EngineCannotRead(
                    f"http_{status}",
                    DENIALS[status],
                    reason_code=f"http_{status}",
                    upstream_status=status,
                )
        elif b":" in line:
            key, val = line.split(b":", 1)
            k = key.decode("ascii", "replace").lower()
            v = val.decode("latin1").strip()
            headers[k] = headers[k] + ", " + v if k in headers else v
        return CURL_WRITEFUNC_ERROR if abort else len(line)

    def write(chunk):
        nonlocal abort
        if len(body) + len(chunk) > MAX_BYTES:
            abort = EngineCannotRead(
                "response exceeds limit", reason_code="response_too_large", upstream_status=status
            )
            return CURL_WRITEFUNC_ERROR
        body.extend(chunk)
        return len(chunk)

    with closing(Curl(cacert=str(ca))) as curl:
        curl.setopt(CurlOpt.URL, url)
        curl.setopt(CurlOpt.PROXY, b"")
        curl.setopt(CurlOpt.FOLLOWLOCATION, 0)
        curl.setopt(CurlOpt.SSL_VERIFYPEER, 1)
        curl.setopt(CurlOpt.SSL_VERIFYHOST, 2)
        curl.setopt(CurlOpt.PATH_AS_IS, 1)
        if ":" not in host:
            curl.setopt(CurlOpt.RESOLVE, [f"{host}:{port}:{address}".encode()])
        curl.setopt(CurlOpt.ACCEPT_ENCODING, b"")
        curl.setopt(CurlOpt.USERAGENT, USER_AGENT)
        curl.setopt(CurlOpt.TIMEOUT_MS, max(1, int(remaining(deadline) * 1000)))
        curl.setopt(CurlOpt.HEADERFUNCTION, header)
        curl.setopt(CurlOpt.WRITEFUNCTION, write)
        try:
            curl.perform()
        except CurlError as exc:
            if abort:
                raise abort from None
            raise EngineFailure(
                "transfer_failed", FailureClass.NETWORK_FAILURE, reason_code="transfer_failed"
            ) from exc
        if ipaddress.ip_address(curl.getinfo(CurlInfo.PRIMARY_IP).decode()) != ipaddress.ip_address(
            ip
        ):
            raise blocked("peer_mismatch")
    remaining(deadline)
    return Response(status, headers, bytes(body))


def fetch(url, allowed_domains, ca, policy, *, resolver=resolve, send=transfer, reserve=None):
    current = start = canonical_url(url)
    hops = []
    deadline = time.monotonic() + TIME_LIMIT
    for index in range(6):
        host, port = target(current, allowed_domains)
        decision = policy(start, current, index)
        ip = resolver(host, port, deadline)
        if reserve:
            reserve(current)
        response = send(current, ip, ca, deadline)
        remaining(deadline)
        hops.append((current, decision, response.headers))
        if response.status in DENIALS:
            raise EngineCannotRead(
                f"http_{response.status}",
                DENIALS[response.status],
                reason_code=f"http_{response.status}",
                upstream_status=response.status,
            )
        if response.status not in REDIRECTS:
            return response, hops
        location = response.headers.get("location")
        if not location or index == 5:
            raise EngineCannotRead(
                "redirect_limit", reason_code="redirect_limit", upstream_status=response.status
            )
        if (
            not isinstance(location, str)
            or any(c.isspace() or ord(c) < 32 for c in location)
            or "\\" in location
        ):
            raise blocked("invalid_redirect")
        current = canonical_url(urljoin(current, location))
    raise AssertionError("bounded redirect loop")
