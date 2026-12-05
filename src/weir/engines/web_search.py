"""Anonymous search through an operator-qualified, positively accounted loopback service."""

from __future__ import annotations

import hashlib
import hmac
import http.client
import ipaddress
import json
import os
import re
import socket
import ssl
import threading
import time
from pathlib import Path
from urllib.parse import urlencode, urlsplit

from weir.engines.base import (
    EngineCannotRead,
    EngineFailure,
    EnginePolicyBlocked,
    EngineUnavailable,
    FailureClass,
)
from weir.engines.pinned_http import canonical_url, digest_file, remaining, resolve, target
from weir.models import DataClass, ReaderResult, RequestMode

SOURCE = "urn:weir:search:web"
MAX_BYTES = 2 * 1024 * 1024
OUTCOMES = {"responded", "failed", "access_denied", "auth_required", "challenge", "rate_limited"}
TERMINAL = {
    "access_denied": FailureClass.ACCESS_DENIED,
    "auth_required": FailureClass.AUTH_REQUIRED,
    "challenge": FailureClass.CHALLENGE,
    "rate_limited": FailureClass.RATE_LIMITED,
}


class LoopbackSearchService:
    def __init__(self, endpoint, cert_sha256, context, providers):
        url = urlsplit(endpoint)
        if (
            url.scheme != "https"
            or url.username is not None
            or url.password is not None
            or url.query
            or url.fragment
            or url.path != "/search"
            or not url.port
            or not ipaddress.ip_address(url.hostname).is_loopback
            or not re.fullmatch("[0-9a-f]{64}", cert_sha256)
        ):
            raise ValueError("web search requires a pinned literal-loopback TLS endpoint")
        if context.verify_mode != ssl.CERT_REQUIRED or not context.check_hostname:
            raise ValueError("loopback TLS verification is required")
        self.host, self.port, self.pin, self.context = url.hostname, url.port, cert_sha256, context
        self.providers = tuple(providers)
        if (
            not 1 <= len(self.providers) <= 20
            or len(set(self.providers)) != len(self.providers)
            or any(not re.fullmatch("[a-z0-9][a-z0-9_-]{0,63}", p) for p in self.providers)
        ):
            raise ValueError("invalid qualified provider set")

    def query(self, query, deadline):
        connection = http.client.HTTPSConnection(
            self.host, self.port, context=self.context, timeout=remaining(deadline)
        )
        watchdog = None
        try:
            connection.connect()
            sock = connection.sock

            def stop():
                try:
                    sock.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass

            watchdog = threading.Timer(remaining(deadline), stop)
            watchdog.daemon = True
            watchdog.start()
            digest = hashlib.sha256(sock.getpeercert(binary_form=True)).hexdigest()
            if not hmac.compare_digest(digest, self.pin):
                raise EngineUnavailable(
                    "search_service_identity", reason_code="search_service_identity"
                )
            connection.request("GET", "/search?" + urlencode({"q": query, "format": "json"}))
            sock.settimeout(remaining(deadline))
            response = connection.getresponse()
            if response.status != 200:
                family = {
                    401: FailureClass.AUTH_REQUIRED,
                    403: FailureClass.ACCESS_DENIED,
                    429: FailureClass.RATE_LIMITED,
                }.get(response.status, FailureClass.ENGINE_UNAVAILABLE)
                raise EngineFailure(
                    "search_service_response",
                    family,
                    reason_code=f"http_{response.status}",
                    upstream_status=response.status,
                )
            raw = bytearray()
            while len(raw) <= MAX_BYTES:
                sock.settimeout(remaining(deadline))
                chunk = response.read1(min(65536, MAX_BYTES + 1 - len(raw)))
                if not chunk:
                    break
                raw.extend(chunk)
            if len(raw) > MAX_BYTES:
                raise EngineCannotRead(
                    "search_response_too_large", reason_code="search_response_too_large"
                )
            return json.loads(raw)
        except (OSError, http.client.HTTPException, ValueError, RecursionError) as exc:
            raise EngineUnavailable(
                "search_service_unavailable", reason_code="search_service_unavailable"
            ) from exc
        finally:
            if watchdog is not None:
                watchdog.cancel()
            connection.close()


def accounting_error(reason):
    return EngineCannotRead(reason, reason_code=reason)


def configured_service():
    """Only an operator-installed receipt for the local build/configuration enables this adapter."""
    path = os.environ.get("WEIR_WEB_SEARCH_QUALIFICATION")
    if not path:
        return None
    try:
        record = json.loads(Path(path).read_text(encoding="utf-8"))
        for name in ("service_build", "service_config", "egress_policy", "ca_file"):
            if digest_file(record[name]) != record[name + "_sha256"]:
                return None
        config = json.loads(Path(record["service_config"]).read_text(encoding="utf-8"))
        if (
            record["gates"] != ["S1", "S2", "S3"]
            or record["qualified"] is not True
            or config["providers"] != record["accounted_providers"]
        ):
            return None
        return LoopbackSearchService(
            config["endpoint"],
            record["certificate_sha256"],
            ssl.create_default_context(cafile=record["ca_file"]),
            config["providers"],
        )
    except (OSError, KeyError, TypeError, ValueError):
        return None


def web_search(acquisition, *, granted, service, profiles, resolver=resolve):
    acquisition.validate()
    r = acquisition.request
    if not granted:
        raise EnginePolicyBlocked("search_source_denied", reason_code="search_source_denied")
    if r.capture_policy != "content":
        raise EnginePolicyBlocked(
            "capture_policy_unsupported", reason_code="capture_policy_unsupported"
        )
    if (
        r.mode != RequestMode.SEARCH
        or r.source != "web"
        or r.auth_context != "none"
        or r.profile_id
        or r.data_class != DataClass.PUBLIC
        or r.url
        or not r.query
        or len(r.query) > 2048
        or re.search(r"(?:^|\s)[!:][^\s]+", r.query)
        or r.constraints
        or r.maximum_depth
    ):
        raise EnginePolicyBlocked("invalid_web_search", reason_code="invalid_web_search")
    if not profiles.complete:
        raise EnginePolicyBlocked(
            "profile_registry_incomplete", reason_code="profile_registry_incomplete"
        )
    source_profile = profiles.resolve(r)
    if source_profile and (
        RequestMode.SEARCH not in source_profile.allowed_modes
        or source_profile.auth_mode == "dedicated_profile"
        or source_profile.retention.get("public_content") in {"metadata_only", "prohibited"}
    ):
        raise EnginePolicyBlocked(
            "capture_policy_unsupported", reason_code="capture_policy_unsupported"
        )
    if service is None:
        service = configured_service()
        if service is None:
            raise EngineUnavailable(
                "search_service_unqualified", reason_code="search_service_unqualified"
            )
    deadline = time.monotonic() + 15
    payload = service.query(r.query, deadline)
    remaining(deadline)
    if not isinstance(payload, dict):
        raise accounting_error("search_accounting_malformed")
    items = payload.get("provider_outcomes")
    if items is None:
        raise accounting_error("search_accounting_incomplete")
    if not isinstance(items, list) or len(items) > 20:
        raise accounting_error("search_accounting_malformed")
    outcomes = {}
    for item in items:
        if not isinstance(item, dict):
            raise accounting_error("search_accounting_malformed")
        provider, outcome = item.get("provider"), item.get("outcome")
        if (
            not isinstance(provider, str)
            or not isinstance(outcome, str)
            or (
                provider not in service.providers or provider in outcomes or outcome not in OUTCOMES
            )
        ):
            raise accounting_error("search_accounting_malformed")
        outcomes[provider] = outcome
    if set(outcomes) != set(service.providers):
        raise accounting_error("search_accounting_incomplete")
    for outcome in outcomes.values():
        if outcome in TERMINAL:
            raise EngineCannotRead(outcome, TERMINAL[outcome], reason_code=outcome)
    unresponsive = payload.get("unresponsive_engines", [])
    if not isinstance(unresponsive, list) or len(unresponsive) > 20:
        raise accounting_error("search_accounting_malformed")
    for entry in unresponsive:
        if (
            not isinstance(entry, list)
            or len(entry) != 2
            or not isinstance(entry[0], str)
            or outcomes.get(entry[0]) != "failed"
        ):
            raise accounting_error("search_accounting_malformed")
        reason = str(entry[1]).strip().lower()
        signals = {
            "captcha": "challenge",
            "access denied": "access_denied",
            "http 403": "access_denied",
            "http 401": "auth_required",
            "http 429": "rate_limited",
            "too many requests": "rate_limited",
        }
        if reason in signals:
            terminal = signals[reason]
            raise EngineCannotRead(terminal, TERMINAL[terminal], reason_code=terminal)
        if reason not in {"timeout", "connection error", "network error", "service unavailable"}:
            raise accounting_error("search_accounting_incomplete")
    if not any(o == "responded" for o in outcomes.values()):
        raise accounting_error("search_all_providers_failed")
    rows = payload.get("results")
    if not isinstance(rows, list):
        raise accounting_error("search_accounting_malformed")
    results = []
    for row in rows[:20]:
        if not isinstance(row, dict) or not isinstance(row.get("url"), str):
            continue
        engines = row.get("engines")
        if (
            not isinstance(engines, list)
            or not engines
            or any(not isinstance(p, str) or outcomes.get(p) != "responded" for p in engines)
        ):
            raise accounting_error("search_accounting_malformed")
        try:
            url = canonical_url(row["url"])
            host, port = target(url, r.allowed_domains)
            profile = profiles.host_profile(host)
            if profile and (
                profile.auth_mode == "dedicated_profile"
                or profile.retention.get("public_content") in {"metadata_only", "prohibited"}
            ):
                continue
            resolver(host, port, deadline)
        except (EnginePolicyBlocked, EngineFailure):
            remaining(deadline)
            continue
        results.append(
            {
                "title": str(row.get("title", ""))[:512],
                "url": url,
                "snippet": str(row.get("content", ""))[:2048],
                "providers": list(dict.fromkeys(engines)),
                "rank": len(results) + 1,
            }
        )
    remaining(deadline)
    return ReaderResult(
        "web-search",
        SOURCE,
        SOURCE,
        {
            "envelope_hash": acquisition.envelope_hash,
            "trust_label": "untrusted_external_content",
            "results": results,
            "results_truncated": len(rows) > 20,
            "provider_outcomes": [{"provider": k, "outcome": v} for k, v in outcomes.items()],
        },
        auth_scope="none",
    )
