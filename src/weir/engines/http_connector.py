from __future__ import annotations

import json
import time
from urllib.parse import parse_qsl, urlsplit, urlunsplit

from weir.engines import pinned_http as http
from weir.engines.base import EngineFailure, EngineProbe, EngineUnavailable, ReaderEngine
from weir.engines.html_content import representation
from weir.models import ReaderResult, RequestMode, WebRequest

MAX_RESPONSE_BYTES = http.MAX_BYTES
USER_AGENT = http.USER_AGENT


def check_target_policy(url: str, allowed_domains: list[str]) -> None:
    host, port = http.target(url, allowed_domains)
    http.resolve(host, port, time.monotonic() + http.TIME_LIMIT)


class HttpConnector(ReaderEngine):
    """Identified, pinned HTTP for public API/feed representations and static HTML."""

    id = "http"

    def __init__(
        self,
        *,
        profiles=None,
        qualification=http.qualified,
        resolver=http.resolve,
        transfer=http.transfer,
        reserve=None,
    ):
        self.profiles = profiles
        self.qualification = qualification
        self.resolver = resolver
        self.transfer = transfer
        self.reserve = reserve

    def probe(self) -> EngineProbe:
        try:
            self.qualification()
        except EngineUnavailable as exc:
            return EngineProbe(self.id, False, detail=exc.reason_code)
        return EngineProbe(self.id, True, version="curl_cffi/0.17.0")

    def read(self, request: WebRequest) -> ReaderResult:
        from weir.profiles import SiteProfileRegistry

        result, _ = self.acquire(request, self.profiles or SiteProfileRegistry.installed())
        return result

    def acquire(self, request, profiles, qualification=None):
        request.validate()
        if request.mode != RequestMode.READ or not request.url:
            raise EngineFailure("HTTP requires a read URL")
        ca, _ = qualification or self.qualification()

        def policy(start, url, index):
            return profiles.public_decision(request, start, url, index)

        response, hops = http.fetch(
            request.url,
            request.allowed_domains,
            ca,
            policy,
            resolver=self.resolver,
            send=self.transfer,
            reserve=self.reserve,
        )
        start = urlsplit(hops[0][0])
        observed, decision, _ = hops[-1]
        final = urlsplit(observed)
        introduced_query = any(
            urlsplit(url).query and urlsplit(url).query != start.query for url, _, _ in hops[1:]
        )
        redacted = bool(final.query and final.query != start.query)
        public_url = urlunsplit(final._replace(query="")) if redacted else observed
        content, title = representation(response, public_url, decision["mode"], self.id)
        if introduced_query:
            published = json.dumps([content, title], ensure_ascii=False)
            for hop, _, _ in hops[1:]:
                query = urlsplit(hop).query
                if (
                    query
                    and query != start.query
                    and (
                        query in published
                        or any(len(v) >= 8 and v in published for _, v in parse_qsl(query))
                    )
                ):
                    raise http.blocked("sensitive_redirect_target")
        diagnostics = {
            "bytes": len(response.body),
            "redirect_count": len(hops) - 1,
            "final_query_redacted": redacted,
        }
        return (
            ReaderResult(
                self.id,
                hops[0][0],
                public_url,
                content,
                title=title,
                http_status=response.status,
                engine_version="curl_cffi/0.17.0",
                auth_scope="none",
                diagnostics=diagnostics,
            ),
            (hops, introduced_query),
        )


class HtmlConnector(HttpConnector):
    id = "http-html"
