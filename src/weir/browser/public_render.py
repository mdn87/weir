"""Admission for the public observer, pending independent host containment."""

from urllib.parse import urlsplit

from weir.engines.base import EnginePolicyBlocked, EngineProbe, EngineUnavailable, ReaderEngine
from weir.engines.pinned_http import canonical_url


def render_origins(final_url, allowed_domains, profile):
    final = urlsplit(canonical_url(final_url))
    origins = {f"{final.scheme}://{final.netloc}"}
    for origin in profile.render_origins if profile else ():
        host = urlsplit(origin).hostname
        if any(host == d or host.endswith("." + d) for d in allowed_domains):
            origins.add(origin)
    return frozenset(origins)


class PublicPlaywrightReader(ReaderEngine):
    id = "playwright-public"

    def probe(self):
        return EngineProbe(self.id, False, detail="public_render_unqualified")

    def read(self, request):
        if request.capture_policy == "full_evidence":
            raise EnginePolicyBlocked(
                "capture_policy_unsupported", reason_code="capture_policy_unsupported"
            )
        raise EngineUnavailable(
            "public_render_unqualified", reason_code="public_render_unqualified"
        )
