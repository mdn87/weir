import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace

import pytest
from weir.broker import AcquisitionBroker, AcquisitionFailed
from weir.client import InProcessWeirClient
from weir.engines import pinned_http as http
from weir.engines.base import EnginePolicyBlocked, WeirEngineError
from weir.engines.http_connector import HtmlConnector
from weir.engines.web_search import web_search
from weir.evidence import AcquisitionEnvelope
from weir.http_cache import freshness
from weir.models import RequestMode, WebRequest
from weir.persistence import CacheIntegrityError, CaptureStore, FileCaptureCache
from weir.router import EngineRegistry
from weir.structured_extract import StructuredExtractRequest
from weir.work_context import WorkContext, WorkContextSource

from weir.profiles import SiteProfile, SiteProfileRegistry


def envelope(
    url="https://article.fixture.invalid/start", *, policy="content", query=None, ident="request"
):
    req = WebRequest(
        ident,
        "run",
        RequestMode.SEARCH if query else RequestMode.READ,
        url=None if query else url,
        query=query,
        source="web" if query else None,
        capture_policy=policy,
    )
    ctx = WorkContext.create(
        context_id="work",
        run_id="run",
        correlation_id=ident,
        source=WorkContextSource.CALLER,
        created_at="2026-01-01T00:00:00Z",
    )
    return AcquisitionEnvelope.create(work_context=ctx, request=req)


def profiles(mode="article_markdown", retention="content_hash_and_capture"):
    registry = SiteProfileRegistry.installed()
    fixture = SiteProfile.from_dict(
        {
            "contract_version": "0.1",
            "id": "fixture",
            "domains": ["dest.fixture.invalid"],
            "preferred_engines": ["http-html"],
            "auth_mode": "none",
            "allowed_modes": ["read"],
            "public_redirect_paths": ["/public"],
            "extraction_mode": mode,
            "retention": {"public_content": retention},
        }
    )
    return SiteProfileRegistry([*registry.all(), fixture], complete=True)


def broker(root, routes, *, registry=None, ttl=300):
    from weir.persistence import CachePolicy

    def send(url, *_):
        return routes(url) if callable(routes) else routes[url]

    engine = HtmlConnector(
        qualification=lambda: ("owned", {"build": "test-fixture"}),
        resolver=lambda *_: "192.0.2.1",
        transfer=send,
    )
    store = CaptureStore(root)
    return AcquisitionBroker(
        EngineRegistry([engine]),
        registry or profiles(),
        store,
        FileCaptureCache(root / "cache"),
        CachePolicy(read_ttl_seconds=ttl),
    )


START = "https://article.fixture.invalid/start"
DEST = "https://dest.fixture.invalid"
HTML = b"<article><p>Short valid article.</p></article>"
FRESH = {"cache-control": "public,max-age=60", "content-type": "text/html"}


def test_shared_hit_verifies_immutable_proof_and_registry(tmp_path):
    pytest.importorskip("lxml")
    calls = []

    def send(url):
        calls.append(url)
        return (
            http.Response(302, {**FRESH, "location": DEST + "/start"}, b"")
            if url == START
            else http.Response(200, FRESH, HTML)
        )

    app = broker(tmp_path, send)
    first = app.read(envelope())
    hit = app.read(envelope(ident="second"))
    assert hit.cache.status == "hit" and hit.capture.capture_id == first.capture.capture_id
    assert len(calls) == 2
    proven = next((tmp_path / "cache").rglob(first.capture.capture_id + ".json"))
    assert "/start" not in proven.read_text()
    app.profiles = profiles(mode="preserve_commerce_fields")
    assert app.read(envelope()).cache.status == "miss" and len(calls) == 4
    app.profiles = profiles()
    proven.write_bytes(b"{}")
    with pytest.raises(CacheIntegrityError):
        app.read(envelope())
    assert len(calls) == 4


def test_query_redaction_sensitive_paths_and_retention(tmp_path):
    pytest.importorskip("lxml")
    locations = {
        START: http.Response(302, {**FRESH, "location": DEST + "/public?key=private-marker"}, b""),
        DEST + "/public?key=private-marker": http.Response(200, FRESH, HTML),
    }
    app = broker(tmp_path / "allowed", locations)
    assert app.read(envelope()).capture.final_url == DEST + "/public"
    assert app.read(envelope()).cache.status != "hit"
    assert not any(
        b"private-marker" in p.read_bytes()
        for p in (tmp_path / "allowed").rglob("*")
        if p.is_file()
    )
    locations[START] = http.Response(302, {"location": DEST + "/undeclared-capability"}, b"")
    app = broker(tmp_path / "blocked", locations)
    with pytest.raises(AcquisitionFailed) as stopped:
        app.read(envelope())
    assert stopped.value.reason_code == "sensitive_redirect_target"
    assert not (tmp_path / "blocked").exists()
    locations[START] = http.Response(302, {"location": DEST + "/public?key=private-marker"}, b"")
    app.profiles = profiles(retention="metadata_only")
    with pytest.raises(AcquisitionFailed) as stopped:
        app.read(envelope())
    assert stopped.value.reason_code == "retention_conflict"
    result = app.read(envelope(policy="metadata"))
    assert result.capture.content is None and result.evidence_reference.artifact_ref is None
    assert not (tmp_path / "blocked/artifacts").exists()


@pytest.mark.parametrize(
    "headers",
    [
        {"cache-control": "private,max-age=10"},
        {"age": "11", "cache-control": "max-age=10"},
        {"set-cookie": "id=private", "cache-control": "public,max-age=9"},
        {"vary": "Origin", "cache-control": "max-age=9"},
        {},
        {"cache-control": "max-age=no"},
    ],
)
def test_freshness_disallows_unsafe_reuse(headers):
    assert freshness(headers, time.time()) == 0


def test_publication_is_recoverable_with_concurrent_writers(tmp_path, monkeypatch):
    pytest.importorskip("lxml")
    app = broker(tmp_path, {START: http.Response(200, FRESH, HTML)})

    def acquire(i):
        return app.read(envelope(ident="req-" + str(i)))

    with monkeypatch.context() as patched:

        def stop(*_):
            raise OSError("fixture stopped before publication")

        patched.setattr("weir.http_cache._replace_json", stop)
        assert acquire(1).cache.status == "miss"
        assert not list((tmp_path / "cache").rglob("index/*.json"))
    with ThreadPoolExecutor(max_workers=2) as pool:
        list(pool.map(acquire, (2, 3)))
    restart = broker(tmp_path, lambda *_: pytest.fail("contact on cache hit"))
    assert restart.read(envelope()).cache.status == "hit"


def test_incomplete_registry_stops_before_dns_or_cache(tmp_path):
    app = broker(tmp_path, lambda *_: pytest.fail("network"), registry=SiteProfileRegistry())
    with pytest.raises(EnginePolicyBlocked) as caught:
        app.read(envelope())
    assert caught.value.reason_code == "profile_registry_incomplete"
    assert not list(tmp_path.iterdir())


def test_redirect_added_query_reflected_by_publisher_stays_out_of_evidence(tmp_path):
    pytest.importorskip("lxml")
    app = broker(
        tmp_path,
        {
            START: http.Response(302, {"location": DEST + "/public?k=private-fixture-value"}, b""),
            DEST + "/public?k=private-fixture-value": http.Response(
                200, FRESH, b"<article><p>Copy private-fixture-value</p></article>"
            ),
        },
    )
    with pytest.raises(AcquisitionFailed) as refused:
        app.read(envelope())
    assert refused.value.reason_code == "sensitive_redirect_target"
    assert not list(tmp_path.iterdir())


class OwnedService:
    def __init__(self, providers, payload):
        self.providers = providers
        self.payload = payload
        self.calls = 0

    def query(self, query, deadline):
        self.calls += 1
        return self.payload


def test_partial_all_failed_and_unresponsive_provider_signals():
    payload = {
        "provider_outcomes": [
            {"provider": "a", "outcome": "responded"},
            {"provider": "b", "outcome": "failed"},
        ],
        "results": [
            {
                "title": "Owned",
                "url": "https://fixture.invalid/",
                "engines": ["a"],
                "content": "Example",
            }
        ],
        "unresponsive_engines": [["b", "timeout"]],
        "answers": ["never persisted"],
    }
    got = search(OwnedService(["a", "b"], payload)).content
    assert got["results"][0]["providers"] == ["a"] and "answers" not in got
    payload["provider_outcomes"][0]["outcome"] = "failed"
    with pytest.raises(WeirEngineError, match="search_all_providers_failed"):
        search(OwnedService(["a", "b"], payload))
    payload["unresponsive_engines"] = [["b", "CAPTCHA"]]
    with pytest.raises(WeirEngineError, match="challenge"):
        search(OwnedService(["a", "b"], payload))


def search(service, **kw):
    return web_search(
        envelope(query="owned query"),
        granted=True,
        service=service,
        profiles=profiles(),
        resolver=lambda *_: "1.1.1.1",
        **kw,
    )


@pytest.mark.parametrize(
    "last,reason",
    [
        ("challenge", "challenge"),
        ("rate_limited", "rate_limited"),
        ("access_denied", "access_denied"),
        ("auth_required", "auth_required"),
    ],
)
def test_twentieth_provider_can_stop_entire_search(last, reason):
    providers = [f"p{i}" for i in range(20)]
    outcomes = [{"provider": p, "outcome": "responded"} for p in providers]
    outcomes[-1]["outcome"] = last
    with pytest.raises(WeirEngineError) as caught:
        search(OwnedService(providers, {"provider_outcomes": outcomes, "results": []}))
    assert caught.value.reason_code == reason


@pytest.mark.parametrize(
    "rows,reason",
    [
        ([], "search_accounting_incomplete"),
        (["x"], "search_accounting_malformed"),
        (["a", "a"], "search_accounting_malformed"),
        (["a"] * 21, "search_accounting_malformed"),
    ],
)
def test_web_search_accounts_for_every_dispatched_provider(rows, reason):
    with pytest.raises(WeirEngineError) as caught:
        search(
            OwnedService(
                ["a"],
                {
                    "provider_outcomes": [{"provider": p, "outcome": "responded"} for p in rows],
                    "results": [],
                },
            )
        )
    assert caught.value.reason_code == reason


def test_search_binds_result_to_exact_envelope_and_refuses_unsupported(tmp_path):
    service = OwnedService(
        ["fixture"],
        {"provider_outcomes": [{"provider": "fixture", "outcome": "responded"}], "results": []},
    )
    store = CaptureStore(tmp_path)
    app = AcquisitionBroker(
        store=store, profiles=profiles(), web_search_granted=True, web_search_service=service
    )
    client = InProcessWeirClient(app, store)
    a, b = envelope(query="first"), envelope(query="second")
    first, second = client.search(a), client.search(b)
    assert first.capture.content != second.capture.content
    with pytest.raises(ValueError):
        replace(first, acquisition=b).validate()
    restarted = CaptureStore(tmp_path)
    assert (
        restarted.materialize_evidence(first.evidence_reference)["envelope_hash"] == a.envelope_hash
    )
    materialized = client.materialize_evidence(first.evidence_reference_ref)
    assert materialized.verify_web_search(a) == first.capture.content
    with pytest.raises(ValueError):
        materialized.verify_web_search(b)
    for policy in ("metadata", "full_evidence"):
        with pytest.raises(WeirEngineError, match="capture_policy_unsupported"):
            client.search(envelope(query="x", policy=policy))
    app.web_search_granted = False
    with pytest.raises(WeirEngineError, match="search_source_denied"):
        client.search(a)
    assert service.calls == 2
    extractor = client.extraction_for(a.work_context)
    schema = {
        "type": "object",
        "required": ["results"],
        "properties": {"results": {"type": "array", "items": {"type": "string"}}},
    }
    query = StructuredExtractRequest(first.evidence_reference_ref, schema)
    out = extractor.structured_extract(query)
    assert (
        out.status == "completed"
        and out.fields == {"results": []}
        and out.source_digest == first.capture.content_hash
    )
    assert (
        extractor.structured_extract(replace(query, claim_scope="all_results")).reason_code
        == "claim_scope_unsupported"
    )
    assert (
        extractor.structured_extract(
            replace(query, schema={"$ref": "https://example.invalid/"})
        ).reason_code
        == "schema_unsupported"
    )
    foreign = client.extraction_for(envelope(ident="foreign").work_context)
    assert foreign.structured_extract(query).reason_code == "work_context_mismatch"


def test_structured_extract_checks_schema_size_metadata_and_partial_sources(tmp_path):
    pytest.importorskip("lxml")
    app = broker(tmp_path, {START: http.Response(200, FRESH, HTML)})
    req = envelope()
    client = InProcessWeirClient(app, app.store)
    extraction = client.extraction_for(req.work_context)
    source = client.read(req).evidence_reference_ref
    query = StructuredExtractRequest(
        source, {"type": "object", "properties": {"markdown": {"type": "string"}}}
    )
    assert "article" in extraction.structured_extract(query).fields["markdown"]
    oversized = {"type": "object", "properties": {("x" * 17000): {"type": "string"}}}
    wide = {"type": "object", "properties": {str(i): {"type": "integer"} for i in range(65)}}
    nested = {"type": "string"}
    for _ in range(16):
        nested = {"type": "array", "items": nested}
    for schema in (oversized, wide, nested):
        assert extraction.structured_extract(replace(query, schema=schema)).status == "failed"
    meta = client.read(envelope(policy="metadata"))
    assert (
        extraction.structured_extract(
            replace(query, source=meta.evidence_reference_ref)
        ).reason_code
        == "metadata_only"
    )

    large = broker(
        tmp_path / "large",
        {START: http.Response(200, FRESH, b"<article><p>" + b"x" * 1000 + b"</p></article>")},
    )
    large.max_capture_bytes = 256
    cropped = large.read(req)
    limited = InProcessWeirClient(large, large.store).extraction_for(req.work_context)
    assert limited.structured_extract(
        replace(query, source=cropped.evidence_reference_ref)
    ).partial_marker
