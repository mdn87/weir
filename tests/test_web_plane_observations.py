import hashlib
import os
import ssl
import threading
from dataclasses import replace
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest
from weir.browser.locators import LocatorAmbiguousError, LocatorNotFoundError, StaleObservationError
from weir.browser.observation_v2 import ObservationLocatorV2, collect_scoped_observation
from weir.browser.public_render import PublicPlaywrightReader, render_origins
from weir.engines.base import WeirEngineError
from weir.engines.web_search import LoopbackSearchService
from weir.models import RequestMode, WebRequest


def test_search_verifies_live_loopback_peer_before_sending_query(tmp_path):
    import importlib.util
    import time

    spec = importlib.util.spec_from_file_location(
        "owned_tls", Path(__file__).with_name("test_transport_owned.py")
    )
    fixture = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(fixture)
    fixture.make_certs(tmp_path)
    seen = []

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            seen.append(self.path)
            redir = "redirect" in self.path
            self.send_response(302 if redir else 200)
            self.send_header("Location", "https://outside.invalid/private")
            self.end_headers()
            self.wfile.write(b'{"provider_outcomes":[],"results":[]}')

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(tmp_path / "cert.pem", tmp_path / "key.pem")
    server.socket = ctx.wrap_socket(server.socket, server_side=True)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        endpoint = f"https://127.0.0.1:{server.server_port}/search"
        actual = hashlib.sha256(
            ssl.PEM_cert_to_DER_cert((tmp_path / "cert.pem").read_text())
        ).hexdigest()
        client = ssl.create_default_context(cafile=str(tmp_path / "ca.pem"))
        wrong = LoopbackSearchService(endpoint, "0" * 64, client, ["fixture"])
        with pytest.raises(WeirEngineError) as failed:
            wrong.query("never transmitted", time.monotonic() + 4)
        assert failed.value.reason_code == "search_service_identity", repr(failed.value.__cause__)
        assert not seen
        real = LoopbackSearchService(endpoint, actual, client, ["fixture"])
        assert real.query("fixture", time.monotonic() + 4)["results"] == []
        with pytest.raises(WeirEngineError) as stopped:
            real.query("redirect", time.monotonic() + 4)
        assert stopped.value.upstream_status == 302
        assert len(seen) == 2
    finally:
        server.shutdown()
        server.server_close()
        thread.join(2)


def test_public_render_refuses_before_launch_and_intersects_origins():
    from types import SimpleNamespace

    p = SimpleNamespace(render_origins=("https://cdn.example.org", "https://images.example.net"))
    expected = {"https://example.org"}
    assert render_origins("https://example.org/page", [], p) == expected
    assert render_origins("https://example.org/page", ["cdn.example.org"], p) == expected | {
        "https://cdn.example.org"
    }
    req = WebRequest(
        "r", "t", RequestMode.READ, url="https://example.org/", capture_policy="full_evidence"
    )
    with pytest.raises(WeirEngineError, match="capture_policy_unsupported"):
        PublicPlaywrightReader().read(req)
    assert not PublicPlaywrightReader().probe().available


def test_durable_observation_is_bound_to_its_grant_and_current_session(tmp_path):
    from datetime import datetime, timedelta, timezone
    from types import SimpleNamespace

    from weir.browser.models import Observation, SessionState
    from weir.models import ReaderResult, WebCapture
    from weir.persistence import CaptureStore
    from weir.structured_extract import StructuredExtractor, StructuredExtractRequest
    from weir.work_context import WorkContext, WorkContextSource

    now = datetime.now(timezone.utc)
    url = "https://owned.weir.invalid/document"
    ctx = WorkContext.create(
        context_id="work",
        run_id="run",
        correlation_id="req",
        source=WorkContextSource.CALLER,
        created_at=now.isoformat(),
    )
    obs = Observation.create(
        observation_id="obs",
        session_id="session",
        session_revision=1,
        session_epoch=1,
        capture_id="capture",
        captured_at=now.isoformat(),
        url=url,
        title="Owned",
        elements=[],
        accessibility_snapshot="Owned",
        artifact_refs=[],
    )
    store = CaptureStore(tmp_path)
    req = WebRequest("req", "run", RequestMode.READ, url=url)
    result = ReaderResult(
        "playwright", url, url, {"observation": obs.to_dict(), "worker_notes": []}
    )
    cap, _ = store.persist(WebCapture.from_reader_result(result, req, capture_id="capture"), req)
    session = SimpleNamespace(
        state=SessionState.ACTIVE,
        revision=1,
        epoch=1,
        expires_at=(now + timedelta(minutes=5)).isoformat(),
    )
    records = SimpleNamespace(get_session=lambda _: session, work_context=lambda _: ctx)
    query = StructuredExtractRequest(
        "weir-observation:capture", {"type": "object", "properties": {"title": {"type": "string"}}}
    )
    assert (
        StructuredExtractor(store, ctx, sessions=records).structured_extract(query).reason_code
        == "observation_grant_required"
    )
    extract = StructuredExtractor(
        store, ctx, sessions=records, observation_granted=True
    ).structured_extract
    assert extract(query).reason_code == "incomplete_observation"
    store.record_complete_observation(cap, obs)
    assert extract(query).fields == {"title": "Owned"}
    session.epoch += 1
    assert extract(query).reason_code == "stale_observation"


def test_live_scoped_observation_from_owned_frame_and_open_shadow():
    playwright = pytest.importorskip("playwright.sync_api")
    executable = os.environ.get("WEIR_TEST_CHROMIUM")
    if not executable:
        pytest.skip("owned observation control requires a local Chromium executable")
    site = "https://owned.weir.invalid"
    top = """<div><template shadowrootmode="open"><button>Shadow</button></template></div>
           <div><template shadowrootmode="closed"><button>Hidden</button></template></div>
           <button>Again</button><button>Again</button><iframe src="/frame"></iframe>"""
    with playwright.sync_playwright() as pw:
        browser = pw.chromium.launch(executable_path=executable, headless=True)
        try:
            page = browser.new_page()
            page.route(
                "**/*",
                lambda r: r.fulfill(
                    body="<button>Frame</button>" if r.request.url.endswith("/frame") else top,
                    content_type="text/html",
                ),
            )
            page.goto(site, wait_until="load")
            b = ("owned", 3, 1)
            result = collect_scoped_observation(
                page, current_binding=lambda: b, allowed_origins={site}
            )
            assert result.complete
            by_name = {e.name: e for e in result.elements}
            assert by_name["Frame"].scope[-1].kind == "frame"
            assert by_name["Shadow"].scope[-1].kind == "open_shadow"
            selected = ObservationLocatorV2(by_name["Shadow"].scope, "button", "Shadow")
            args = dict(session_id="owned", revision=3, epoch=1)
            assert result.resolve(selected, **args) == by_name["Shadow"]
            assert "Hidden" not in by_name
            with pytest.raises(LocatorNotFoundError):
                result.resolve(
                    ObservationLocatorV2(by_name["Shadow"].scope, "button", "Hidden"), **args
                )
            with pytest.raises(LocatorAmbiguousError):
                result.resolve(
                    ObservationLocatorV2(by_name["Again"].scope, "button", "Again"), **args
                )
            with pytest.raises(StaleObservationError):
                result.resolve(selected, **{**args, "epoch": 2})
            with pytest.raises(WeirEngineError, match="incomplete_observation"):
                replace(result, complete=False).resolve(selected, **args)
            with pytest.raises(WeirEngineError, match="frame_origin_denied"):
                collect_scoped_observation(page, current_binding=lambda: b, allowed_origins=set())
        finally:
            browser.close()
