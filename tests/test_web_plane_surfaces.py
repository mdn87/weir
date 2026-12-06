import contextlib
import gzip
import io
import json
import socket
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock

import pytest
from jsonschema import Draft202012Validator
from weir.broker import AcquisitionBroker, AcquisitionFailed
from weir.cli import main
from weir.client import HttpWeirClient, InProcessWeirClient, WeirClientError
from weir.engines import pinned_http as http
from weir.engines.base import EngineUnavailable, WeirEngineError
from weir.engines.ebay_connector import MAX_BODY_BYTES, MAX_ERROR_BYTES, _bounded_response
from weir.engines.http_connector import HtmlConnector
from weir.evidence import AcquisitionEnvelope
from weir.models import DataClass, RequestMode, WebRequest
from weir.persistence import CaptureStore
from weir.router import EngineRegistry
from weir.service import ACQUISITION_READ_SCOPE, ClientCredential, ClientRegistry, WeirService
from weir.work_context import WorkContext, WorkContextSource


def test_mixed_dns_and_lookup_deadline(monkeypatch):
    def mixed(*args, **kwargs):
        return [(0, 0, 0, "", ("1.1.1.1", 80)), (0, 0, 0, "", ("127.0.0.1", 80))]

    monkeypatch.setattr(socket, "getaddrinfo", mixed)
    with pytest.raises(WeirEngineError, match="nonpublic_address"):
        http.resolve("fixture.invalid", 80, time.monotonic() + 1)
    finish = threading.Event()
    monkeypatch.setattr(socket, "getaddrinfo", lambda *_, **kw: finish.wait(2))
    try:
        with pytest.raises(WeirEngineError) as timeout:
            http.resolve("fixture.invalid", 80, time.monotonic() + 0.04)
        assert timeout.value.reason_code == "deadline"
    finally:
        finish.set()


def test_decoded_byte_limit_and_terminal_headers(tmp_path):
    pytest.importorskip("curl_cffi")
    requests = []

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            requests.append(self.path)
            if self.path == "/denied":
                self.send_response(403)
                self.send_header("Content-Length", "100000000")
                self.end_headers()
                return
            size = http.MAX_BYTES + (1 if self.path == "/over" else 0)
            body = gzip.compress(b"a" * size)
            self.send_response(200)
            self.send_header("Content-Encoding", "gzip")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    base = f"http://owned.weir.invalid:{srv.server_port}"
    try:

        def get(path):
            return http.transfer(base + path, "127.0.0.1", "", time.monotonic() + 5)

        assert len(get("/exact").body) == http.MAX_BYTES
        for path, reason in (("/over", "response_too_large"), ("/denied", "http_403")):
            with pytest.raises(WeirEngineError) as error:
                get(path)
            assert error.value.reason_code == reason
        assert requests == ["/exact", "/over", "/denied"]
    finally:
        srv.shutdown()
        srv.server_close()
        thread.join(2)


def test_api_feed_golden_and_streaming_html():
    from weir.engines.html_content import representation
    from weir.models import ReaderResult, WebCapture

    pytest.importorskip("lxml")
    url = "https://fixture.invalid/doc"
    req = WebRequest("req", "run", RequestMode.READ, url=url)
    for kind, raw, shape in [
        ("application/json", b'{"a":1}', {"content_type": "application/json", "json": {"a": 1}}),
        (
            "application/rss+xml",
            b"<rss>feed</rss>",
            {"content_type": "application/rss+xml", "text": "<rss>feed</rss>"},
        ),
    ]:
        content, _ = representation(
            http.Response(200, {"content-type": kind}, raw), url, "article_markdown", "http"
        )
        assert content == shape
        cap = WebCapture.from_reader_result(ReaderResult("http", url, url, content), req)
        path = Path(__file__).resolve().parents[1] / "contracts/web-capture.schema.json"
        Draft202012Validator(json.loads(path.read_bytes())).validate(cap.to_dict())
    raw = b"""<body><article><h1>Article</h1><template id="B:0"></template>
      <p><a href="/read">Read</a></p><pre><code>print(1)</code></pre>
      <table><tr><th>X</th></tr><tr><td>One</td></tr></table><ul><li>List</li></ul></article>
      <div hidden id="S:0"><p>Placed.</p></div><script>$RC("B:0","S:0")</script>
      <template><p>Not published.</p></template></body>"""
    content, _ = representation(
        http.Response(200, {"content-type": "text/html"}, raw), url, "article_markdown", "http-html"
    )
    text = content["markdown"]
    for part in (
        "# Article",
        "Placed.",
        "[Read](https://fixture.invalid/read)",
        "\n```\nprint(1)\n```",
        "| X |\n| --- |",
        "- List",
    ):
        assert part in text
    assert "Not published." not in text


def test_ebay_response_bounds():
    for status, ceiling in ((200, MAX_BODY_BYTES), (400, MAX_ERROR_BYTES)):
        assert len(_bounded_response(io.BytesIO(b"x" * ceiling), status)[1]) == ceiling
        with pytest.raises(WeirEngineError):
            _bounded_response(io.BytesIO(b"x" * (ceiling + 1)), status)


def test_failed_qualification_and_disabled_probes_never_launch(monkeypatch):
    monkeypatch.delenv("WEIR_HTTP_QUALIFICATION", raising=False)
    with mock.patch("subprocess.Popen", side_effect=AssertionError("unexpected launch")):
        for name, why in (
            ("oc", "engine_retired"),
            ("agent-browser-read", "browser_unqualified"),
            ("playwright-public", "public_render_unqualified"),
        ):
            assert EngineRegistry().get(name).probe().detail == why
        assert EngineRegistry().get("http").probe().detail in {
            "transport_unavailable",
            "transport_unqualified",
        }


def test_removed_readers_cannot_hit_legacy_cache_or_resolve_dns(tmp_path):
    from weir.persistence import FileCaptureCache

    req = WebRequest("req", "run", RequestMode.READ, url="https://fixture.invalid/")
    broker = AcquisitionBroker(
        store=CaptureStore(tmp_path), cache=FileCaptureCache(tmp_path / "cache")
    )
    with (
        mock.patch("socket.getaddrinfo", side_effect=AssertionError("unexpected DNS")),
        mock.patch.object(
            broker.cache, "get", side_effect=AssertionError("reused retired capture")
        ),
    ):
        for engine in ("oc", "agent-browser-read", "playwright-public"):
            with pytest.raises(EngineUnavailable):
                broker._legacy_read_for_cli(req, engine)
    assert not list(tmp_path.iterdir())


def test_owned_cli_client_and_http_preserve_status(tmp_path, monkeypatch):
    from weir.service import WeirServiceApplication

    url = "https://fixture.invalid/"
    calls = []

    def denied(*args):
        calls.append(args[0])
        return http.Response(429, {}, b"private marker")

    eng = HtmlConnector(
        qualification=lambda: ("", {"owned": True}),
        resolver=lambda *_: "127.0.0.1",
        transfer=denied,
    )
    store = CaptureStore(tmp_path)
    broker = AcquisitionBroker(EngineRegistry([eng]), store=store)
    monkeypatch.setattr("weir.cli._broker", lambda *args, **kw: broker)
    error = io.StringIO()
    with contextlib.redirect_stderr(error):
        assert main(["read", url]) == 2
    assert json.loads(error.getvalue())["upstream_status"] == 429
    trusted = InProcessWeirClient(broker, store)
    ctx = WorkContext.create(
        context_id="context",
        run_id="run",
        correlation_id="req",
        source=WorkContextSource.CALLER,
        created_at="2026-01-01T00:00:00Z",
    )
    a = AcquisitionEnvelope.create(
        work_context=ctx, request=WebRequest("req", "run", RequestMode.READ, url=url)
    )
    with pytest.raises(AcquisitionFailed) as stopped:
        trusted.read(a)
    assert stopped.value.reason_code == "http_429"
    secret = "owned-fixture-credential-of-sufficient-length"
    clients = ClientRegistry(
        [
            ClientCredential(
                "fixture",
                secret,
                frozenset({ACQUISITION_READ_SCOPE}),
                frozenset({DataClass.PUBLIC}),
            )
        ]
    )
    with WeirService(WeirServiceApplication(trusted, clients)) as service:
        host, port = service.address
        client = HttpWeirClient(f"http://{host}:{port}", "fixture", secret)
        with pytest.raises(WeirClientError) as caught:
            client.read(a)
        assert (caught.value.reason_code, caught.value.status, caught.value.upstream_status) == (
            "http_429",
            502,
            429,
        )
    assert calls == [url] * 3
    assert not list(tmp_path.iterdir())


def test_benchmark_jsonl_reports_the_reason_and_stops_after_denial(tmp_path):
    from http import HTTPStatus

    from weir.bench import BenchTask, run_benchmark

    calls = []

    def denied(url, *_):
        calls.append(url)
        return http.Response(HTTPStatus.TOO_MANY_REQUESTS, {}, b"private fixture body")

    reader = HtmlConnector(
        qualification=lambda: ("", {"owned": True}),
        resolver=lambda *_: "127.0.0.1",
        transfer=denied,
    )
    task = BenchTask("owned", "https://fixture.invalid/article")
    path, _ = run_benchmark([reader, reader], [task], tmp_path, "owned-benchmark")
    output = path.read_text(encoding="utf-8")
    failure, skipped = (json.loads(line) for line in output.splitlines())

    assert calls == [task.url]
    assert (failure["failure_class"], failure["reason_code"], failure["upstream_status"]) == (
        "rate_limited", "http_429", 429
    )
    assert failure["failure_detail"] == failure["reason_code"]
    assert (skipped["verdict"], skipped["reason_code"]) == ("skipped", "prior_terminal_outcome")
    assert "private fixture body" not in output
