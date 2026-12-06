import pytest
from weir.engines.base import WeirEngineError
from weir.engines.html_content import representation
from weir.engines.pinned_http import Response, canonical_url, fetch, public_address


@pytest.mark.parametrize(
    "raw",
    [
        "http://127.1/",
        "http://0x7f000001/",
        "http://%31.example/",
        "https://user@example.org/",
        "https://example.org/%2e%2e/x",
    ],
)
def test_ambiguous_urls_rejected(raw):
    with pytest.raises(WeirEngineError):
        canonical_url(raw)


@pytest.mark.parametrize(
    "addr",
    [
        "::ffff:127.0.0.1",
        "64:ff9b::a00:1",
        "2002:7f00:1::",
        "224.0.0.1",
        "100.64.0.1",
        "192.0.2.1",
        "ff02::1",
    ],
)
def test_nonpublic_and_transition_addresses(addr):
    assert not public_address(addr)


def parse(body, status=200, media="text/html", mode="article_markdown"):
    pytest.importorskip("lxml")
    return representation(
        Response(status, {"content-type": media}, body.encode()),
        "https://fixture.invalid/start",
        mode,
        "http-html",
    )


def test_markdown_preserves_ordered_list_numbers_and_nesting():
    content, _ = parse(
        '<article><ol start="9"><li>First<ul><li>Nested</li></ul></li>'
        '<li><code>second</code></li></ol></article>'
    )
    assert content["markdown"].splitlines() == ["9. First", "   - Nested", "10. `second`"]


def test_markdown_preserves_explicit_and_reversed_item_numbers():
    content, _ = parse(
        '<article><ol reversed><li>Third</li><li value="7">Seventh</li>'
        '<li value="invalid">Sixth</li></ol></article>'
    )
    assert content["markdown"].splitlines() == ["3. Third", "7) Seventh", "6. Sixth"]


def test_markdown_preserves_table_cell_markup_and_row_headings():
    content, _ = parse(
        "<article><table><thead><tr><th>Field</th><th>Value</th></tr></thead><tbody>"
        '<tr><th scope="row"><a href="/docs">Docs</a></th><td><code>a|b</code></td></tr>'
        "<tr><td>Command</td><td><code>use `x` now</code></td></tr>"
        "</tbody></table></article>"
    )
    assert content["markdown"].splitlines() == [
        "| Field | Value |",
        "| --- | --- |",
        r"| [Docs](https://fixture.invalid/docs) | `a\|b` |",
        "| Command | ``use `x` now`` |",
    ]


def test_markdown_keeps_every_data_row_in_a_headerless_table():
    content, _ = parse(
        "<article><table><caption>Counts</caption><tr><td>One</td></tr>"
        "<tr><td>Two</td><td>Extra</td></tr></table></article>"
    )
    assert content["markdown"].splitlines() == [
        "Counts", "", "|  |  |", "| --- | --- |", "| One |", "| Two | Extra |",
    ]


def test_classification_preserves_valid_json_and_served_html():
    assert parse('"<html>literal</html>"', media="application/json")[0]["json"].startswith("<html>")
    content, title = parse(
        "<html><title>City</title><article><h1>City</h1><p>Bridge opened.</p></article></html>",
        media="application/json",
    )
    assert content["markdown"] == "# City\n\nBridge opened."
    assert title == "City"


@pytest.mark.parametrize(
    ("body", "status", "reason"),
    [
        ("<main><form><input type=password></form></main>", 200, "dedicated_sign_in"),
        ("<form id=challenge-form><input name=captcha></form>", 503, "challenge"),
        (
            "<div id=__next>Loading...</div><script src='/_next/static/a.js'></script>",
            200,
            "javascript_required",
        ),
        ("<main>Loading...</main>", 200, "inconclusive"),
        ("<article><p>A real paragraph.</p></article>", 404, "http_404"),
        ("<article><p>A real paragraph.</p></article>", 206, "partial_response"),
    ],
)
def test_denials_shells_and_errors(body, status, reason):
    with pytest.raises(WeirEngineError) as failure:
        parse(body, status)
    assert failure.value.reason_code == reason
    assert failure.value.upstream_status == status


def test_article_with_sign_in_widget_is_readable():
    data, _ = parse(
        "<article><p>A challenge is discussed here.</p></article>"
        "<aside><form><input type=password></form></aside>"
    )
    assert "discussed" in data["markdown"]


def test_only_commerce_accepts_a_product_without_prose():
    doc = (
        '<script type="application/ld+json">{"@type":"Product","sku":"202",'
        '"offers":{"price":"12.35"}}</script>'
    )
    with pytest.raises(WeirEngineError):
        parse(doc)
    data, _ = parse(doc, mode="preserve_commerce_fields")
    assert data["commerce_fields"]["sku"] == "202"
    assert data["trust_label"] == "untrusted_publisher_data"


def test_redirect_limit_prevents_contact_at_hop_six():
    calls = []

    def send(url, *_):
        calls.append(url)
        return Response(302, {"location": f"/{len(calls)}"}, b"")

    with pytest.raises(WeirEngineError, match="redirect_limit"):
        fetch(
            "https://fixture.invalid/start",
            [],
            "",
            lambda *args: None,
            resolver=lambda *args: "1.1.1.1",
            send=send,
        )
    assert len(calls) == 6
