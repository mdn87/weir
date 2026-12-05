"""Bounded, inert HTML classification and extraction for anonymous reads."""

from __future__ import annotations

import json
import re
from email.message import Message
from urllib.parse import urljoin, urlsplit

from weir.engines.base import EngineCannotRead, FailureClass
from weir.engines.pinned_http import DENIALS

_HTML = re.compile(
    r"^\s*(?:<!--.*?-->\s*)*(?:<!doctype\s+html\b|<(?:html|head|body|article|main|div|form|script)\b)",
    re.I | re.S,
)
_PLACEMENT = re.compile(r'^\s*\$RC\(\s*"(B:[\w-]{1,64})"\s*,\s*"(S:[\w-]{1,64})"\s*\)\s*;?\s*$')
_WAIT = re.compile(
    r"^(?:(?:please\s+)?(?:wait|loading)(?:\s+(?:content|page))?"
    r"|enable javascript(?: to continue)?)[.!…\s]*$",
    re.I,
)
_BLOCK = {
    "article",
    "section",
    "div",
    "main",
    "p",
    "header",
    "blockquote",
    "ul",
    "ol",
    "table",
    "thead",
    "tbody",
    "footer",
}


def failure(reason, status, family=FailureClass.CANNOT_READ):
    return EngineCannotRead(reason, family, reason_code=reason, upstream_status=status)


def text_of(node):
    return " ".join(" ".join(node.itertext()).split())


def _markdown(node, base):
    tag = node.tag
    if not isinstance(tag, str):
        return ""
    if tag == "pre":
        value = "".join(node.itertext()).strip("\n")
        fence = "`" * max(3, 1 + max((len(v) for v in re.findall(r"`+", value)), default=0))
        return "\n\n" + fence + "\n" + value + "\n" + fence + "\n\n"
    inner = re.sub(r"\s+", " ", node.text or "")
    for child in node:
        inner += _markdown(child, base) + re.sub(r"\s+", " ", child.tail or "")
    if re.fullmatch("h[1-6]", tag):
        return "\n\n" + "#" * int(tag[1]) + " " + inner.strip() + "\n\n"
    if tag == "a":
        try:
            href = urljoin(base, node.get("href", ""))
            allowed = urlsplit(href).scheme in {"http", "https"}
        except ValueError:
            allowed = False
        if inner.strip() and allowed:
            return "[" + inner.strip() + "](" + href.replace(")", "%29") + ")"
    if tag == "li":
        return "\n- " + inner.strip() + "\n"
    if tag == "br":
        return "\n"
    if tag == "code":
        return "`" + inner.strip() + "`"
    if tag == "tr":
        cells = [text_of(c).replace("|", "\\|") for c in node if c.tag in {"td", "th"}]
        row = "| " + " | ".join(cells) + " |"
        if any(c.tag == "th" for c in node):
            row += "\n| " + " | ".join("---" for _ in cells) + " |"
        return row + "\n"
    return "\n\n" + inner.strip() + "\n\n" if tag in _BLOCK else inner


def _commerce(doc):
    fields = {}

    def record(name, value):
        if (
            isinstance(value, (str, int, float))
            and not isinstance(value, bool)
            and str(value).strip()
        ):
            fields.setdefault(name, str(value).strip()[:512])

    for node in doc.xpath('//script[@type="application/ld+json"]')[:32]:
        raw = node.text or ""
        if len(raw.encode()) > 65536:
            continue
        try:
            root = json.loads(raw)
        except (ValueError, RecursionError):
            continue
        entries = root if isinstance(root, list) else [root]
        if isinstance(root, dict) and isinstance(root.get("@graph"), list):
            entries = root["@graph"]
        for product in entries[:64]:
            if not isinstance(product, dict) or product.get("@type") != "Product":
                continue
            for key in ("sku", "gtin", "mpn"):
                record(key, product.get(key))
            offers = product.get("offers")
            if isinstance(offers, dict):
                for key in ("price", "priceCurrency", "availability"):
                    record(key, offers.get(key))
    for key, field in (
        ("product:price:amount", "price"),
        ("product:price:currency", "priceCurrency"),
        ("product:availability", "availability"),
        ("product:retailer_item_id", "sku"),
    ):
        for value in doc.xpath("//meta[@property=$key]/@content", key=key)[:1]:
            record(field, value)
    for label in doc.xpath("//dt|//th|//td[not(table)]|//label")[:512]:
        name = {
            "sku": "sku",
            "price": "price",
            "availability": "availability",
            "auction #": "auction_id",
            "current bid": "current_bid",
            "minimum bid": "minimum_bid",
            "time left": "time_left",
            "opening bid": "opening_bid",
            "auction number": "auction_id",
            "pickup location": "pickup_location",
            "start time": "start_time",
            "end time": "end_time",
            "bids": "bid_count",
        }.get(text_of(label).strip(": ").lower())
        value = label.getnext()
        if name and value is not None and value.tag in {"dd", "td"}:
            record(name, text_of(value))
    return fields


def _place_segments(doc):
    for script in doc.xpath("//script[not(@src)]")[:128]:
        expression = script.text or ""
        match = _PLACEMENT.fullmatch(expression) if len(expression) <= 512 else None
        if not match:
            continue
        anchor = doc.xpath("//template[@id=$id]", id=match[1])
        segment = doc.xpath("//*[@hidden and @id=$id]", id=match[2])
        if len(anchor) == len(segment) == 1 and segment[0] not in anchor[0].iterancestors():
            segment[0].attrib.pop("hidden")
            anchor[0].addnext(segment[0])


def _html(body, base, mode, status):
    from lxml import etree, html

    try:
        doc = html.document_fromstring(
            body, parser=html.HTMLParser(no_network=True, huge_tree=False, remove_comments=True)
        )
    except (etree.ParserError, ValueError, RecursionError):
        raise failure("inconclusive", status, FailureClass.INCONCLUSIVE) from None
    if sum(1 for _ in doc.iter()) > 32768:
        raise failure("document_limit", status)
    title = (doc.xpath("string(//title)") or "").strip()[:512] or None
    commerce = _commerce(doc) if mode == "preserve_commerce_fields" else {}
    bootstrap = bool(doc.xpath('//*[@id="__next" or @id="__nuxt"]')) and bool(
        doc.xpath(
            '//script[starts-with(@src,"/_next/") or starts-with(@src,"/_nuxt/")'
            ' or @id="__NEXT_DATA__"]'
        )
    )
    challenge = bool(
        doc.xpath(
            '//form[@id="challenge-form" or @id="captcha-form"]'
            '| //iframe[@title="reCAPTCHA" or @title="Security challenge"]'
            '| //script[starts-with(@src,"/_fs-ch-")'
            ' or starts-with(@src,"/cdn-cgi/challenge-platform/")]'
        )
    )
    _place_segments(doc)
    for el in doc.xpath(
        "//script|//style|//template|//noscript|//title|//meta|//link"
        "|//*[@hidden or @aria-hidden='true']"
    ):
        if el.getparent() is not None:
            el.drop_tree()
    for el in doc.xpath("//nav|//aside|//footer"):
        if el.getparent() is not None:
            el.drop_tree()
    login = bool(doc.xpath('//form[.//input[translate(@type,"PASSWORD","password")="password"]]'))
    for el in doc.xpath("//form"):
        el.drop_tree()
    roots = doc.xpath("//article") or doc.xpath("//main") or doc.xpath("//body") or [doc]
    sections = [p for root in roots for p in root.xpath(".//p|.//li|.//pre|.//td|.//dd")]
    prose = any(text_of(p) and not _WAIT.fullmatch(text_of(p)) for p in sections)
    if not prose:
        prose = any(
            any(
                (s or "").strip() and not _WAIT.fullmatch(s.strip())
                for s in [
                    root.text,
                    *(n.text for n in root.xpath(".//div[not(*)]|.//span[not(*)]")),
                ]
            )
            for root in roots
        )
    if challenge and not (doc.xpath("//article") and prose):
        raise failure("challenge", status, FailureClass.CHALLENGE)
    if login and not (doc.xpath("//article") and prose):
        raise failure("dedicated_sign_in", status, FailureClass.AUTH_REQUIRED)
    if not 200 <= status < 300:
        raise failure(f"http_{status}", status)
    if not prose and not commerce:
        family = FailureClass.JAVASCRIPT_REQUIRED if bootstrap else FailureClass.INCONCLUSIVE
        raise failure(family.value, status, family)
    md = "\n\n".join(_markdown(r, base).strip() for r in roots)
    md = re.sub(r"\n[ \t]*\n(?:[ \t]*\n)+", "\n\n", md).strip()
    content = {"content_type": "text/html", "markdown": md}
    if commerce:
        content.update(commerce_fields=commerce, trust_label="untrusted_publisher_data")
    return content, title


def representation(response, base, mode, engine):
    status, headers, body = response.status, response.headers, response.body
    if status in DENIALS:
        raise failure(f"http_{status}", status, DENIALS[status])
    if status == 206 or "content-range" in headers:
        raise failure("partial_response", status, FailureClass.INCONCLUSIVE)
    media = Message()
    media["content-type"] = headers.get("content-type", "text/plain")
    kind = media.get_content_type()
    try:
        text = body.decode(media.get_content_charset() or "utf-8", errors="replace")
    except LookupError:
        text = body.decode(errors="replace")
    if kind.endswith("json"):
        try:
            value = json.loads(text, parse_constant=lambda _: (_ for _ in ()).throw(ValueError()))
        except (ValueError, RecursionError):
            pass
        else:
            if not 200 <= status < 300:
                raise failure(f"http_{status}", status)
            return {"content_type": kind, "json": value}, None
    if kind in {"text/html", "application/xhtml+xml"} or _HTML.match(text[:4096]):
        content, title = _html(text, base, mode, status)
        if engine == "http":
            return {"content_type": kind, "text": text}, title
        return content, title
    if not 200 <= status < 300:
        raise failure(f"http_{status}", status)
    if not text.strip():
        raise failure("inconclusive", status, FailureClass.INCONCLUSIVE)
    return {"content_type": kind, "text": text}, None
