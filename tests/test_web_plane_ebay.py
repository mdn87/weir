import io
import json
import unittest
from urllib import error, parse, request
from unittest import mock

from weir.engines.base import WeirEngineError
from weir.engines.ebay_connector import EbayConnector, _default_transport
from weir.models import DataClass, RequestMode, WebRequest
from weir.router import classify


def item_request(url):
    return WebRequest(request_id="item", run_id="run", mode=RequestMode.READ,
                      url=url, auth_context="app", profile_id="ebay-app",
                      data_class=DataClass.PUBLIC)


ENV = {"WEIR_EBAY_CLIENT_ID": "fixture", "WEIR_EBAY_CLIENT_SECRET": "fixture"}
TOKEN = json.dumps({"access_token": "fixture-token", "expires_in": 3600}).encode()


class EbayPolicyTests(unittest.TestCase):
    def test_denials_end_immediately_and_keep_their_status(self):
        for status, reason in ((401, "auth_failed"), (403, "access_denied"), (429, "rate_limited")):
            for oauth in (False, True):
                with self.subTest(status=status, oauth=oauth):
                    calls = []
                    def send(req):
                        calls.append(req.full_url)
                        if "oauth2/token" in req.full_url and not oauth:
                            return 200, TOKEN
                        return status, b""
                    connector = EbayConnector(transport=send, environ=ENV,
                                              sleeper=lambda _: self.fail("retried a denial"))
                    with self.assertRaises(WeirEngineError) as caught:
                        connector.read(item_request("https://www.ebay.com/itm/110001"))
                    self.assertEqual(caught.exception.reason_code, reason)
                    self.assertEqual(caught.exception.upstream_status, status)
                    self.assertEqual(len(calls), 1 if oauth else 2)

    def test_denial_does_not_read_the_body(self):
        class Broken(io.BytesIO):
            def read(self, *args):
                raise AssertionError("read a denied response body")
        uri = "https://api.ebay.com/buy/browse/v1/item/example"
        failure = error.HTTPError(uri, 429, "fixture", {}, Broken())
        with mock.patch("urllib.request.OpenerDirector.open", side_effect=failure):
            self.assertEqual(_default_transport(request.Request(uri)), (429, b""))

    def test_regional_item_uses_its_marketplace_and_has_one_route(self):
        calls = []
        def send(req):
            if "oauth2/token" in req.full_url:
                return 200, TOKEN
            calls.append(dict((k.lower(), v) for k, v in req.header_items()))
            return 200, json.dumps({"itemId": "v1|110001|0", "title": "fixture",
                                    "itemWebUrl": "https://www.ebay.co.uk/itm/110001"}).encode()
        original = item_request("https://www.ebay.co.uk/itm/110001")
        self.assertEqual(classify(original).engine_candidates, ["ebay"])
        result = EbayConnector(transport=send, environ=ENV).read(original)
        self.assertIn("listing", result.content)
        self.assertEqual(calls[0]["x-ebay-c-marketplace-id"], "EBAY_GB")

    def test_unrelated_bad_request_has_no_group_lookup(self):
        urls = []
        def send(req):
            urls.append(parse.urlsplit(req.full_url).path)
            if "oauth2/token" in req.full_url:
                return 200, TOKEN
            return 400, b'{"errors":[{"domain":"API_BROWSE","errorId":11003}]}'
        with self.assertRaises(WeirEngineError) as caught:
            EbayConnector(transport=send, environ=ENV).read(item_request("https://www.ebay.com/itm/110001"))
        self.assertEqual(caught.exception.reason_code, "api_error")
        self.assertEqual(len(urls), 2)


class EbayGroupTests(unittest.TestCase):
    group_id = "110001"

    def variant(self, variation, group="110001"):
        return {"itemId": f"v1|{group}|{variation}", "legacyItemId": group,
                "primaryItemGroup": {"itemGroupId": group},
                "itemWebUrl": f"https://www.ebay.com/itm/{group}?var={variation}",
                "title": "Fixture variant", "price": {"value": "12.00", "currency": "USD"}}

    def connector(self, grouped, selected=None):
        def send(req):
            url = parse.urlsplit(req.full_url)
            self.assertEqual(url.hostname, "api.ebay.com")
            values = parse.parse_qs(url.query)
            if url.path.endswith("/oauth2/token"):
                return 200, TOKEN
            if url.path.endswith("/get_item_by_legacy_id"):
                if "legacy_variation_id" in values:
                    return 200, json.dumps(selected or self.variant(values["legacy_variation_id"][0])).encode()
                return 400, b'{"errors":[{"domain":"API_BROWSE","errorId":11006}]}'
            self.assertEqual(url.path, "/buy/browse/v1/item/get_items_by_item_group")
            self.assertEqual(values, {"item_group_id": [self.group_id]})
            return 200, json.dumps({"items": grouped}).encode()
        return EbayConnector(transport=send, environ=ENV)

    def test_selected_variants_retain_their_own_identity(self):
        for variation in ("201", "202"):
            out = self.connector([]).read(item_request(f"https://www.ebay.com/itm/110001?var={variation}"))
            self.assertEqual(out.content["listing"]["source_item_id"], f"v1|110001|{variation}")

    def test_group_does_not_choose_a_listing_or_price(self):
        variants = [self.variant(str(i)) for i in range(200, 251)]
        output = self.connector(variants).read(item_request("https://www.ebay.com/itm/110001"))
        self.assertEqual(set(output.content), {"item_group"})
        group = output.content["item_group"]
        self.assertEqual(len(group["variations"]), 50)
        self.assertTrue(group["truncated"])
        self.assertNotIn("price", group)

    def test_member_and_selected_identity_mismatches_fail(self):
        for uri, members, selected in [
            ("?var=201", [], self.variant("202")),
            ("", [self.variant("201", "110009")], None),
        ]:
            with self.assertRaises(WeirEngineError) as caught:
                self.connector(members, selected).read(item_request("https://www.ebay.com/itm/110001" + uri))
            self.assertEqual(caught.exception.reason_code, "variation_mismatch")
