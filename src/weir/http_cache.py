"""Immutable proof of every public HTTP hop, with a separately published lookup index."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
from email.utils import parsedate_to_datetime
from urllib.parse import urlsplit

from weir.engines.pinned_http import canonical_url
from weir.persistence import (
    CacheHit,
    CacheIntegrityError,
    _canonical_bytes,
    _replace_json,
    _validate_capture_id,
    _write_immutable,
)


def freshness(headers, now):
    if "set-cookie" in headers or headers.get("vary", "").lower() not in {"", "accept-encoding"}:
        return 0
    directives = {}
    for entry in headers.get("cache-control", "").lower().split(","):
        name, _, val = entry.strip().partition("=")
        if name in directives:
            return 0
        directives[name] = val.strip('"')
    if set(directives) & {"no-cache", "no-store", "private", "must-revalidate", "proxy-revalidate"}:
        return 0
    try:
        age_text = headers.get("age", "0")
        if not re.fullmatch("[0-9]{1,12}", age_text):
            return 0
        age = int(age_text)
        date = parsedate_to_datetime(headers["date"]).timestamp() if "date" in headers else now
        age = max(age, now - date, 0)
        lifetime = directives.get("s-maxage", directives.get("max-age"))
        if lifetime is None:
            lifetime = parsedate_to_datetime(headers["expires"]).timestamp() - date
        elif not re.fullmatch("[0-9]{1,12}", lifetime):
            return 0
        return max(0, float(lifetime) - age)
    except (ValueError, TypeError, KeyError, OverflowError):
        return 0


class HttpCache:
    def __init__(self, cache, store, request, ids, limit, registry, identity):
        self.cache, self.store, self.registry, self.request = cache, store, registry, request
        self.root = cache.root / "pinned-http-v1"
        self.start = canonical_url(request.url)
        canonical = request.from_dict(request.to_dict())
        canonical.url = self.start
        self.key = hashlib.sha256(
            _canonical_bytes(
                {
                    "request": cache.key_for(canonical, ids, limit),
                    "registry": registry.generation(),
                    "qualification": identity,
                    "classifier": 1,
                    "extractor": 1,
                }
            )
        ).hexdigest()
        self.index = self.root / "index" / (self.key + ".json")

    def _secret(self, create=False):
        path = self.root / ".digest-key"
        if create and not path.exists():
            try:
                _write_immutable(path, os.urandom(32), private=True)
            except OSError:
                if not path.is_file():
                    raise
            if os.name != "nt":
                path.chmod(0o600)
        secret = path.read_bytes()
        if len(secret) != 32:
            raise ValueError("invalid digest key")
        return secret

    def _signature(self, payload, secret):
        return hmac.digest(secret, _canonical_bytes(payload), "sha256").hex()

    def publish(self, capture, chain, ttl):
        hops, new_query = chain
        now = self.cache._clock()
        secret = self._secret(create=True)
        records = []
        eligible = ttl > 0 and not new_query
        for url, decision, headers in hops:
            p = urlsplit(url)
            records.append(
                {
                    "origin": f"{p.scheme}://{p.netloc}",
                    "url_hmac": self._signature(url, secret),
                    "decision": decision,
                }
            )
            eligible &= p.path == urlsplit(self.start).path
            ttl = min(ttl, freshness(headers, now))
        manifest = self.store.load_capture(capture.capture_id, hydrate=False).to_dict()
        proof = {
            "capture_id": capture.capture_id,
            "hash": capture.content_hash,
            "key": self.key,
            "manifest_digest": hashlib.sha256(_canonical_bytes(manifest)).hexdigest(),
            "hops": records,
            "stored": now,
            "expires": now + ttl,
        }
        body = {"proof": proof, "signature": self._signature(proof, secret)}
        _write_immutable(
            self.root / "proofs" / (capture.capture_id + ".json"), _canonical_bytes(body)
        )
        if eligible and ttl > 0:
            _replace_json(self.index, {"id": capture.capture_id, "signature": body["signature"]})

    def lookup(self):
        try:
            raw = self.index.read_bytes()
        except FileNotFoundError:
            return None
        try:
            index = json.loads(raw)
            cid = index["id"]
            _validate_capture_id(cid)
            record = json.loads((self.root / "proofs" / (cid + ".json")).read_bytes())
            proof = record["proof"]
            if not (
                hmac.compare_digest(self._signature(proof, self._secret()), record["signature"])
                and record["signature"] == index["signature"]
                and proof["capture_id"] == cid
                and proof["key"] == self.key
                and 1 <= len(proof["hops"]) <= 6
            ):
                raise ValueError("invalid bound proof")
            manifest = self.store.load_capture(cid, hydrate=False).to_dict()
            if hashlib.sha256(_canonical_bytes(manifest)).hexdigest() != proof["manifest_digest"]:
                raise ValueError("immutable manifest mismatch")
            capture = self.store.load_capture(cid)
            self.store.verify_capture(capture)
            if capture.content_hash != proof["hash"]:
                raise ValueError("capture hash mismatch")
            now = self.cache._clock()
            if now >= proof["expires"] or now < proof["stored"]:
                return None
            for hop in proof["hops"]:
                # Only same-path chains can be shared. Recheck each original origin.
                candidate = hop["origin"] + urlsplit(self.start).path
                if (
                    self.registry.public_decision(self.request, self.start, candidate, 0)
                    != hop["decision"]
                ):
                    return None
            return CacheHit(capture, now - proof["stored"], self.key)
        except (ValueError, TypeError, KeyError, OSError) as exc:
            raise CacheIntegrityError("HTTP cache proof or capture failed verification") from exc
