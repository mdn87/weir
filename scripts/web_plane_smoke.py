"""One policy-routed acquisition per authorized campaign URL, with durable pre-send reservations."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import uuid
from pathlib import Path

from weir.broker import AcquisitionBroker, AcquisitionFailed
from weir.engines.base import EnginePolicyBlocked, WeirEngineError
from weir.engines.http_connector import HtmlConnector, HttpConnector
from weir.engines.pinned_http import canonical_url
from weir.models import RequestMode, WebRequest
from weir.persistence import _fsync_directory, _write_immutable
from weir.router import EngineRegistry


class Reservations:
    def __init__(self, directory):
        self.directory = Path(directory)
        self.directory.mkdir(parents=True, exist_ok=True)
        self.sent = []
        self.only = None

    def reserve(self, url):
        if self.only is not None and canonical_url(url) != self.only:
            raise EnginePolicyBlocked("control_redirect", reason_code="control_redirect")
        key = hashlib.sha256(canonical_url(url).encode()).hexdigest()
        marker = self.directory / (key + ".reserved")
        try:
            with marker.open("xb") as stream:
                stream.write(b"possibly sent\n")
                stream.flush()
                os.fsync(stream.fileno())
        except FileExistsError as exc:
            raise EnginePolicyBlocked("already_reserved", reason_code="already_reserved") from exc
        if os.name != "nt":
            _fsync_directory(self.directory)
        self.sent.append(key)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ledger", required=True, type=Path)
    parser.add_argument(
        "--corpus",
        required=True,
        type=Path,
        help="authorized task IDs, URLs and prior terminal exclusions",
    )
    args = parser.parse_args()
    reservations = Reservations(args.ledger)
    engines = EngineRegistry(
        [HttpConnector(reserve=reservations.reserve), HtmlConnector(reserve=reservations.reserve)]
    )
    broker = AcquisitionBroker(engines)
    for entry in json.loads(args.corpus.read_text(encoding="utf-8")):
        before = len(reservations.sent)
        reservations.only = (
            canonical_url(entry["url"]) if entry.get("expected_text_sha256") else None
        )
        row = {"task_id": entry["task_id"]}
        if entry.get("prior_terminal"):
            row["outcome"] = "historical_terminal_skipped"
        else:
            req = WebRequest(
                "smoke-" + uuid.uuid4().hex, "web-plane-smoke", RequestMode.READ, url=entry["url"]
            )
            try:
                result = broker._legacy_read_for_cli(req)
                row.update(
                    outcome="captured",
                    http_status=result.capture.http_status,
                    engine=result.capture.engine,
                )
                if entry.get("expected_text_sha256"):
                    value = result.capture.content.get("text", "")
                    row["content_matches_git_blob"] = (
                        hashlib.sha256(value.encode()).hexdigest() == entry["expected_text_sha256"]
                    )
                    if not row["content_matches_git_blob"]:
                        row["outcome"] = "control_digest_mismatch"
            except (AcquisitionFailed, WeirEngineError) as exc:
                row.update(
                    outcome=exc.reason_code, http_status=getattr(exc, "upstream_status", None)
                )
        row["reserved_hops"] = len(reservations.sent) - before
        row["upstream_response_observed"] = row.get("http_status") is not None
        print(json.dumps(row), flush=True)
        _write_immutable(
            args.ledger / (uuid.uuid4().hex + ".result.json"), json.dumps(row).encode()
        )


if __name__ == "__main__":
    main()
