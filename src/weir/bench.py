from __future__ import annotations

import json
import time
import uuid
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit, urlunsplit

from weir.engines.base import FailureClass, ReaderEngine, WeirEngineError
from weir.engines.ebay_connector import is_ebay_item_url
from weir.models import DataClass, RequestMode, WebCapture, WebRequest


@dataclass(slots=True)
class BenchTask:
    task_id: str
    url: str
    description: str = ""
    task_class: str = "public_acquisition"

    @classmethod
    def from_dict(cls, value: dict[str, Any]) -> BenchTask:
        return cls(
            task_id=value["task_id"],
            url=value["url"],
            description=value.get("description", ""),
            task_class=value.get("task_class", "public_acquisition"),
        )


@dataclass(slots=True)
class BenchRecord:
    run_id: str
    task_id: str
    task_class: str
    url: str
    engine: str
    engine_version: str | None
    started_at: str
    latency_seconds: float
    verdict: str
    failure_class: str | None = None
    failure_detail: str | None = None
    upstream_status: int | None = None
    capture_id: str | None = None
    content_hash: str | None = None
    content_chars: int | None = None
    title: str | None = None
    final_url: str | None = None
    diagnostics: dict[str, Any] = field(default_factory=dict)
    reason_code: str | None = None

    def __post_init__(self) -> None:
        if self.reason_code is None:
            self.reason_code = self.failure_detail

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


_READER_REASONS = frozenset(FailureClass) | {
    "api_error", "browser_unqualified", "capture_policy_unsupported", "connector_required",
    "credentials_not_configured", "deadline", "dedicated_sign_in", "dns_failed",
    "document_limit", "domain_not_allowed", "engine_retired", "headers_too_large",
    "invalid_redirect", "invalid_url", "nonpublic_address", "partial_response",
    "peer_mismatch", "profile_forbids_public_read", "profile_registry_incomplete",
    "public_anonymous_required", "public_render_unqualified", "redirect_limit",
    "response_too_large", "retention_conflict", "sensitive_redirect_target",
    "source_not_allowed", "transfer_failed", "transport_unavailable", "transport_unqualified",
    "unsupported_item_group", "variation_mismatch",
}


def _failure_fields(exc: Exception) -> tuple[str, str, int | None]:
    if not isinstance(exc, WeirEngineError):
        return "unknown", "unknown", None
    family = exc.failure_class.value
    status = exc.upstream_status
    if not isinstance(status, int) or not 100 <= status <= 599:
        status = None
    reason = exc.reason_code
    if isinstance(reason, str) and (
        reason in _READER_REASONS or (status is not None and reason == f"http_{status}")
    ):
        return family, reason, status
    return family, family, status


def load_corpus(path: Path) -> list[BenchTask]:
    payload = json.loads(path.read_text(encoding="utf-8"))
    tasks = payload["tasks"] if isinstance(payload, dict) else payload
    return [BenchTask.from_dict(task) for task in tasks]


def _display_url(url):
    try:
        parsed = urlsplit(url)
        return urlunsplit((parsed.scheme, parsed.netloc.rsplit("@", 1)[-1], parsed.path, "", ""))
    except ValueError:
        return ""


def run_task(engine: ReaderEngine, task: BenchTask, run_id: str) -> BenchRecord:
    public_url = _display_url(task.url)
    if is_ebay_item_url(task.url):
        return BenchRecord(run_id, task.task_id, task.task_class, public_url, engine.id, None,
                           datetime.now(timezone.utc).isoformat(), 0.0, "skipped",
                           "policy_blocked", "connector_required")
    inactive = {
        "oc": "engine_retired",
        "agent-browser-read": "browser_unqualified",
        "playwright-public": "public_render_unqualified",
    }
    if engine.id in inactive:
        return BenchRecord(
            run_id, task.task_id, task.task_class, public_url, engine.id, None,
            datetime.now(timezone.utc).isoformat(), 0, "skipped",
            failure_class="engine_unavailable", failure_detail=inactive[engine.id],
        )
    probe = engine.probe()
    request = WebRequest(
        request_id=f"webreq-{uuid.uuid4().hex}",
        run_id=run_id,
        mode=RequestMode.READ,
        data_class=DataClass.PUBLIC,
        auth_context="none",
        url=task.url,
        preferred_engine=engine.id,
        evidence_required=True,
        side_effects_allowed=False,
    )
    started_at = datetime.now(timezone.utc).isoformat()
    started = time.perf_counter()

    if not probe.available:
        safe_details = {
            "transport_unavailable", "transport_unqualified",
            "engine_retired", "browser_unqualified",
        }
        return BenchRecord(
            run_id=run_id,
            task_id=task.task_id,
            task_class=task.task_class,
            url=public_url,
            engine=engine.id,
            engine_version=probe.version,
            started_at=started_at,
            latency_seconds=0.0,
            verdict="skipped",
            failure_class="engine_unavailable",
            failure_detail=probe.detail if probe.detail in safe_details else "engine_unavailable",
        )

    try:
        result = engine.read(request)
    except Exception as exc:  # noqa: BLE001 - every failure must land in a normalized class
        family, reason, status = _failure_fields(exc)
        return BenchRecord(
            run_id=run_id,
            task_id=task.task_id,
            task_class=task.task_class,
            url=public_url,
            engine=engine.id,
            engine_version=probe.version,
            started_at=started_at,
            latency_seconds=round(time.perf_counter() - started, 3),
            verdict="failure",
            failure_class=family,
            failure_detail=reason,
            upstream_status=status,
        )

    latency = round(time.perf_counter() - started, 3)
    capture = WebCapture.from_reader_result(result, request)
    content_chars = (
        len(json.dumps(capture.content, ensure_ascii=False)) if capture.content is not None else 0
    )
    return BenchRecord(
        run_id=run_id,
        task_id=task.task_id,
        task_class=task.task_class,
        url=public_url,
        engine=engine.id,
        engine_version=probe.version or result.engine_version,
        started_at=started_at,
        latency_seconds=latency,
        verdict="success",
        capture_id=capture.capture_id,
        content_hash=capture.content_hash,
        content_chars=content_chars,
        title=capture.title,
        final_url=_display_url(capture.final_url),
        diagnostics=result.diagnostics,
    )


def run_benchmark(
    engines: list[ReaderEngine],
    tasks: list[BenchTask],
    out_dir: Path,
    run_id: str | None = None,
) -> tuple[Path, list[BenchRecord]]:
    run_id = run_id or f"bench-{uuid.uuid4().hex}"
    records: list[BenchRecord] = []
    for task in tasks:
        stopped = False
        for engine in engines:
            if stopped:
                records.append(BenchRecord(
                    run_id, task.task_id, task.task_class, records[-1].url, engine.id, None,
                    datetime.now(timezone.utc).isoformat(), 0, "skipped",
                    failure_class="policy_blocked", failure_detail="prior_terminal_outcome",
                ))
                continue
            record = run_task(engine, task, run_id)
            records.append(record)
            stopped = record.failure_class in {
                "access_denied", "auth_required", "rate_limited", "challenge",
                "javascript_required", "inconclusive", "policy_blocked",
            }

    out_dir.mkdir(parents=True, exist_ok=True)
    out_path = out_dir / f"{run_id}.jsonl"
    with out_path.open("w", encoding="utf-8") as fh:
        for record in records:
            fh.write(json.dumps(record.to_dict(), ensure_ascii=False) + "\n")
    return out_path, records


def summarize(records: list[BenchRecord]) -> dict[str, Any]:
    by_engine: dict[str, dict[str, Any]] = {}
    for record in records:
        stats = by_engine.setdefault(
            record.engine,
            {
                "tasks": 0,
                "success": 0,
                "failure": 0,
                "skipped": 0,
                "total_latency": 0.0,
                "failure_classes": {},
            },
        )
        stats["tasks"] += 1
        stats[record.verdict] += 1
        stats["total_latency"] += record.latency_seconds
        if record.failure_class:
            classes = stats["failure_classes"]
            classes[record.failure_class] = classes.get(record.failure_class, 0) + 1

    for stats in by_engine.values():
        attempted = stats["success"] + stats["failure"]
        stats["mean_latency_seconds"] = (
            round(stats["total_latency"] / attempted, 3) if attempted else None
        )
        del stats["total_latency"]
    return by_engine
