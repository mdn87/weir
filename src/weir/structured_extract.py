"""Deterministic projection from existing caller-owned evidence. No external schema resolution."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

from weir.browser.models import Observation, SessionState
from weir.contract import ContractViolation, canonical_json_bytes


@dataclass(frozen=True)
class StructuredExtractRequest:
    source: str
    schema: dict
    claim_scope: str = "returned_records"


@dataclass(frozen=True)
class StructuredExtractResult:
    status: str
    fields: Any
    source_digest: str | None
    scope: str
    partial_marker: bool
    reason_code: str | None
    trust_label: str = "untrusted_external_content"


class ExtractionRefused(ValueError):
    pass


def _schema(node, depth, count):
    if not isinstance(node, dict) or depth > 16 or not isinstance(node.get("type"), str):
        raise ExtractionRefused("schema_unsupported")
    kind = node["type"]
    options = {"type"}
    if kind == "object":
        options |= {"properties", "required", "additionalProperties"}
        props = node.get("properties", {})
        required = node.get("required", [])
        if (
            not isinstance(props, dict)
            or not isinstance(required, list)
            or any(not isinstance(x, str) or x not in props for x in required)
            or node.get("additionalProperties", False) is not False
        ):
            raise ExtractionRefused("schema_unsupported")
        count[0] += len(props)
        if count[0] > 64:
            raise ExtractionRefused("schema_limit")
        for child in props.values():
            _schema(child, depth + 1, count)
    elif kind == "array":
        options.add("items")
        _schema(node.get("items"), depth + 1, count)
    elif kind not in {"string", "number", "integer", "boolean", "null"}:
        raise ExtractionRefused("schema_unsupported")
    if set(node) - options:
        raise ExtractionRefused("schema_unsupported")


def _project(value, node):
    kind = node["type"]
    if kind == "object" and isinstance(value, dict):
        if any(k not in value for k in node.get("required", [])):
            raise ExtractionRefused("missing_required_field")
        return {
            k: _project(value[k], child)
            for k, child in node.get("properties", {}).items()
            if k in value
        }
    if kind == "array" and isinstance(value, list):
        return [_project(v, node["items"]) for v in value]
    if type(value) in {
        "string": (str,),
        "integer": (int,),
        "number": (int, float),
        "boolean": (bool,),
        "null": (type(None),),
    }.get(kind, ()):
        return value
    raise ExtractionRefused("field_type_mismatch")


class StructuredExtractor:
    def __init__(self, store, context, *, sessions=None, observation_granted=False):
        context.validate()
        self.store, self.context = store, context
        self.sessions, self.observation_granted = sessions, observation_granted

    def _source(self, ref):
        if not isinstance(ref, str):
            raise ExtractionRefused("source_unavailable")
        if ref.startswith("weir-observation:"):
            if not self.observation_granted or self.sessions is None:
                raise ExtractionRefused("observation_grant_required")
            capture = self.store.load_capture(ref.removeprefix("weir-observation:"))
            self.store.verify_capture(capture)
            raw = capture.content
            if not isinstance(raw, dict) or not isinstance(raw.get("observation"), dict):
                raise ExtractionRefused("observation_unavailable")
            obs = Observation.from_dict(raw["observation"])
            session = self.sessions.get_session(obs.session_id)
            owner = self.sessions.work_context(obs.session_id)
            if owner.context_hash != self.context.context_hash:
                raise ExtractionRefused("work_context_mismatch")
            if (
                session.state is not SessionState.ACTIVE
                or datetime.fromisoformat(session.expires_at) <= datetime.now(timezone.utc)
                or session.revision != obs.session_revision
                or session.epoch != obs.session_epoch
                or capture.capture_id != obs.capture_id
            ):
                raise ExtractionRefused("stale_observation")
            if not self.store.has_complete_observation(capture, obs):
                raise ExtractionRefused("incomplete_observation")
            return raw["observation"], capture.content_hash
        reference = self.store.load_evidence_reference(ref)
        if reference.work_context_hash != self.context.context_hash:
            raise ExtractionRefused("work_context_mismatch")
        if reference.capture_policy == "metadata":
            raise ExtractionRefused("metadata_only")
        return self.store.materialize_evidence(reference), reference.content_hash

    def structured_extract(self, request: StructuredExtractRequest) -> StructuredExtractResult:
        digest = None
        try:
            if len(canonical_json_bytes(request.schema)) > 16384:
                raise ExtractionRefused("schema_limit")
            _schema(request.schema, 1, [0])
            if request.claim_scope != "returned_records":
                raise ExtractionRefused("claim_scope_unsupported")
            content, digest = self._source(request.source)
            if isinstance(content, dict):
                if (
                    content.get("weir_truncated")
                    or content.get("results_truncated")
                    or content.get("incomplete")
                    or isinstance(content.get("item_group"), dict)
                    and content["item_group"].get("truncated")
                ):
                    raise ExtractionRefused("incomplete_source")
                content = content.get("json", content)
            fields = _project(content, request.schema)
            if len(canonical_json_bytes(fields)) > 131072:
                raise ExtractionRefused("output_limit")
            return StructuredExtractResult(
                "completed", fields, digest, request.claim_scope, False, None
            )
        except (TypeError, ValueError, OSError, RecursionError, KeyError, ContractViolation) as exc:
            reason = str(exc) if isinstance(exc, ExtractionRefused) else "source_unavailable"
            return StructuredExtractResult(
                "failed",
                {},
                digest,
                request.claim_scope,
                reason in {"incomplete_observation", "incomplete_source"},
                reason,
            )
