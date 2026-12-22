from __future__ import annotations

import ipaddress
import json
import time
import uuid
from dataclasses import dataclass, replace
from typing import Any, Callable

from weir.engines.base import (
    EngineCannotRead,
    EnginePolicyBlocked,
    EngineUnavailable,
    FailureClass,
    ReaderEngine,
    SearchEngine,
    WeirEngineError,
)
from weir.engines.http_connector import HttpConnector, check_target_policy
from weir.engines.pinned_http import canonical_url, public_address, target
from weir.engines.web_search import web_search
from weir.http_cache import HttpCache
from weir.engines.ebay_connector import is_ebay_item_url
from weir.evidence import AcquisitionEnvelope, EvidenceReference
from weir.models import ReaderResult, RequestMode, WebCapture, WebRequest
from weir.persistence import (
    CacheIntegrityError,
    CachePolicy,
    CaptureStore,
    FileCaptureCache,
    PersistenceInfo,
    apply_capture_policy,
)
from weir.profiles import SiteProfile, SiteProfileRegistry
from weir.router import EngineRegistry, RouteDecision, classify
from weir.telemetry import NullTraceSink, TraceSink

MAX_NORMALIZED_CONTENT_BYTES = 5 * 1024 * 1024


@dataclass(frozen=True, slots=True)
class EngineAttempt:
    engine: str
    outcome: str
    duration_ms: float
    failure_class: str | None = None
    error: str | None = None
    reason_code: str | None = None
    upstream_status: int | None = None

    def failure_dict(self) -> dict[str, Any]:
        value: dict[str, Any] = {
            "engine": self.engine,
            "class": self.failure_class,
            "error": self.error,
            "duration_ms": self.duration_ms,
        }
        if self.reason_code:
            value["reason_code"] = self.reason_code
        if self.upstream_status is not None:
            value["upstream_status"] = self.upstream_status
        return value


@dataclass(frozen=True, slots=True)
class CacheInfo:
    status: str
    reason: str
    source_capture_id: str | None = None
    age_seconds: float | None = None

    def to_dict(self) -> dict[str, Any]:
        value: dict[str, Any] = {"status": self.status, "reason": self.reason}
        if self.source_capture_id is not None:
            value["source_capture_id"] = self.source_capture_id
        if self.age_seconds is not None:
            value["age_seconds"] = round(self.age_seconds, 3)
        return value


@dataclass(frozen=True, slots=True)
class _CaptureAcquisitionResult:
    request: WebRequest
    capture: WebCapture
    attempts: tuple[EngineAttempt, ...]
    route: RouteDecision | None = None
    profile: SiteProfile | None = None
    cache: CacheInfo | None = None
    persistence: PersistenceInfo | None = None
    warnings: tuple[str, ...] = ()
    invalid_listings: int | None = None

    def to_envelope(self) -> dict[str, Any]:
        value: dict[str, Any] = {
            "ok": True,
            "request": self.request.to_dict(),
            "capture": self.capture.to_dict(),
        }
        if self.route is not None:
            value["route"] = self.route.to_dict()
        failures = [
            attempt.failure_dict() for attempt in self.attempts if attempt.outcome == "failure"
        ]
        if failures:
            value["fallbacks"] = failures
        if self.profile is not None:
            value["site_profile"] = self.profile.id
        if self.cache is not None:
            value["cache"] = self.cache.to_dict()
        if self.persistence is not None:
            value["persistence"] = self.persistence.to_dict()
        if self.warnings:
            value["warnings"] = list(self.warnings)
        return value


@dataclass(frozen=True, slots=True)
class AcquisitionResult:
    """A context-bound acquisition result safe to pass across system boundaries."""

    acquisition: AcquisitionEnvelope
    evidence_reference: EvidenceReference
    evidence_reference_ref: str
    _capture_result: _CaptureAcquisitionResult

    @property
    def request(self) -> WebRequest:
        return self._capture_result.request

    @property
    def capture(self) -> WebCapture:
        return self._capture_result.capture

    @property
    def attempts(self) -> tuple[EngineAttempt, ...]:
        return self._capture_result.attempts

    @property
    def route(self) -> RouteDecision | None:
        return self._capture_result.route

    @property
    def profile(self) -> SiteProfile | None:
        return self._capture_result.profile

    @property
    def cache(self) -> CacheInfo | None:
        return self._capture_result.cache

    @property
    def persistence(self) -> PersistenceInfo | None:
        return self._capture_result.persistence

    @property
    def warnings(self) -> tuple[str, ...]:
        return self._capture_result.warnings

    @property
    def invalid_listings(self) -> int | None:
        """Dropped marketplace rows, if measured on this acquisition."""
        return self._capture_result.invalid_listings

    def to_envelope(self) -> dict[str, Any]:
        value = self._capture_result.to_envelope()
        value.update(
            {
                "acquisition_envelope_hash": self.acquisition.envelope_hash,
                "work_context": self.acquisition.work_context.to_dict(),
                "evidence_reference": self.evidence_reference.to_dict(),
                "evidence_reference_ref": self.evidence_reference_ref,
            }
        )
        return value


class AcquisitionFailed(RuntimeError):
    def __init__(
        self,
        message: str,
        attempts: list[EngineAttempt] | None = None,
        route: RouteDecision | None = None,
        failure_class: FailureClass = FailureClass.CANNOT_READ,
    ) -> None:
        super().__init__(message)
        self.attempts = tuple(attempts or [])
        self.route = route
        self.failure_class = failure_class
        last = self.attempts[-1] if self.attempts else None
        self.reason_code = (last.reason_code if last else None) or self.failure_class.value
        self.upstream_status = last.upstream_status if last else None

    def to_envelope(self) -> dict[str, Any]:
        value: dict[str, Any] = {
            "ok": False,
            "class": self.failure_class.value,
            "error": ("eBay credentials not configured (WEIR_EBAY_CLIENT_ID / WEIR_EBAY_CLIENT_SECRET)"
                      if self.reason_code == "credentials_not_configured"
                      else self.reason_code),
            "reason_code": self.reason_code,
        }
        if self.upstream_status is not None:
            value["upstream_status"] = self.upstream_status
        if self.route is not None:
            value["route"] = self.route.to_dict()
        failures = [
            attempt.failure_dict() for attempt in self.attempts if attempt.outcome == "failure"
        ]
        if failures:
            value["attempts"] = failures
        return value


class AcquisitionBroker:
    """Context-bound public acquisition plus a private transitional CLI seam."""

    def __init__(
        self,
        registry: EngineRegistry | None = None,
        profiles: SiteProfileRegistry | None = None,
        store: CaptureStore | None = None,
        cache: FileCaptureCache | None = None,
        cache_policy: CachePolicy | None = None,
        trace_sink: TraceSink | None = None,
        allow_test_engine: bool = False,
        timer: Callable[[], float] = time.perf_counter,
        evidence_id_factory: Callable[[], str] | None = None,
        max_capture_bytes: int = MAX_NORMALIZED_CONTENT_BYTES,
        web_search_granted: bool = False,
        web_search_service=None,
    ) -> None:
        if max_capture_bytes < 256:
            raise ValueError("max_capture_bytes must be at least 256")
        self.registry = registry if registry is not None else EngineRegistry()
        self.profiles = profiles if profiles is not None else SiteProfileRegistry.installed()
        self.store = store
        self.cache = cache
        self.cache_policy = cache_policy if cache_policy is not None else CachePolicy()
        self.trace_sink = trace_sink if trace_sink is not None else NullTraceSink()
        self.allow_test_engine = allow_test_engine
        self._timer = timer
        self._evidence_id_factory = evidence_id_factory or (
            lambda: f"evidence-{uuid.uuid4().hex}"
        )
        self.max_capture_bytes = max_capture_bytes
        self.web_search_granted = web_search_granted
        self.web_search_service = web_search_service

    def read(
        self, acquisition: AcquisitionEnvelope, engine_id: str = "auto"
    ) -> AcquisitionResult:
        acquisition = self._validate_bound_acquisition(acquisition)
        result = self._read_request(
            acquisition.request, engine_id, persistence_required=True
        )
        return self._bind_result(acquisition, result)

    def search(self, acquisition: AcquisitionEnvelope) -> AcquisitionResult:
        acquisition = self._validate_bound_acquisition(acquisition)
        if acquisition.request.source == "web":
            request = acquisition.request
            result = web_search(acquisition, granted=self.web_search_granted,
                                service=self.web_search_service, profiles=self.profiles)
            result, _, _ = _bound_reader_result(result, request.mode, self.max_capture_bytes)
            capture, persistence = self.store.persist(WebCapture.from_reader_result(result, request), request)
            obtained = _CaptureAcquisitionResult(request=request, capture=capture, attempts=(),
                                                 persistence=persistence, cache=CacheInfo("bypass", "web search"))
            return self._bind_result(acquisition, obtained)
        result = self._search_request(acquisition.request, persistence_required=True)
        return self._bind_result(acquisition, result)

    def enrich(self, acquisition: AcquisitionEnvelope) -> AcquisitionResult:
        acquisition = self._validate_bound_acquisition(acquisition)
        result = self._enrich_request(acquisition.request, persistence_required=True)
        return self._bind_result(acquisition, result)

    def _legacy_read_for_cli(
        self, request: WebRequest, engine_id: str = "auto"
    ) -> _CaptureAcquisitionResult:
        """Temporary unbound seam reserved for the standalone WEIR CLI."""

        return self._read_request(request, engine_id, persistence_required=False)

    def _legacy_search_for_cli(self, request: WebRequest) -> _CaptureAcquisitionResult:
        """Temporary unbound seam reserved for the standalone WEIR CLI."""

        if request.source == "web":
            raise EnginePolicyBlocked("work_context_required", reason_code="work_context_required")
        return self._search_request(request, persistence_required=False)

    def _legacy_enrich_for_cli(self, request: WebRequest) -> _CaptureAcquisitionResult:
        """Temporary unbound seam reserved for the standalone WEIR CLI."""

        return self._enrich_request(request, persistence_required=False)

    def _validate_bound_acquisition(
        self, acquisition: AcquisitionEnvelope
    ) -> AcquisitionEnvelope:
        if not isinstance(acquisition, AcquisitionEnvelope):
            raise TypeError(
                "public acquisition requires a validated AcquisitionEnvelope; "
                "bare WebRequest calls are not accepted"
            )
        # This performs run/correlation checks before route selection, cache I/O,
        # policy DNS resolution, or an engine call.
        acquisition.validate()
        if self.store is None:
            raise RuntimeError(
                "context-bound acquisition requires a durable CaptureStore"
            )
        # WebRequest predates the immutable cross-system contracts and is mutable.
        # Rehydrate a detached copy so caller mutation cannot invalidate a checked
        # envelope while acquisition is in progress.
        return AcquisitionEnvelope.from_dict(acquisition.to_dict())

    def _read_request(
        self,
        request: WebRequest,
        engine_id: str,
        *,
        persistence_required: bool,
    ) -> _CaptureAcquisitionResult:
        request.validate()
        if request.mode is not RequestMode.READ:
            raise ValueError("AcquisitionBroker.read requires mode=read")
        if (request.url and is_ebay_item_url(request.url)
                and (engine_id not in {"auto", "ebay"}
                     or request.preferred_engine not in {None, "ebay"})):
            raise EnginePolicyBlocked("eBay item reads require the Browse API", reason_code="connector_required")
        if engine_id in {"oc", "agent-browser-read", "playwright-public"}:
            host, _ = target(request.url, request.allowed_domains)
            try:
                literal = ipaddress.ip_address(host)
            except ValueError:
                literal = None
            if literal is not None and not public_address(str(literal)):
                raise EnginePolicyBlocked("nonpublic_address", reason_code="nonpublic_address")
            if engine_id == "playwright-public" and request.capture_policy == "full_evidence":
                raise EnginePolicyBlocked("capture_policy_unsupported", reason_code="capture_policy_unsupported")
            code = {"oc":"engine_retired","agent-browser-read":"browser_unqualified",
                    "playwright-public":"public_render_unqualified"}[engine_id]
            raise EngineUnavailable(code, reason_code=code)
        if engine_id == "auto":
            route = classify(request)
            candidates = list(route.engine_candidates)
        else:
            route = None
            candidates = [engine_id]
        candidates, profile = self._prepare(request, candidates)
        return self._acquire(
            request,
            candidates,
            "read",
            route,
            profile,
            persistence_required=persistence_required,
        )

    def _search_request(
        self, request: WebRequest, *, persistence_required: bool
    ) -> _CaptureAcquisitionResult:
        request.validate()
        if request.mode is not RequestMode.SEARCH:
            raise ValueError("AcquisitionBroker.search requires mode=search")
        route = classify(request)
        candidates, profile = self._prepare(request, list(route.engine_candidates))
        return self._acquire(
            request,
            candidates,
            "search",
            route,
            profile,
            persistence_required=persistence_required,
        )

    def _enrich_request(
        self, request: WebRequest, *, persistence_required: bool
    ) -> _CaptureAcquisitionResult:
        request.validate()
        if request.mode is not RequestMode.READ:
            raise ValueError("AcquisitionBroker.enrich requires mode=read")
        if request.url and is_ebay_item_url(request.url):
            raise EnginePolicyBlocked("eBay item enrichment is unavailable", reason_code="connector_required")
        route = RouteDecision(
            route_class="compact_reader",
            engine_candidates=["http-html"],
            reasons=["public page enrichment uses the static HTML reader"],
        )
        candidates, profile = self._prepare(request, list(route.engine_candidates))
        return self._acquire(
            request,
            candidates,
            "read",
            route,
            profile,
            persistence_required=persistence_required,
        )

    def _prepare(
        self, request: WebRequest, candidates: list[str]
    ) -> tuple[list[str], SiteProfile | None]:
        if not candidates:
            route = classify(request)
            raise AcquisitionFailed(
                route.reasons[0]
                if route.reasons
                else f"no engine route for mode={request.mode.value}",
                route=route,
            )
        candidates, profile = self.profiles.apply(request, candidates)
        if request.preferred_engine in candidates and candidates[0] != request.preferred_engine:
            candidates = [request.preferred_engine] + [
                engine for engine in candidates if engine != request.preferred_engine
            ]
        if not candidates:
            raise AcquisitionFailed("site profile left no eligible engine candidates")
        return candidates, profile

    def _check_public_target(self, request: WebRequest, candidates: list[str]) -> None:
        if not request.url:
            return
        if candidates == ["fake"] and self.allow_test_engine:
            return
        check_target_policy(request.url, request.allowed_domains)

    def _acquire(
        self,
        request: WebRequest,
        candidates: list[str],
        operation: str,
        route: RouteDecision | None,
        profile: SiteProfile | None,
        *,
        persistence_required: bool,
    ) -> _CaptureAcquisitionResult:
        warnings: list[str] = []
        route_class = route.route_class if route is not None else "explicit"
        self._trace(
            warnings,
            "web.route",
            request,
            mode=request.mode.value,
            route_class=route_class,
            engine_ids=candidates,
            profile_id=profile.id if profile else None,
        )
        static = None
        if len(candidates) == 1 and candidates[0] in {"http", "http-html"}:
            try:
                selected = self.registry.get(candidates[0])
            except KeyError:
                selected = None
            if isinstance(selected, HttpConnector):
                static = selected
        qualification = None
        try:
            if static is None:
                self._check_public_target(request, candidates)
            else:
                start_url = canonical_url(request.url)
                qualification = static.qualification()
                self.profiles.public_decision(request, start_url, start_url, 0)
        except WeirEngineError as exc:
            self._trace(
                warnings,
                "web.policy.check",
                request,
                outcome="failure",
                failure_class=exc.failure_class.value,
                reason_code=exc.reason_code,
            )
            raise

        cache_decision = self.cache_policy.decide(request)
        cache_key: str | None = None
        web_cache = None
        chain = None
        cache_info: CacheInfo | None
        if self.cache is None:
            cache_info = CacheInfo("disabled", "no capture cache is configured")
        elif not cache_decision.enabled or (static and self.store is None) or request.source == "web":
            cache_info = CacheInfo("bypass", cache_decision.reason)
            self._trace(
                warnings,
                "web.cache.bypass",
                request,
                reason_code="cache_policy_bypass",
            )
        else:
            if static:
                web_cache = HttpCache(self.cache, self.store, request, candidates, self.max_capture_bytes,
                                      self.profiles, qualification[1])
            cache_key = web_cache.key if web_cache else self.cache.key_for(request, candidates, self.max_capture_bytes)
            try:
                cached = web_cache.lookup() if web_cache else self.cache.get(cache_key, cache_decision.ttl_seconds)
            except CacheIntegrityError as exc:
                self._trace(
                    warnings,
                    "web.cache.reject",
                    request,
                    cache_key=f"sha256:{cache_key}",
                    outcome="failure",
                    reason_code=exc.reason_code,
                )
                raise
            if cached is not None:
                cache_info = CacheInfo(
                    "hit", cache_decision.reason, cached.capture.capture_id, cached.age_seconds
                )
                self._trace(
                    warnings,
                    "web.cache.hit",
                    request,
                    capture_id=cached.capture.capture_id,
                    age_seconds=round(cached.age_seconds, 3),
                    cache_key=f"sha256:{cache_key}",
                )
                return _CaptureAcquisitionResult(
                    request=request,
                    capture=cached.capture,
                    attempts=(),
                    route=route,
                    profile=profile,
                    cache=cache_info,
                    warnings=tuple(warnings),
                )
            cache_info = CacheInfo("miss", cache_decision.reason)
            self._trace(
                warnings,
                "web.cache.miss",
                request,
                ttl_seconds=cache_decision.ttl_seconds,
                cache_key=f"sha256:{cache_key}",
            )

        attempts: list[EngineAttempt] = []
        capture: WebCapture | None = None
        for index, engine_id in enumerate(candidates):
            started = self._timer()
            try:
                engine = self.registry.get(engine_id)
                # Adapters receive their own copy. A buggy adapter cannot broaden
                # allowlists or rewrite the hashed request used for provenance.
                engine_request = WebRequest.from_dict(request.to_dict())
                if static:
                    result, chain = static.acquire(engine_request, self.profiles, qualification)
                elif operation == "read":
                    if not isinstance(engine, ReaderEngine):
                        raise TypeError(f"engine {engine_id!r} has no read capability")
                    result = engine.read(engine_request)
                else:
                    if not isinstance(engine, SearchEngine):
                        raise TypeError(f"engine {engine_id!r} has no search capability")
                    result = engine.search(engine_request)
                if not static and request.url and not (engine_id == "fake" and self.allow_test_engine):
                    # External readers may follow redirects internally. Revalidate
                    # the returned target before retaining or exposing evidence.
                    check_target_policy(result.final_url, request.allowed_domains)
                result, content_bytes, content_truncated = _bound_reader_result(
                    result, request.mode, self.max_capture_bytes
                )
                capture = WebCapture.from_reader_result(result, request)
            except Exception as exc:  # engine adapters are normalized at this boundary
                failure_class = _failure_class(exc)
                attempt = EngineAttempt(
                    engine=engine_id,
                    outcome="failure",
                    duration_ms=round((self._timer() - started) * 1000, 3),
                    failure_class=failure_class.value,
                    error=failure_class.value,
                    reason_code=getattr(exc, "reason_code", failure_class.value),
                    upstream_status=getattr(exc, "upstream_status", None),
                )
                attempts.append(attempt)
                self._trace(
                    warnings,
                    "web.reader.fetch" if operation == "read" else "web.connector.search",
                    request,
                    engine_id=engine_id,
                    outcome="failure",
                    failure_class=failure_class.value,
                    reason_code=getattr(exc, "reason_code", failure_class.value),
                    duration_ms=attempt.duration_ms,
                )
                if (isinstance(exc, EnginePolicyBlocked) or engine_id == "ebay" or failure_class in {
                    FailureClass.AUTH_REQUIRED, FailureClass.ACCESS_DENIED, FailureClass.RATE_LIMITED,
                    FailureClass.CHALLENGE, FailureClass.BLOCKED_TARGET, FailureClass.INCONCLUSIVE,
                    FailureClass.JAVASCRIPT_REQUIRED,
                }):
                    raise AcquisitionFailed(
                        attempt.reason_code or failure_class.value, attempts, route, failure_class
                    ) from exc
                if index + 1 < len(candidates):
                    self._trace(
                        warnings,
                        "web.engine.fallback",
                        request,
                        from_engine_id=engine_id,
                        to_engine_id=candidates[index + 1],
                        failure_class=failure_class.value,
                    )
                continue

            attempt = EngineAttempt(
                engine=engine_id,
                outcome="success",
                duration_ms=round((self._timer() - started) * 1000, 3),
            )
            attempts.append(attempt)
            self._trace(
                warnings,
                "web.reader.fetch" if operation == "read" else "web.connector.search",
                request,
                engine_id=engine_id,
                outcome="success",
                duration_ms=attempt.duration_ms,
                content_bytes=content_bytes,
                content_truncated=content_truncated,
            )
            break

        if capture is None:
            last_class = (
                FailureClass(attempts[-1].failure_class) if attempts else FailureClass.CANNOT_READ
            )
            raise AcquisitionFailed("all candidate engines failed", attempts, route, last_class)

        persistence: PersistenceInfo | None = None
        if self.store is not None:
            try:
                capture, persistence = self.store.persist(capture, request)
            except (OSError, ValueError) as exc:
                self._trace(
                    warnings,
                    "web.capture.persist",
                    request,
                    capture_id=capture.capture_id,
                    content_hash=capture.content_hash,
                    stored=False,
                    outcome="failure",
                    reason_code=getattr(exc, "reason_code", "evidence_content_unavailable"),
                )
                if persistence_required:
                    raise
                warnings.append(f"capture persistence failed: {exc}")
                persistence = PersistenceInfo(False, None, None, str(exc))
            else:
                self._trace(
                    warnings,
                    "web.capture.persist",
                    request,
                    capture_id=capture.capture_id,
                    content_hash=capture.content_hash,
                    stored=persistence.stored,
                    outcome="success",
                )
        capture = apply_capture_policy(capture, request)

        if static and chain and self.store is not None and persistence and persistence.stored and web_cache is None:
            proof = HttpCache(self.cache or FileCaptureCache(self.store.root / "cache"), self.store, request,
                              candidates, self.max_capture_bytes, self.profiles, qualification[1])
            proof.publish(capture, chain, 0)
        if self.cache is not None and cache_decision.enabled and cache_key is not None:
            try:
                if web_cache:
                    if persistence and persistence.stored and chain:
                        web_cache.publish(capture, chain, cache_decision.ttl_seconds)
                else:
                    self.cache.put(cache_key, capture)
            except OSError as exc:
                warnings.append(f"capture cache write failed: {exc}")

        return _CaptureAcquisitionResult(
            request=request,
            capture=capture,
            attempts=tuple(attempts),
            route=route,
            profile=profile,
            cache=cache_info,
            persistence=persistence,
            warnings=tuple(warnings),
            # Keep raw engine diagnostics out of the capture and public envelope.
            invalid_listings=(
                result.diagnostics.get("invalid_listings") if engine_id == "ebay" else None
            ),
        )

    def _bind_result(
        self,
        acquisition: AcquisitionEnvelope,
        result: _CaptureAcquisitionResult,
    ) -> AcquisitionResult:
        store = self.store
        if store is None:  # guarded before acquisition; keep this boundary fail closed
            raise RuntimeError("context-bound acquisition requires a durable CaptureStore")
        warnings = list(result.warnings)
        reference: EvidenceReference | None = None
        try:
            # Rehydrate to re-check any in-memory content against content_hash,
            # including captures that a retention policy deliberately does not store.
            WebCapture.from_dict(result.capture.to_dict())
            if (result.persistence is not None and result.persistence.stored) or (
                result.cache is not None and result.cache.status == "hit"
            ):
                store.verify_capture(result.capture)
            create_reference = (
                EvidenceReference.create_for_reusable_capture
                if result.cache is not None and result.cache.status == "hit"
                else EvidenceReference.create
            )
            reference = create_reference(
                evidence_ref_id=self._evidence_id_factory(),
                work_context=acquisition.work_context,
                request=acquisition.request,
                capture=result.capture,
            )
            reference_ref = store.persist_evidence_reference(reference)
            if reference.artifact_ref is not None:
                store.materialize_evidence(reference)
        except (OSError, TypeError, ValueError) as exc:
            self._trace(
                warnings,
                "web.evidence.bind",
                acquisition.request,
                envelope_hash=acquisition.envelope_hash,
                work_context_hash=acquisition.work_context.context_hash,
                evidence_ref_id=(
                    None if reference is None else reference.evidence_ref_id
                ),
                outcome="failure",
                reason_code=getattr(exc, "reason_code", "evidence_content_unavailable"),
            )
            raise
        self._trace(
            warnings,
            "web.evidence.bind",
            acquisition.request,
            envelope_hash=acquisition.envelope_hash,
            work_context_hash=acquisition.work_context.context_hash,
            evidence_ref_id=reference.evidence_ref_id,
            reference_hash=reference.reference_hash,
            capture_id=reference.capture_id,
            content_hash=reference.content_hash,
            capture_policy=reference.capture_policy,
            outcome="success",
        )
        return AcquisitionResult(
            acquisition=acquisition,
            evidence_reference=reference,
            evidence_reference_ref=reference_ref,
            _capture_result=replace(result, warnings=tuple(warnings)),
        )

    def _trace(
        self,
        warnings: list[str],
        name: str,
        request: WebRequest,
        **attributes: Any,
    ) -> None:
        try:
            self.trace_sink.emit(name, request, **attributes)
        except (OSError, TypeError, ValueError) as exc:
            warning = f"trace emission failed: {exc}"
            if warning not in warnings:
                warnings.append(warning)


def _failure_class(exc: Exception) -> FailureClass:
    if isinstance(exc, WeirEngineError):
        return exc.failure_class
    if isinstance(exc, KeyError):
        return FailureClass.ENGINE_UNAVAILABLE
    return FailureClass.UNKNOWN


def _bound_reader_result(
    result: ReaderResult, mode: RequestMode, max_bytes: int
) -> tuple[ReaderResult, int, bool]:
    encoded = json.dumps(
        result.content,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")
    content_bytes = len(encoded)
    if content_bytes <= max_bytes:
        return result, content_bytes, False
    if (mode is RequestMode.SEARCH or result.engine == "ebay" or
            (result.engine in {"http", "http-html"} and
             (not isinstance(result.content, dict) or "markdown" not in result.content
              or "commerce_fields" in result.content))):
        raise EngineCannotRead(
            f"structured result exceeds the {max_bytes}-byte normalized-content limit",
            reason_code="structured_content_too_large",
        )

    marker: dict[str, Any] = {
        "weir_truncated": True,
        "original_content_bytes": content_bytes,
        "preview": "",
    }
    overhead = len(json.dumps(marker, separators=(",", ":")).encode("utf-8"))
    preview = encoded[: max(max_bytes - overhead, 0)].decode("utf-8", errors="ignore")
    lower = 0
    upper = len(preview)
    while lower < upper:
        midpoint = (lower + upper + 1) // 2
        marker["preview"] = preview[:midpoint]
        size = len(json.dumps(marker, separators=(",", ":"), ensure_ascii=False).encode("utf-8"))
        if size <= max_bytes:
            lower = midpoint
        else:
            upper = midpoint - 1
    marker["preview"] = preview[:lower]
    diagnostics = dict(result.diagnostics)
    diagnostics.update({"content_bytes": content_bytes, "content_truncated": True})
    return replace(result, content=marker, diagnostics=diagnostics), content_bytes, True
