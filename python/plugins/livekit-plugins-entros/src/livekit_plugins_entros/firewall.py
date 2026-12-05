"""LiveKit Agents raw WebRTC track subscriber and @entros_voice_gate tool guard.

Subscribes to inbound caller 16 kHz WebRTC audio tracks BEFORE any noise
cancellation or STT processing, streams raw PCM16 frames to GET /v1/voice/stream,
stores the latest signed VoiceLivenessVerdict keyed by session_id (metadata only,
zero audio persistence), and gates privileged agent tools behind AgentPermit v2
with SEP-1036 or OpenID Connect CIBA Passkey step-up on suspicious or
insufficient_signal verdicts.
"""

from __future__ import annotations

import asyncio
import contextlib
import copy
import functools
import inspect
import time
from collections.abc import AsyncIterator, Awaitable, Callable, Mapping
from dataclasses import dataclass
from typing import Literal, Protocol, runtime_checkable

from pydantic import ValidationError

from entros_verify.canonical import hash_action_v2
from entros_verify.client import AsyncEntrosClient, StepUpChallengeResponse
from entros_verify.dpop import DpopJtiStore
from entros_verify.errors import CanonicalizationError
from entros_verify.jwks import JwksKeySource
from entros_verify.models import (
    DpopVerificationInput,
    OperatingProfile,
    PolicyV2,
    RefusalCode,
    VerificationResult,
    VoiceLivenessVerdict,
    WebAuthnAssertionInput,
)
from entros_verify.nonce_store import PermitNonceStoreV2
from entros_verify.policy import inspect_agent_permit_v2_async, verify_agent_permit_v2_async
from entros_verify.voice import (
    VoiceAnalyzeResponse,
    VoiceStreamCodec,
    verify_voice_liveness_verdict_async,
)

LiveKitStepUpMode = Literal["sep_1036", "oidc_ciba"]
DEFAULT_MAX_SESSIONS = 10_000
_VERDICT_SEVERITY: dict[str, int] = {
    "likely_human": 0,
    "insufficient_signal": 1,
    "suspicious": 2,
    "likely_synthetic": 3,
}


@runtime_checkable
class AudioFrameProtocol(Protocol):
    """Protocol matching livekit.rtc.AudioFrame."""

    @property
    def data(self) -> memoryview | bytes | bytearray: ...

    @property
    def sample_rate(self) -> int: ...

    @property
    def num_channels(self) -> int: ...


@runtime_checkable
class AudioFrameEventProtocol(Protocol):
    """Protocol matching livekit.rtc.AudioFrameEvent yielded by AudioStream."""

    @property
    def frame(self) -> AudioFrameProtocol: ...


@runtime_checkable
class AudioStreamProtocol(Protocol):
    """Async iterable yielding raw inbound WebRTC audio frames or frame events."""

    def __aiter__(self) -> AsyncIterator[AudioFrameEventProtocol | AudioFrameProtocol]: ...


@runtime_checkable
class VoiceStreamSinkProtocol(Protocol):
    """Protocol matching entros_verify.voice.VoiceStreamSession for streaming or testing."""

    async def __aenter__(self) -> VoiceStreamSinkProtocol: ...

    async def __aexit__(self, exc_type: object, exc: object, tb: object) -> None: ...

    async def send_audio(self, raw_audio_chunk: bytes) -> None: ...

    async def finish_utterance(self) -> None: ...

    async def stop(self) -> None: ...

    def receive_verdicts(self) -> AsyncIterator[VoiceAnalyzeResponse]: ...


@dataclass(frozen=True)
class SessionVerdictRecord:
    """Latest verified signed VoiceLivenessVerdict stored in memory for a call session."""

    session_id: str
    verdict_jws: str
    verdict: VoiceLivenessVerdict
    received_at: int


class EntrosVoiceGateBlocked(Exception):
    """Raised when a gated LiveKit tool cannot execute without step-up or valid permit."""

    def __init__(
        self,
        *,
        reason: str,
        step_up: StepUpChallengeResponse | None = None,
        verification: VerificationResult | None = None,
    ) -> None:
        self.reason = reason
        self.step_up = step_up
        self.verification = verification
        super().__init__(f"Entros voice gate blocked tool execution: {reason}")


def _extract_raw_pcm(item: AudioFrameEventProtocol | AudioFrameProtocol) -> tuple[bytes, int]:
    nested: object = getattr(item, "frame", None)
    target: object = nested if nested is not None else item
    data = getattr(target, "data", None)
    sample_rate = getattr(target, "sample_rate", None)
    if (
        not isinstance(data, (bytes, bytearray, memoryview))
        or not isinstance(sample_rate, int)
        or isinstance(sample_rate, bool)
    ):
        raise TypeError("Audio stream item missing valid PCM data or integer sample_rate")
    return bytes(data), sample_rate


class EntrosVoiceFirewall:
    """Subscribes to raw LiveKit WebRTC tracks and tracks latest signed verdicts by session_id.

    Audio bytes are forwarded directly to /v1/voice/stream without upstream denoising
    and are never persisted to disk or retained in session state.
    """

    def __init__(
        self,
        *,
        client: AsyncEntrosClient | None = None,
        jwks: JwksKeySource | Mapping[str, object] | None = None,
        revoked_kids: set[str] | frozenset[str] | None = None,
        operating_profile: OperatingProfile = "webrtc_16k",
        stream_factory: Callable[[str], VoiceStreamSinkProtocol] | None = None,
        clock: Callable[[], int] | None = None,
        max_sessions: int = DEFAULT_MAX_SESSIONS,
    ) -> None:
        if max_sessions < 1:
            raise ValueError("max_sessions must be >= 1")
        self._client = client
        self._jwks = jwks if jwks is not None else (client.jwks if client is not None else None)
        self._revoked_kids = frozenset(revoked_kids) if revoked_kids is not None else None
        self._operating_profile = operating_profile
        self._stream_factory = stream_factory
        self._clock = clock or (lambda: int(time.time()))
        self._max_sessions = max_sessions
        self._verdicts: dict[str, SessionVerdictRecord] = {}

    @property
    def client(self) -> AsyncEntrosClient | None:
        return self._client

    def _evict_expired(self, now: int) -> None:
        expired = [sid for sid, rec in self._verdicts.items() if now >= rec.verdict.exp]
        for sid in expired:
            self._verdicts.pop(sid, None)

    def get_latest_verdict(self, session_id: str) -> SessionVerdictRecord | None:
        """Return the latest non-expired verified VoiceLivenessVerdict record for session_id."""
        now = self._clock()
        rec = self._verdicts.get(session_id)
        if rec is None:
            return None
        if now >= rec.verdict.exp:
            self._verdicts.pop(session_id, None)
            return None
        # Refresh LRU order on active reads.
        self._verdicts[session_id] = self._verdicts.pop(session_id)
        return rec

    def clear_session(self, session_id: str) -> None:
        """Remove verdict metadata when a LiveKit room session closes."""
        self._verdicts.pop(session_id, None)

    async def record_verdict_jws(
        self,
        session_id: str,
        verdict_jws: str,
        *,
        now_seconds: int | None = None,
    ) -> SessionVerdictRecord | None:
        """Verify an incoming signed VoiceLivenessVerdict JWS offline and store it by session_id.

        Rejects out-of-order stale verdicts and same-second severity downgrades so an
        older or weaker verdict cannot overwrite an active alert.
        """
        if self._jwks is None:
            raise ValueError("jwks or client with jwks must be configured to verify verdicts")
        now = self._clock() if now_seconds is None else now_seconds
        res = await verify_voice_liveness_verdict_async(
            verdict_jws,
            jwks=self._jwks,
            revoked_kids=self._revoked_kids,
            now_seconds=now,
        )
        if not res.ok or res.verdict is None:
            return None
        if res.verdict.session_id != session_id:
            return None

        self._evict_expired(now)
        existing = self._verdicts.get(session_id)
        if existing is not None:
            if res.verdict.iat < existing.verdict.iat:
                return None
            if (
                res.verdict.iat == existing.verdict.iat
                and _VERDICT_SEVERITY.get(res.verdict.verdict, 1)
                < _VERDICT_SEVERITY.get(existing.verdict.verdict, 1)
            ):
                return None

        if session_id in self._verdicts:
            self._verdicts.pop(session_id, None)
        elif len(self._verdicts) >= self._max_sessions:
            # Prefer evicting the least-recently-used non-synthetic session first.
            evict_sid = next(
                (
                    sid
                    for sid, stored in self._verdicts.items()
                    if stored.verdict.verdict != "likely_synthetic"
                ),
                None,
            )
            if evict_sid is None:
                evict_sid = next(iter(self._verdicts))
            self._verdicts.pop(evict_sid, None)

        record = SessionVerdictRecord(
            session_id=session_id,
            verdict_jws=verdict_jws,
            verdict=res.verdict,
            received_at=now,
        )
        self._verdicts[session_id] = record
        return record

    def _open_stream(self, session_id: str) -> VoiceStreamSinkProtocol:
        if self._stream_factory is not None:
            return self._stream_factory(session_id)
        if self._client is None:
            raise ValueError("AsyncEntrosClient or stream_factory is required for live track streaming")
        codec: VoiceStreamCodec = "pcm16_8k" if self._operating_profile == "telephony_8k" else "pcm16_16k"
        return self._client.stream_voice(
            session_id=session_id,
            codec=codec,
            operating_profile=self._operating_profile,
        )

    async def attach_raw_audio_track(
        self,
        *,
        session_id: str,
        audio_stream: AudioStreamProtocol,
        denoiser_applied: bool = False,
    ) -> SessionVerdictRecord | None:
        """Consume raw 16 kHz WebRTC audio before any denoiser/STT and stream to /v1/voice/stream.

        Fails closed if denoiser_applied is True so neural denoisers never sit upstream
        of voice anti-spoofing.
        """
        if denoiser_applied:
            raise ValueError(
                "Upstream denoising is forbidden before Entros voice liveness scoring; "
                "subscribe to the raw inbound WebRTC track before noise cancellation or STT."
            )

        sink = self._open_stream(session_id)
        async with sink:
            async def _recv_loop() -> None:
                async for item in sink.receive_verdicts():
                    await self.record_verdict_jws(session_id, item.verdict_jws)

            recv_task = asyncio.create_task(_recv_loop())
            try:
                async for frame_item in audio_stream:
                    if recv_task.done():
                        break
                    raw_pcm, sample_rate = _extract_raw_pcm(frame_item)
                    if sample_rate <= 0:
                        raise ValueError("Audio frame sample_rate must be positive")
                    if raw_pcm:
                        await sink.send_audio(raw_pcm)
                if not recv_task.done():
                    await sink.finish_utterance()
                    await sink.stop()
                await recv_task
            finally:
                if not recv_task.done():
                    recv_task.cancel()
                    with contextlib.suppress(asyncio.CancelledError):
                        await recv_task

        return self.get_latest_verdict(session_id)


def _is_framework_context_arg(
    param_name: str,
    value: object,
    *,
    is_first_param: bool,
    context_params: frozenset[str],
) -> bool:
    if param_name in context_params:
        return True
    if is_first_param and param_name in ("self", "cls"):
        return True
    if isinstance(value, (str, bytes, int, float, bool, list, dict, tuple, type(None))):
        return False
    return type(value).__name__ in ("RunContext", "Context", "ToolContext")


def _active_voice_alert_reason(
    verdict: VoiceLivenessVerdict,
    policy: PolicyV2,
) -> RefusalCode | None:
    if verdict.verdict == "likely_synthetic":
        return RefusalCode.VOICE_VERDICT_NOT_ALLOWED
    voice_rules = policy.voice_rules
    max_spans = voice_rules.max_partial_spoof_spans if voice_rules is not None else 0
    max_prob = voice_rules.max_partial_spoof_probability if voice_rules is not None else None
    reject_drift = voice_rules.reject_on_consistency_drift if voice_rules is not None else True
    if len(verdict.partial_spoof_spans) > max_spans or (
        max_prob is not None
        and any(span.spoof_probability > max_prob for span in verdict.partial_spoof_spans)
    ):
        return RefusalCode.PARTIAL_SPOOF_DETECTED
    if reject_drift and verdict.consistency_drift.status == "elevated":
        return RefusalCode.CONSISTENCY_DRIFT_EXCEEDED
    return None


def entros_voice_gate(
    *,
    policy: PolicyV2,
    audience: str,
    nonce_store: PermitNonceStoreV2,
    jwks: JwksKeySource | Mapping[str, object],
    firewall: EntrosVoiceFirewall | None = None,
    client: AsyncEntrosClient | None = None,
    server: str = "livekit-voice-agent",
    tool_name: str | None = None,
    step_up_mode: LiveKitStepUpMode = "sep_1036",
    subject: str | None = None,
    actor: Mapping[str, object] | None = None,
    voice_jwks: JwksKeySource | Mapping[str, object] | None = None,
    scitt_jwks: JwksKeySource | Mapping[str, object] | None = None,
    revoked_kids: set[str] | frozenset[str] | None = None,
    dpop_jti_store: DpopJtiStore | None = None,
    context_params: set[str] | frozenset[str] | None = None,
    block_voice_only_permits_on_active_alert: bool = True,
    require_registered_nonce: bool = False,
    raise_on_block: bool = False,
    clock: Callable[[], int] | None = None,
) -> Callable[[Callable[..., object]], Callable[..., Awaitable[object]]]:
    """Decorate a LiveKit Agent tool to require a verified AgentPermit v2.

    When no valid permit is attached and the active session verdict is suspicious,
    insufficient_signal, or missing, triggers SEP-1036 or OIDC CIBA Passkey step-up
    instead of executing the privileged tool. Enforces session continuity binding
    between the presented permit, tool arguments, and the active call session_id.
    """
    now_fn = clock or (lambda: int(time.time()))
    excluded_context = frozenset(context_params or ())

    def _deny_or_raise(
        reason: RefusalCode,
        detail: str,
        *,
        now: int,
        decision: str = "deny",
        step_up_required: bool | None = None,
        verification: VerificationResult | None = None,
    ) -> dict[str, object]:
        eff_verification = verification or VerificationResult(
            ok=False,
            decision="unavailable" if decision == "unavailable" else "deny",
            reason=reason,
            detail=detail,
            evaluated_at=now,
        )
        if raise_on_block:
            raise EntrosVoiceGateBlocked(reason=reason.value, verification=eff_verification)
        out: dict[str, object] = {
            "decision": decision,
            "reason": reason.value,
            "detail": detail,
        }
        if step_up_required is not None:
            out["step_up_required"] = step_up_required
        return out

    def _decorator(fn: Callable[..., object]) -> Callable[..., Awaitable[object]]:
        resolved_tool = tool_name or getattr(fn, "__name__", "voice_tool")
        sig = inspect.signature(fn)
        first_param_name = next(iter(sig.parameters), None)

        @functools.wraps(fn)
        async def _wrapper(*args: object, **kwargs: object) -> object:
            call_kwargs = dict(kwargs)
            entros_session_raw = call_kwargs.pop("entros_session_id", None)
            p_entros = call_kwargs.pop("entros_permit", None)
            p_snake = call_kwargs.pop("permit_jws", None)
            p_camel = call_kwargs.pop("permitJws", None)
            call_sub_raw = call_kwargs.pop("entros_sub", None)
            call_actor_raw = call_kwargs.pop("entros_actor", None)
            webauthn_raw = call_kwargs.pop("webauthn_assertion", None)
            dpop_raw = call_kwargs.pop("dpop", None)

            now = now_fn()
            provided_permits = [p for p in (p_entros, p_snake, p_camel) if p is not None]
            if len(provided_permits) > 1 and any(
                p != provided_permits[0] for p in provided_permits[1:]
            ):
                return _deny_or_raise(
                    RefusalCode.INVALID_PERMIT,
                    "Conflicting permit arguments",
                    now=now,
                )
            permit_raw = provided_permits[0] if provided_permits else None
            permit_jws = permit_raw if isinstance(permit_raw, str) and permit_raw else None

            # Bind complete signature before step-up or nonce consumption.
            bound = sig.bind(*args, **call_kwargs)
            bound.apply_defaults()

            bound_session_raw = bound.arguments.get("session_id")
            if (
                isinstance(entros_session_raw, str)
                and entros_session_raw
                and isinstance(bound_session_raw, str)
                and bound_session_raw
                and entros_session_raw != bound_session_raw
            ):
                return _deny_or_raise(
                    RefusalCode.CONTINUITY_BROKEN,
                    "entros_session_id does not match tool session_id argument",
                    now=now,
                )
            if isinstance(entros_session_raw, str) and entros_session_raw:
                session_id = entros_session_raw
            elif isinstance(bound_session_raw, str) and bound_session_raw:
                session_id = bound_session_raw
            else:
                session_id = ""

            tool_arguments: dict[str, object] = {}
            for param_name, param_value in list(bound.arguments.items()):
                if _is_framework_context_arg(
                    param_name,
                    param_value,
                    is_first_param=(param_name == first_param_name),
                    context_params=excluded_context,
                ):
                    continue
                try:
                    snapshot = copy.deepcopy(param_value)
                except Exception as exc:
                    return _deny_or_raise(
                        RefusalCode.REQUEST_DIGEST_MISMATCH,
                        f"Tool argument '{param_name}' cannot be snapshotted: {type(exc).__name__}",
                        now=now,
                    )
                tool_arguments[param_name] = snapshot
                bound.arguments[param_name] = snapshot

            action: dict[str, object] = {
                "kind": "voice.tool_call",
                "server": server,
                "tool": resolved_tool,
                "arguments": tool_arguments,
            }
            try:
                hash_action_v2(action)
            except CanonicalizationError as exc:
                return _deny_or_raise(
                    RefusalCode.REQUEST_DIGEST_MISMATCH,
                    f"Tool action failed canonicalization: {exc}",
                    now=now,
                )

            latest = firewall.get_latest_verdict(session_id) if (firewall and session_id) else None
            if permit_jws is None:
                verdict_val = latest.verdict.verdict if latest is not None else "insufficient_signal"
                if latest is not None:
                    alert_reason = _active_voice_alert_reason(latest.verdict, policy)
                    if alert_reason is not None:
                        return _deny_or_raise(
                            alert_reason,
                            f"Active session voice verdict blocked tool execution: {alert_reason.value}",
                            now=now,
                            step_up_required=False,
                        )

                active_client = client or (firewall.client if firewall else None)
                step_up_resp: StepUpChallengeResponse | None = None
                effective_sub = (
                    call_sub_raw
                    if isinstance(call_sub_raw, str) and call_sub_raw
                    else (subject or (f"session:{session_id}" if session_id else "anonymous"))
                )
                effective_actor: Mapping[str, object] = (
                    call_actor_raw
                    if isinstance(call_actor_raw, Mapping)
                    else (actor or {"id": f"livekit:{server}"})
                )
                if active_client is not None:
                    step_up_resp = await active_client.request_step_up(
                        protocol=step_up_mode,
                        sub=effective_sub,
                        actor=effective_actor,
                        aud=audience,
                        policy_id=policy.policy_id,
                        action=action,
                        session_id=session_id or None,
                        voice_verdict_jws=latest.verdict_jws if latest is not None else None,
                        summary=f"Step-up required for {server}:{resolved_tool} ({verdict_val})",
                    )
                if raise_on_block:
                    raise EntrosVoiceGateBlocked(
                        reason=f"step_up_required:{verdict_val}",
                        step_up=step_up_resp,
                    )
                return {
                    "decision": "step_up_required",
                    "mode": step_up_mode,
                    "voice_verdict": verdict_val,
                    "policy_id": policy.policy_id,
                    "step_up": (
                        {
                            "jti": step_up_resp.jti,
                            "protocol": step_up_resp.protocol,
                            "approval_url": step_up_resp.approval_url,
                            "challenge_b64url": step_up_resp.challenge_b64url,
                            "expires_at": step_up_resp.expires_at,
                            "auth_req_id": step_up_resp.auth_req_id,
                        }
                        if step_up_resp is not None
                        else None
                    ),
                }

            if not session_id:
                return _deny_or_raise(
                    RefusalCode.CONTINUITY_BROKEN,
                    "Active LiveKit session_id is required to verify session continuity",
                    now=now,
                )

            webauthn_input: WebAuthnAssertionInput | None = None
            if isinstance(webauthn_raw, WebAuthnAssertionInput):
                webauthn_input = webauthn_raw
            elif isinstance(webauthn_raw, Mapping):
                try:
                    webauthn_input = WebAuthnAssertionInput.model_validate(webauthn_raw)
                except ValidationError:
                    return _deny_or_raise(
                        RefusalCode.WEBAUTHN_ASSERTION_INVALID,
                        "Malformed webauthn_assertion payload",
                        now=now,
                    )
            elif webauthn_raw is not None:
                return _deny_or_raise(
                    RefusalCode.WEBAUTHN_ASSERTION_INVALID,
                    "Malformed webauthn_assertion payload",
                    now=now,
                )

            dpop_input: DpopVerificationInput | None = None
            if isinstance(dpop_raw, DpopVerificationInput):
                dpop_input = dpop_raw
            elif isinstance(dpop_raw, Mapping):
                try:
                    dpop_input = DpopVerificationInput.model_validate(dpop_raw)
                except ValidationError:
                    return _deny_or_raise(
                        RefusalCode.DPOP_PROOF_INVALID,
                        "Malformed dpop verification payload",
                        now=now,
                    )
            elif dpop_raw is not None:
                return _deny_or_raise(
                    RefusalCode.DPOP_PROOF_INVALID,
                    "Malformed dpop verification payload",
                    now=now,
                )

            # When continuous voice monitoring has recorded a newer spoof/drift alert on
            # this session, block voice-only permits without burning their nonce while still
            # allowing separately approved Passkey step-up permits carrying webauthn_uv.
            if block_voice_only_permits_on_active_alert and latest is not None:
                alert_reason = _active_voice_alert_reason(latest.verdict, policy)
                if alert_reason is not None:
                    inspected = await inspect_agent_permit_v2_async(
                        permit_jws,
                        policy=policy,
                        expected_audience=audience,
                        jwks=jwks,
                        action=action,
                        expected_session_id=session_id,
                        now_seconds=now_fn,
                        voice_jwks=voice_jwks,
                        scitt_jwks=scitt_jwks,
                        revoked_kids=revoked_kids,
                        webauthn_assertion=webauthn_input,
                        dpop=dpop_input,
                    )
                    if not inspected.ok or inspected.permit is None:
                        reason = inspected.reason or RefusalCode.INVALID_PERMIT
                        return _deny_or_raise(
                            reason,
                            inspected.detail or "AgentPermit v2 verification failed",
                            now=inspected.evaluated_at,
                            decision=inspected.decision,
                            verification=inspected,
                        )
                    if (
                        "webauthn_uv" not in inspected.permit.modality
                        and latest.verdict.iat >= inspected.permit.freshness_verified_at
                    ):
                        return _deny_or_raise(
                            alert_reason,
                            "Newer active session voice alert invalidated voice-only permit",
                            now=now_fn(),
                        )

            result = await verify_agent_permit_v2_async(
                permit_jws,
                policy=policy,
                expected_audience=audience,
                jwks=jwks,
                action=action,
                expected_session_id=session_id,
                now_seconds=now_fn,
                voice_jwks=voice_jwks,
                scitt_jwks=scitt_jwks,
                revoked_kids=revoked_kids,
                webauthn_assertion=webauthn_input,
                dpop=dpop_input,
                dpop_jti_store=dpop_jti_store,
                nonce_store=nonce_store,
                require_registered_nonce=require_registered_nonce,
            )
            if not result.ok or result.permit is None:
                deny_reason = result.reason.value if result.reason else "denied"
                if raise_on_block:
                    raise EntrosVoiceGateBlocked(reason=deny_reason, verification=result)
                return {
                    "decision": result.decision,
                    "reason": deny_reason,
                    "detail": result.detail,
                }

            output = fn(*bound.args, **bound.kwargs)
            if inspect.isawaitable(output):
                return await output
            return output

        return _wrapper

    return _decorator
