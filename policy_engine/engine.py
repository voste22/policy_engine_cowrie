# SPDX-License-Identifier: BSD-3-Clause
# SPDX-FileCopyrightText: 2026 Steve Osoro
"""
Hook dispatcher. The engine owns:

- the registry of (hook_name -> [policy, ...]) in CLAUDE.md §16 order,
- the per-session PolicyContext dictionary keyed by transport_id,
- the SQLite store,
- the JSONL logger configuration.

Each hook entry is wrapped in wrap_engine_entry() so engine-level
exceptions never crash Cowrie. Each per-policy call inside the dispatch
is wrapped in safe_policy_call() so a single broken policy doesn't take
down the rest.

Phase 1: every policy is a disabled stub; the engine wires them up but
they all return [] or LogOnlyDecision. The infrastructure is the
deliverable.
"""

from __future__ import annotations

import random
from typing import Any

from policy_engine.context import PolicyContext
from policy_engine.decisions import (
    AssignBucketDecision,
    AssignProfileDecision,
    CloseDecision,
    Decision,
    DelayDecision,
    EnterDeepEngagementDecision,
    LogOnlyDecision,
    RecordArtifactDecision,
    RewriteResponseDecision,
    UpdateDepthScoreDecision,
)
from policy_engine.loader import EngineConfig
from policy_engine.logger import log_decision
from policy_engine.persona import HostProfile
from policy_engine.persona_registry import PersonaRegistry
from policy_engine.policies.base import BasePolicy
from policy_engine.safety import wrap_engine_entry
from policy_engine.storage import PolicyStorage


# Hook names. Keep in sync with hooks.py and CLAUDE.md §16.
HOOK_CONNECT = "connect"
HOOK_KEX = "kex"
HOOK_AUTH = "auth"
HOOK_COMMAND = "command"
HOOK_TUNNEL = "tunnel"
HOOK_SESSION_CLOSE = "session_close"
HOOK_REALM_REQUEST = "realm_request"  # Phase 2: persona application time
HOOK_FILE_DOWNLOAD = "file_download"  # Phase 6: post-capture observer


class Engine:
    """The policy engine. One instance per Cowrie process. Constructed by
    policy_engine.bootstrap() during Twisted plugin setup."""

    def __init__(
        self,
        config: EngineConfig,
        storage: PolicyStorage,
        policies: list[BasePolicy],
        persona_registry: PersonaRegistry,
    ) -> None:
        self._config = config
        self._storage = storage
        self._policies = list(policies)
        self._persona_registry = persona_registry
        self._contexts: dict[str, PolicyContext] = {}
        # Deterministic randomness for any policy that needs jitter.
        self._random = random.Random(config.deployment_seed or None)

        # Build per-hook ordered policy lists per CLAUDE.md §16.
        self._hook_order: dict[str, list[BasePolicy]] = {
            HOOK_CONNECT: self._select_in_order(["p3_rate_throttling"]),
            HOOK_KEX: [],  # No policy decisions at KEX time; HASSH propagation only.
            HOOK_AUTH: self._select_in_order(
                [
                    "p8_repeat_attacker",
                    "p1_credential_router",
                    "p2_fingerprint_consistency",
                ]
            ),
            HOOK_COMMAND: self._select_in_order(
                [
                    "p4_key_injection",
                    "p2_fingerprint_consistency",
                    "p7_depth_scoring",
                    "p5_malware_capture",
                ]
            ),
            HOOK_TUNNEL: self._select_in_order(["p6_tunnel_logging"]),
            HOOK_SESSION_CLOSE: self._select_in_order(["p8_repeat_attacker"]),
            # No policies dispatch at realm_request; the engine itself
            # applies the pinned persona in on_realm_request_avatar.
            HOOK_REALM_REQUEST: [],
            # File-download events arrive from the policy_engine_observer
            # output plugin (Phase 6). Only P5 listens.
            HOOK_FILE_DOWNLOAD: self._select_in_order(["p5_malware_capture"]),
        }

        # Give P3 access to the seeded RNG so its jitter is reproducible
        # under a fixed deployment_seed (CLAUDE.md §15.5).
        for policy in self._policies:
            attach = getattr(policy, "attach_random", None)
            if callable(attach):
                try:
                    attach(self._random)
                except Exception:
                    pass

    # ----- public properties --------------------------------------------

    @property
    def enabled(self) -> bool:
        return self._config.enabled

    @property
    def config(self) -> EngineConfig:
        return self._config

    @property
    def storage(self) -> PolicyStorage:
        return self._storage

    @property
    def persona_registry(self) -> PersonaRegistry:
        return self._persona_registry

    @property
    def random(self) -> random.Random:
        return self._random

    def policies(self) -> list[BasePolicy]:
        return list(self._policies)

    # ----- session lifecycle --------------------------------------------

    def get_or_create_context(
        self, transport_id: str, src_ip: str, src_port: int
    ) -> PolicyContext:
        ctx = self._contexts.get(transport_id)
        if ctx is None:
            ctx = PolicyContext(
                transport_id=transport_id,
                src_ip=src_ip,
                src_port=src_port,
            )
            self._contexts[transport_id] = ctx
        return ctx

    def get_context(self, transport_id: str) -> PolicyContext | None:
        return self._contexts.get(transport_id)

    def drop_context(self, transport_id: str) -> PolicyContext | None:
        return self._contexts.pop(transport_id, None)

    # ----- hook dispatchers ---------------------------------------------

    @wrap_engine_entry(HOOK_CONNECT)
    def on_connect(self, transport: Any) -> list[Decision]:
        """Called from HoneyPotSSHTransport.connectionMade (patch 02)."""
        if not self.enabled:
            return []
        ctx = self.get_or_create_context(
            transport_id=getattr(transport, "transportId", "unknown"),
            src_ip=self._safe_peer_host(transport),
            src_port=self._safe_peer_port(transport),
        )
        decisions = self._dispatch(
            HOOK_CONNECT, ctx, {"transport_id": ctx.transport_id}
        )
        # Apply behavioural decisions to the underlying transport.
        # Wrapped in a separate try so engine-level apply failures don't
        # corrupt the returned list.
        try:
            self._apply_connect_decisions(transport, decisions)
        except Exception:
            pass
        return decisions

    def _apply_connect_decisions(
        self, transport: Any, decisions: list[Decision]
    ) -> None:
        """Translate connect-time decisions into reactor actions.

        - DelayDecision → pauseProducing on the TCP transport, then
          resumeProducing after `reactor.callLater(seconds)`. The SSH
          server doesn't read from the socket during that interval; the
          attacker's scanner waits for our response. Non-blocking; only
          this one src_ip's session is paused.
        - CloseDecision → transport.loseConnection(). The attacker sees
          a TCP close, comparable to OpenSSH's max-connection refusal.

        Both calls are wrapped so a missing reactor (unit-test context)
        or a fake transport never crashes the policy hook.
        """
        for d in decisions:
            if isinstance(d, DelayDecision) and d.seconds > 0:
                self._apply_delay(transport, d.seconds)
            elif isinstance(d, CloseDecision):
                self._apply_close(transport)

    @staticmethod
    def _apply_delay(transport: Any, seconds: float) -> None:
        try:
            from twisted.internet import reactor as _reactor

            tcp = getattr(transport, "transport", None)
            if tcp is None:
                return
            pause = getattr(tcp, "pauseProducing", None)
            resume = getattr(tcp, "resumeProducing", None)
            if pause is None or resume is None:
                return
            pause()
            # Clamp to a sane upper bound so a misconfigured threshold
            # can't keep a socket half-open for hours.
            clamped = max(0.0, min(float(seconds), 30.0))
            _reactor.callLater(clamped, _safe_resume, resume)
        except Exception:
            return

    @staticmethod
    def _apply_close(transport: Any) -> None:
        try:
            tcp = getattr(transport, "transport", None)
            if tcp is None:
                return
            lose = getattr(tcp, "loseConnection", None)
            if callable(lose):
                lose()
        except Exception:
            return

    @wrap_engine_entry(HOOK_KEX)
    def on_kex(
        self, transport: Any, hassh: str, hassh_algorithms: str
    ) -> list[Decision]:
        """Called from HoneyPotSSHTransport.ssh_KEXINIT (patch 02). Populates
        HASSH on the per-session context; returns no decisions in Phase 1."""
        if not self.enabled:
            return []
        transport_id = getattr(transport, "transportId", None)
        if not transport_id:
            return []
        ctx = self._contexts.get(transport_id)
        if ctx is not None:
            ctx.hassh = hassh
            ctx.hassh_algorithms = hassh_algorithms
        return self._dispatch(HOOK_KEX, ctx, {"hassh": hassh})

    @wrap_engine_entry(HOOK_AUTH)
    def on_auth(
        self,
        transport: Any,
        username: str,
        success: bool,
        src_ip: str,
    ) -> list[Decision]:
        """Called from HoneypotPasswordChecker.checkUserPass (patch 02).

        `transport` is typically None at this site (the checker doesn't
        have one in scope). We match the existing context by src_ip so
        that the original transport-keyed context (created at on_connect)
        receives the auth update — rather than creating a phantom keyed
        by src_ip, which would dissociate auth from the session.
        """
        if not self.enabled:
            return []

        ctx = self._resolve_auth_context(transport, src_ip)
        # Pick HASSH off the transport if available (patch 01).
        if ctx.hassh is None:
            ctx.hassh = getattr(transport, "hassh", None)
            ctx.hassh_algorithms = getattr(transport, "hasshAlgorithms", None)

        ctx.username = username
        ctx.auth_succeeded = bool(success)

        return self._dispatch(
            HOOK_AUTH,
            ctx,
            {"username": username, "success": success, "src_ip": src_ip},
        )

    @wrap_engine_entry(HOOK_REALM_REQUEST)
    def on_realm_request_avatar(self, server: Any, src_ip: str | None) -> list[Decision]:
        """Called from HoneyPotRealm.requestAvatar (patch 03).

        Applies the pinned persona to the freshly-built CowrieServer:
        hostname, arch. Other fields (kernel_*) are read from
        CowrieConfig and from the server's hostname attribute by the
        commands, so updating those two is enough for the minimum
        coverage in CLAUDE.md §18.

        `src_ip` is the `mind` parameter passed by Twisted's portal,
        which userauth.py passes as srcIp. We match the existing
        context by src_ip.
        """
        if not self.enabled:
            return []
        ctx = self._find_ctx_for_realm(src_ip)
        if ctx is None or ctx.profile is None:
            return []
        # Apply persona to the freshly-built CowrieServer.
        try:
            server.hostname = ctx.profile.hostname
            server.arch = ctx.profile.arch
        except Exception:
            # Server objects from non-shell backends may differ. Stay safe.
            pass
        return []

    @wrap_engine_entry(HOOK_FILE_DOWNLOAD)
    def on_file_download(self, event: dict[str, Any]) -> list[Decision]:
        """Called from cowrie.output.policy_engine_observer when a
        cowrie.session.file_download (or .failed) event passes through
        Cowrie's log pipeline. We correlate the event back to a session
        by its `session` UUID and dispatch to P5.

        `event` is the dict that Cowrie's Output.emit built; it includes
        eventid, session, src_ip, plus the wget/curl-specific fields
        (url, outfile, shasum).
        """
        if not self.enabled:
            return []
        session_uuid = event.get("session")
        src_ip = event.get("src_ip", "")
        # Look up the active context by session UUID (== transport_id).
        ctx: PolicyContext | None = None
        if session_uuid:
            ctx = self._contexts.get(session_uuid)
        if ctx is None and src_ip:
            # Fall back to the most recent context for this src_ip.
            for candidate in reversed(list(self._contexts.values())):
                if candidate.src_ip == src_ip:
                    ctx = candidate
                    break
        if ctx is None:
            # No live context (event arrived after session_close, or the
            # engine started mid-session). Synthesize a transient ctx so
            # P5 can still record the artifact with the available facts.
            ctx = PolicyContext(
                transport_id=session_uuid or src_ip or "unknown",
                src_ip=src_ip,
                src_port=0,
            )
        return self._dispatch(HOOK_FILE_DOWNLOAD, ctx, {"event": event})

    def get_persona_for_protocol(self, protocol: Any) -> HostProfile | None:
        """Look up the current persona via a HoneyPotBaseProtocol-like
        object. Patched Cowrie commands (uname, free) call this."""
        ctx = self._ctx_from_protocol(protocol)
        if ctx is not None and ctx.profile is not None:
            return ctx.profile
        return None

    @wrap_engine_entry(HOOK_COMMAND)
    def on_command(self, protocol: Any, line: str) -> list[Decision]:
        """Called from HoneyPotShell.lineReceived (patch 02).

        `protocol` is the HoneyPotBaseProtocol instance. Its
        protocol.factory chain leads to the transport; HASSH (from patch
        01) is read from there if not already on ctx.
        """
        if not self.enabled:
            return []
        ctx = self._ctx_from_protocol(protocol)
        if ctx is None:
            return []
        ctx.record_command(line)
        # Stash the protocol so policies needing protocol.fs / protocol.user
        # (e.g., P4 read-after-write writes) can reach it without
        # changing the dispatch signature.
        ctx.protocol_ref = protocol
        return self._dispatch(HOOK_COMMAND, ctx, {"command": line})

    @wrap_engine_entry(HOOK_TUNNEL)
    def on_tunnel_request(
        self,
        avatar: Any,
        dst_ip: str,
        dst_port: int,
        src_ip: str,
        src_port: int,
    ) -> list[Decision]:
        """Called from cowrieOpenConnectForwardingClient (patch 02).

        Note: by default Cowrie already refuses tunnel requests via
        FakeForwardingChannel. P6 only sharpens this. Phase 1 just logs.
        """
        if not self.enabled:
            return []
        ctx = self._ctx_from_avatar(avatar, fallback_src=src_ip, fallback_port=src_port)
        return self._dispatch(
            HOOK_TUNNEL,
            ctx,
            {
                "dst_ip": dst_ip,
                "dst_port": dst_port,
                "src_ip": src_ip,
                "src_port": src_port,
            },
        )

    @wrap_engine_entry(HOOK_SESSION_CLOSE)
    def on_session_close(self, transport: Any) -> list[Decision]:
        """Called from HoneyPotSSHTransport.connectionLost (patch 02)."""
        if not self.enabled:
            return []
        transport_id = getattr(transport, "transportId", None)
        if not transport_id:
            return []
        ctx = self._contexts.get(transport_id)
        if ctx is None:
            return []
        decisions = self._dispatch(HOOK_SESSION_CLOSE, ctx, {})
        # Always drop the context, even if no policies ran.
        self.drop_context(transport_id)
        return decisions

    # ----- internals ----------------------------------------------------

    def _dispatch(
        self,
        hook: str,
        ctx: PolicyContext | None,
        inputs: dict[str, Any],
    ) -> list[Decision]:
        """Run every enabled policy registered for this hook, in order."""
        if ctx is None:
            return []
        out: list[Decision] = []
        for policy in self._hook_order.get(hook, []):
            if not policy.enabled:
                continue
            handler = getattr(policy, f"on_{hook}", None)
            if handler is None:
                continue
            decisions = handler(ctx, **inputs)
            for d in decisions:
                self._apply_to_context(ctx, d)
                log_decision(ctx, policy.name, hook, inputs, d)
                out.append(d)
        return out

    def _apply_to_context(self, ctx: PolicyContext, d: Decision) -> None:
        """Mirror simple decisions back into the context so subsequent
        policies in the same hook (and subsequent hooks in the session)
        see consistent state. Behavioural application (DelayDecision,
        CloseDecision, RewriteResponseDecision) is handled by the caller
        in hooks.py — the engine only mirrors state."""
        if isinstance(d, AssignBucketDecision) and d.bucket:
            ctx.freeze_bucket(d.bucket)
        elif isinstance(d, AssignProfileDecision):
            # Profile is looked up by id in the persona registry; Phase 2
            # will wire this. Here we just record the chosen id on state.
            ctx.policy_state.setdefault("pinned_profile_id", d.profile_id)
        elif isinstance(d, EnterDeepEngagementDecision):
            ctx.deep_engagement = True
            ctx.policy_state.setdefault("deep_engagement_ttl_hours", d.ttl_hours)
        elif isinstance(d, UpdateDepthScoreDecision):
            ctx.depth_score += d.delta
        elif isinstance(d, (LogOnlyDecision, DelayDecision, CloseDecision)):
            # Pure side-effecting; nothing to mirror.
            pass
        elif isinstance(d, RewriteResponseDecision):
            # The caller (command hook) is responsible for actually
            # substituting the response. We just remember the bytes.
            ctx.policy_state["last_rewrite_bytes"] = d.replacement_bytes
        elif isinstance(d, RecordArtifactDecision):
            # Artifact recording lives in policy-specific code; the
            # engine doesn't auto-persist artifacts.
            pass

    def _select_in_order(self, names: list[str]) -> list[BasePolicy]:
        """Return policies in the given order, skipping unknowns silently."""
        by_name = {p.name: p for p in self._policies}
        return [by_name[n] for n in names if n in by_name]

    def _ctx_from_protocol(self, protocol: Any) -> PolicyContext | None:
        """Walk the Twisted attribute chain to find the session's transport
        and return the matching PolicyContext."""
        try:
            transport_id = (
                protocol.terminal.transport.session.conn.transport.transportId
            )
        except AttributeError:
            return None
        return self._contexts.get(transport_id)

    def _resolve_auth_context(
        self, transport: Any, src_ip: str
    ) -> PolicyContext:
        """Find the context for an on_auth event.

        Preference order:
        1. transport.transportId if available (cleanest match).
        2. The most recently-created unauthenticated context with this src_ip.
        3. The most recently-created context with this src_ip (fallback).
        4. A fresh phantom context keyed by src_ip (last resort).
        """
        transport_id = getattr(transport, "transportId", None)
        if transport_id and transport_id in self._contexts:
            return self._contexts[transport_id]

        # No transport (checker hook site doesn't have one in scope).
        # Walk contexts newest-first to find a match.
        unauth: PolicyContext | None = None
        any_match: PolicyContext | None = None
        for ctx in reversed(list(self._contexts.values())):
            if ctx.src_ip != src_ip:
                continue
            any_match = any_match or ctx
            if ctx.username is None:
                unauth = ctx
                break
        if unauth is not None:
            return unauth
        if any_match is not None:
            return any_match

        # No context yet (auth before connect, theoretically impossible
        # but observed under PAM/kbd-interactive races). Synthesize one.
        return self.get_or_create_context(
            transport_id=src_ip, src_ip=src_ip, src_port=0
        )

    def _find_ctx_for_realm(self, src_ip: str | None) -> PolicyContext | None:
        """Find the context for a realm.requestAvatar call. We look up
        by src_ip; ideally the most recent context that has just
        authenticated."""
        if not src_ip:
            return None
        # Iterate newest-first, prefer authenticated ones.
        candidates: list[PolicyContext] = []
        for ctx in reversed(list(self._contexts.values())):
            if ctx.src_ip == src_ip:
                candidates.append(ctx)
        for ctx in candidates:
            if ctx.auth_succeeded:
                return ctx
        return candidates[0] if candidates else None

    def _ctx_from_avatar(
        self, avatar: Any, fallback_src: str, fallback_port: int
    ) -> PolicyContext | None:
        """Best-effort context lookup from a tunnel-request avatar."""
        try:
            transport_id = avatar.conn.transport.transportId
        except AttributeError:
            transport_id = None
        if transport_id and transport_id in self._contexts:
            return self._contexts[transport_id]
        # Fallback: synthesize a transient context so logging still works.
        return PolicyContext(
            transport_id=transport_id or "unknown",
            src_ip=fallback_src,
            src_port=fallback_port,
        )

    @staticmethod
    def _safe_peer_host(transport: Any) -> str:
        try:
            return transport.transport.getPeer().host
        except Exception:
            return ""

    @staticmethod
    def _safe_peer_port(transport: Any) -> int:
        try:
            return int(transport.transport.getPeer().port)
        except Exception:
            return 0


def _safe_resume(resume: Any) -> None:
    """Call resumeProducing in a never-raise wrapper. Used as the
    callLater target so a closed transport between pause and resume
    doesn't surface as a Twisted error."""
    try:
        resume()
    except Exception:
        pass


__all__ = [
    "Engine",
    "HOOK_CONNECT",
    "HOOK_KEX",
    "HOOK_AUTH",
    "HOOK_COMMAND",
    "HOOK_TUNNEL",
    "HOOK_SESSION_CLOSE",
]
