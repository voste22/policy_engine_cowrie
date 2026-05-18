# SPDX-License-Identifier: BSD-3-Clause
# SPDX-FileCopyrightText: 2026 Steve Osoro
"""
P6 — TCP Tunnel Logging and Safe Refusal.

Spec: CLAUDE.md §22. Phase: 7.

Hooks: on_tunnel (engine HOOK_TUNNEL). Fires from upstream-Cowrie's
`cowrieOpenConnectForwardingClient` via the patch 02 bridge, with
(avatar, dst_ip, dst_port, src_ip, src_port) in scope.

What P6 does:

1. Deduplicates the tunnel destination into the `tunnel_requests` SQLite
   table — one row per `(destination_ip, destination_port)` with
   `first_seen`, `last_seen`, `request_count`. This is the JSON IOC
   export shape from CLAUDE.md §22.
2. Emits a `RecordArtifactDecision(kind="tunnel_request")` carrying the
   IOC fields plus per-attempt attribution (src_ip, hassh, session) so
   the audit trail in policy_decisions.log is complete.
3. Emits a `LogOnlyDecision` describing the refusal rationale.

What P6 does NOT do (CLAUDE.md §22 must-not):

- **Forward attacker traffic.** Cowrie's default
  `FakeForwardingChannel` already drops the tunnel after logging.
  We never accept the channel into a real backend; the loader refuses
  to start P6 when `[ssh] forward_redirect` or `[ssh] forward_tunnel`
  are true (open-relay risk, Phase 0 R-3).
- **Connect to attacker-requested destinations.** No outbound socket
  code in this module.
- **Enable research mode silently.** Research mode requires
  `policy.p6_tunnel_logging.research_mode_enabled=true` AND
  `data_handling.irb_approved_research_mode=true` in the YAML
  side-file. Both are loader-validated; without both, the engine
  refuses to start.
- **Capture excessive third-party data.** When research mode IS
  approved, only the first `local_sink_capture_bytes` of channel data
  is recorded — upstream Cowrie's `FakeForwardingChannel.dataReceived`
  is the place that data flows through, and it already calls
  `self._close("Connection refused")` after the first burst.

Phase 7 limitation: this module emits decisions and persists IOCs.
It does NOT change the SSH channel refusal mechanism — upstream Cowrie
returns `FakeForwardingChannel`, which "accepts the channel and
immediately closes". That is observably equivalent to refusing
`OPEN_ADMINISTRATIVELY_PROHIBITED` from the attacker's perspective and
satisfies CLAUDE.md §22 "Cowrie-equivalent refusal".
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import TYPE_CHECKING, Any

from policy_engine.decisions import (
    Decision,
    LogOnlyDecision,
    RecordArtifactDecision,
)
from policy_engine.policies.base import BasePolicy
from policy_engine.safety import safe_policy_call

if TYPE_CHECKING:
    from policy_engine.context import PolicyContext
    from policy_engine.loader import EngineConfig, PolicyToggle


class P6TunnelLogging(BasePolicy):
    name = "p6_tunnel_logging"

    def __init__(
        self,
        toggle: PolicyToggle,
        engine_config: EngineConfig,
        persona_registry: Any | None = None,
        storage: Any | None = None,
    ) -> None:
        super().__init__(
            toggle=toggle,
            engine_config=engine_config,
            persona_registry=persona_registry,
            storage=storage,
        )
        self._refuse_by_default = toggle.get_bool("refuse_by_default", True)
        self._research_mode_enabled = toggle.get_bool(
            "research_mode_enabled", False
        )
        self._local_sink_capture_bytes = toggle.get_int(
            "local_sink_capture_bytes", 4096
        )
        # CLAUDE.md §22 IOC suggested upper bound. We don't enforce this
        # bound on attacker data (upstream Cowrie does), only on what we
        # persist about the channel header.
        self._max_command_chars = 4096

    # ----- hook implementations ------------------------------------------

    @safe_policy_call(policy_name="p6_tunnel_logging", hook="tunnel")
    def on_tunnel(self, ctx: PolicyContext, **kwargs: Any) -> list[Decision]:
        dst_ip: str = kwargs.get("dst_ip") or ""
        dst_port = self._safe_int(kwargs.get("dst_port"), 0)
        # src_ip / src_port come from the channel-open request body; they
        # are what the SSH client *claimed* its source was, not the real
        # TCP peer. We log them for completeness but the policy context's
        # src_ip is the source of truth.
        claimed_src_ip = kwargs.get("src_ip") or ""
        claimed_src_port = self._safe_int(kwargs.get("src_port"), 0)

        if not dst_ip:
            return [
                LogOnlyDecision(
                    policy=self.name,
                    rationale="direct-tcpip request with empty destination; skipped",
                )
            ]

        # Upsert the deduped IOC row.
        request_count = None
        if self._storage is not None:
            request_count = self._storage.upsert_tunnel_request(
                destination_ip=dst_ip,
                destination_port=dst_port,
                timestamp_iso=_now_iso(),
            )

        rationale = (
            f"direct-tcpip request to {dst_ip}:{dst_port} refused "
            f"(refuse_by_default={self._refuse_by_default}, "
            f"research_mode={self._research_mode_enabled}, "
            f"request_count={request_count}); "
            f"upstream Cowrie returns FakeForwardingChannel which "
            f"closes after data is logged"
        )

        decisions: list[Decision] = [
            RecordArtifactDecision(
                policy=self.name,
                kind="tunnel_request",
                payload={
                    "destination_ip": dst_ip,
                    "destination_port": dst_port,
                    "claimed_src_ip": claimed_src_ip,
                    "claimed_src_port": claimed_src_port,
                    "policy_src_ip": ctx.src_ip,
                    "session_id": ctx.transport_id,
                    "hassh": ctx.hassh,
                    "request_count": request_count,
                },
                rationale=rationale,
            ),
            LogOnlyDecision(
                policy=self.name,
                rationale=rationale,
            ),
        ]
        return decisions

    # ----- internals -----------------------------------------------------

    @staticmethod
    def _safe_int(value: Any, default: int) -> int:
        try:
            return int(value)
        except (TypeError, ValueError):
            return default


def _now_iso() -> str:
    now = datetime.now(timezone.utc)
    return now.strftime("%Y-%m-%dT%H:%M:%S.") + f"{now.microsecond // 1000:03d}Z"


__all__ = ["P6TunnelLogging"]
