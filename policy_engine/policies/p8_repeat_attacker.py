# SPDX-License-Identifier: BSD-3-Clause
# SPDX-FileCopyrightText: 2026 Steve Osoro
"""
P8 — Repeat-Attacker Profiling.

Spec: CLAUDE.md §24. Phase: 4.

Responsibilities (CLAUDE.md §24 requirements):

1. Track first_seen / last_seen and visit_count per (HASSH, src_ip).
2. Restore credential bucket from prior visits (read-only; respects
   P1's bucket_frozen invariant).
3. Restore pinned profile from prior visits (via persona_pins table
   maintained by P2).
4. Restore deep_engagement from prior visits (via deep_engagement table
   maintained by P4; respects the TTL on that row).
5. Always log lookup result, visit count, retrieved fields.
6. Update the attacker_history row on session close with the final
   bucket / profile / deep_engagement that this session produced.

Hook order (CLAUDE.md §16 at authentication):

    P8 → P1 → P2

P8 runs FIRST so that P1/P2 observe the restored state on the context
and short-circuit (P1 sees ctx.bucket_frozen, P2 sees ctx.profile is
not None). On a first-time visit, P8 finds no row, leaves the context
alone, and P1/P2 do their normal classification.

What P8 must NOT do (CLAUDE.md §24 "Must Not"):

- Claim actor attribution. HASSH is a client fingerprint; the same
  HASSH may be produced by different actors running the same SSH client
  build. We use it to give returning *clients* consistent behaviour,
  not to identify *people*.
- Leak state between unrelated sessions. Lookups are scoped strictly
  to the (HASSH, src_ip) of the current session.
- Simulate persistent live malware processes (CLAUDE.md §24 rejected
  default behaviour). P8 records *historical* facts only.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import TYPE_CHECKING, Any

from policy_engine.decisions import (
    AssignBucketDecision,
    AssignProfileDecision,
    Decision,
    EnterDeepEngagementDecision,
    LogOnlyDecision,
)
from policy_engine.policies.base import BasePolicy
from policy_engine.safety import safe_policy_call

if TYPE_CHECKING:
    from policy_engine.context import PolicyContext
    from policy_engine.loader import EngineConfig, PolicyToggle
    from policy_engine.persona_registry import PersonaRegistry


class P8RepeatAttacker(BasePolicy):
    name = "p8_repeat_attacker"

    def __init__(
        self,
        toggle: PolicyToggle,
        engine_config: EngineConfig,
        persona_registry: PersonaRegistry | None = None,
        storage: Any | None = None,
    ) -> None:
        super().__init__(
            toggle=toggle,
            engine_config=engine_config,
            persona_registry=persona_registry,
            storage=storage,
        )
        # Identity key strategy. CLAUDE.md §24 prefers (HASSH, src_ip);
        # if HASSH is unavailable for a session we record visit count
        # under (None, src_ip) but skip the cross-visit restoration of
        # bucket / profile / deep_engagement to avoid leaking state
        # between distinct clients sharing one IP (NAT'd networks).
        self._key_strategy = toggle.raw.get("key", "hassh_src_ip")
        self._fallback_strategy = toggle.raw.get("fallback_key", "src_ip_session")

    # ----- hook implementations -----------------------------------------

    @safe_policy_call(policy_name="p8_repeat_attacker", hook="auth")
    def on_auth(self, ctx: PolicyContext, **kwargs: Any) -> list[Decision]:
        """First step at auth time. Lookup prior state, populate context,
        increment visit_count. P1 and P2 run AFTER us in the hook order
        and see the restored state.

        Only successful authentications count as "visits"; failed ones
        only get logged. This matches the "credentialed visit" semantic
        and avoids inflating counts when an attacker mistypes.
        """
        success = bool(kwargs.get("success"))
        if not success:
            return [
                LogOnlyDecision(
                    policy=self.name,
                    rationale=(
                        f"auth failed for username={kwargs.get('username')!r}; "
                        "not recorded as a visit"
                    ),
                )
            ]

        if self._storage is None:
            return [
                LogOnlyDecision(
                    policy=self.name,
                    rationale="storage unavailable; no visit history persisted",
                )
            ]

        decisions: list[Decision] = []
        now_iso = _now_iso()

        # CLAUDE.md §11 + §26 `fallback_key: src_ip_session`: without
        # HASSH we operate session-scoped only. No SQLite write, no
        # cross-session restoration. Note this in the log so analysts
        # can see why a session's visit_count stays 0.
        if not ctx.hassh:
            return [
                LogOnlyDecision(
                    policy=self.name,
                    rationale=(
                        f"HASSH unavailable for src_ip={ctx.src_ip}; "
                        "session-scoped tracking only (no persistence)"
                    ),
                )
            ]

        # 1. Read any prior attacker_history row.
        prior = self._storage.get_attacker(ctx.hassh, ctx.src_ip)
        if prior is not None:
            ctx.is_repeat_attacker = True
            ctx.first_seen = prior.get("first_seen")

        # 2. Restore bucket from history (CLAUDE.md §24 #3). HASSH is
        # required for cross-session identity; with no HASSH we only
        # track visit count, never restore bucket.
        if (
            prior is not None
            and ctx.hassh
            and prior.get("bucket")
            and not ctx.bucket_frozen
        ):
            ctx.freeze_bucket(prior["bucket"])
            decisions.append(
                AssignBucketDecision(
                    policy=self.name,
                    bucket=prior["bucket"],
                    rationale=(
                        f"restored bucket={prior['bucket']!r} from prior visit "
                        f"(visit_count={prior.get('visit_count')!r})"
                    ),
                )
            )

        # 3. Restore pinned profile (CLAUDE.md §24 #4). Read from the
        # persona_pins table (P2's source of truth) rather than the
        # denormalised attacker_history.pinned_profile_id, so the pin is
        # always coherent with P2's rules.
        if ctx.hassh and ctx.profile is None and self._persona_registry is not None:
            pinned_id = self._storage.get_persona_pin(ctx.hassh, ctx.src_ip)
            if pinned_id:
                profile = self._persona_registry.get(pinned_id)
                if profile is None:
                    # Stored pin references a profile no longer in the
                    # registry (operator changed YAML). Don't pick a
                    # different one; let P2 decide.
                    decisions.append(
                        LogOnlyDecision(
                            policy=self.name,
                            rationale=(
                                f"persona_pin id={pinned_id!r} not in registry; "
                                "deferring to P2"
                            ),
                        )
                    )
                else:
                    ctx.profile = profile
                    decisions.append(
                        AssignProfileDecision(
                            policy=self.name,
                            profile_id=profile.profile_id,
                            rationale=(
                                f"restored profile={profile.profile_id!r} from "
                                "persona_pins"
                            ),
                        )
                    )

        # 4. Restore deep_engagement (CLAUDE.md §24 #5). TTL-aware; if
        # the prior engagement has expired, we treat the session as fresh.
        if ctx.hassh and not ctx.deep_engagement:
            if self._storage.is_deep_engaged(ctx.hassh, ctx.src_ip, now_iso):
                ctx.deep_engagement = True
                decisions.append(
                    EnterDeepEngagementDecision(
                        policy=self.name,
                        # ttl_hours here is informational; the original
                        # TTL was set by whatever policy triggered
                        # engagement (P4 in Phase 3).
                        ttl_hours=0,
                        rationale="restored deep_engagement=true from prior visit",
                    )
                )

        # 5. Register the visit (insert or increment). Even sessions
        # without HASSH get counted under (NULL, src_ip).
        new_count = self._storage.register_visit(ctx, now_iso)
        if new_count is not None:
            ctx.visit_count = new_count

        decisions.append(
            LogOnlyDecision(
                policy=self.name,
                rationale=(
                    f"visit registered: is_repeat={ctx.is_repeat_attacker}, "
                    f"visit_count={ctx.visit_count}, "
                    f"first_seen={ctx.first_seen!r}, "
                    f"hassh_available={ctx.hassh is not None}"
                ),
            )
        )

        return decisions

    @safe_policy_call(policy_name="p8_repeat_attacker", hook="session_close")
    def on_session_close(self, ctx: PolicyContext, **kwargs: Any) -> list[Decision]:
        """At session close, write the final bucket / pinned_profile_id /
        deep_engagement back to the attacker_history row so the next
        visit's on_auth lookup sees current state.

        Skip when there was no successful auth (no row to update)."""
        if self._storage is None:
            return []
        if not ctx.auth_succeeded:
            return [
                LogOnlyDecision(
                    policy=self.name,
                    rationale="session ended without successful auth; no state to persist",
                )
            ]
        if not ctx.hassh:
            return [
                LogOnlyDecision(
                    policy=self.name,
                    rationale=(
                        "session_close skipped: no HASSH, session-scoped only"
                    ),
                )
            ]
        ok = self._storage.update_attacker_state(ctx, _now_iso())
        return [
            LogOnlyDecision(
                policy=self.name,
                rationale=(
                    f"session_close state update {'recorded' if ok else 'skipped'}: "
                    f"bucket={ctx.bucket!r}, "
                    f"profile={ctx.profile.profile_id if ctx.profile else None!r}, "
                    f"deep_engagement={ctx.deep_engagement}"
                ),
            )
        ]


def _now_iso() -> str:
    now = datetime.now(timezone.utc)
    return now.strftime("%Y-%m-%dT%H:%M:%S.") + f"{now.microsecond // 1000:03d}Z"


__all__ = ["P8RepeatAttacker"]
