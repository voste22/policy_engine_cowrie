# SPDX-License-Identifier: BSD-3-Clause
# SPDX-FileCopyrightText: 2026 Steve Osoro
"""
P2 — Command-Aware Fingerprinting Consistency.

Spec: CLAUDE.md §18. Phase: 2.

Responsibilities:

1. Make sure the session has a pinned HostProfile. If P1 already pinned
   one, reuse it. Otherwise pick one via the PersonaRegistry using
   `(None, hassh, src_ip)` as the bucket key (falling back to the default
   profile).

2. Detect the *fingerprinting variant* in the first `detect_first_n_commands`
   commands (default: 3 per CLAUDE.md §18 #5). Variants:
   - "comprehensive": uname/arch/uptime/CPU/memory/GPU probes spread across
     multiple commands.
   - "terse": a single multi-arg uname or short architecture check.
   - "none": no fingerprint commands seen in the detection window.

3. Stop reclassifying after the detection window (CLAUDE.md §18 #6).

4. Persist the (hassh, src_ip) → profile_id mapping in SQLite for
   cross-session pinning when HASSH is available (CLAUDE.md §18 #7).

5. Log every observation. Phase 2 does not actually rewrite command
   outputs — coherence is achieved by setting `CowrieServer.hostname` /
   `.arch` at realm time (patch 03) plus a free.py R-1 fix (patch 03)
   that makes free read the virtual /proc/meminfo. uname/arch/lscpu read
   from the persona-aware CowrieConfig defaults, which match the persona
   we shipped in Phase 2.
"""

from __future__ import annotations

import re
from typing import TYPE_CHECKING, Any

from policy_engine.decisions import (
    AssignProfileDecision,
    Decision,
    LogOnlyDecision,
)
from policy_engine.policies.base import BasePolicy
from policy_engine.safety import safe_policy_call

if TYPE_CHECKING:
    from policy_engine.context import PolicyContext
    from policy_engine.loader import EngineConfig, PolicyToggle
    from policy_engine.persona_registry import PersonaRegistry


# Fallback patterns if YAML provides none. CLAUDE.md §18 minimum coverage.
_DEFAULT_COMPREHENSIVE = [
    r"^uname(?:\s|$)",
    r"^arch(?:\s|$)",
    r"^uptime(?:\s|$)",
    r"^lscpu(?:\s|$)",
    r"^free(?:\s|$)",
    r"cat\s+/proc/cpuinfo\b",
    r"cat\s+/proc/meminfo\b",
    r"^lspci(?:\s|$)",
    r"^lshw(?:\s|$)",
]

_DEFAULT_TERSE = [
    r"^uname\s+-[a-z]*[svnrm]",  # any short multi-flag uname
    r"^uname\s+-a\s*$",
]


class P2FingerprintConsistency(BasePolicy):
    name = "p2_fingerprint_consistency"

    def __init__(
        self,
        toggle: PolicyToggle,
        engine_config: EngineConfig,
        persona_registry: PersonaRegistry,
        storage: Any | None = None,
    ) -> None:
        super().__init__(
            toggle=toggle,
            engine_config=engine_config,
            persona_registry=persona_registry,
            storage=storage,
        )

        # YAML may override fingerprint command regexes.
        yaml_section = (
            engine_config.yaml.get("policies", {})
            .get("p2_fingerprint_consistency", {})
            or {}
        )
        commands_cfg = yaml_section.get("fingerprint_commands", {}) or {}
        comp_raw = commands_cfg.get("comprehensive") or _DEFAULT_COMPREHENSIVE
        terse_raw = commands_cfg.get("terse") or _DEFAULT_TERSE
        self._comprehensive_res = [re.compile(p) for p in comp_raw]
        self._terse_res = [re.compile(p) for p in terse_raw]

        # CLAUDE.md §18 #5: detection window. Default 3.
        self._detect_n = toggle.get_int("detect_first_n_commands", 3)
        # Floor at 1, ceiling at 16 to avoid pathological configs.
        self._detect_n = max(1, min(16, self._detect_n))

        # CLAUDE.md §18 #7: pin by (HASSH, src_ip). Stored under this
        # state key inside PolicyContext.policy_state.
        self._state_key_variant = "p2.variant"
        self._state_key_fp_count = "p2.fingerprint_count"
        self._state_key_classified = "p2.classified"
        self._state_key_rewrites = "p2.rewrites"

    # ----- hook implementations -----------------------------------------

    @safe_policy_call(policy_name="p2_fingerprint_consistency", hook="auth")
    def on_auth(self, ctx: PolicyContext, **kwargs: Any) -> list[Decision]:
        """At auth time, ensure the session has a pinned profile.

        Decision order:
        1. Honour an upstream pin (P1 already chose one). Still persist
           the (HASSH, src_ip) → profile_id pin so future visits reuse it.
        2. Look up a stored (HASSH, src_ip) pin in SQLite if HASSH is
           available (CLAUDE.md §18 #7).
        3. Otherwise call PersonaRegistry.pick (CLAUDE.md §18 #8 fallback).
        """
        if not kwargs.get("success"):
            return []

        if ctx.profile is not None:
            # Upstream policy (P1) already chose a profile. P2's job here
            # is just to ensure the cross-session pin is recorded.
            if ctx.hassh:
                self._record_pin(
                    hassh=ctx.hassh,
                    src_ip=ctx.src_ip,
                    profile_id=ctx.profile.profile_id,
                    bucket=ctx.bucket,
                )
            return [
                LogOnlyDecision(
                    policy=self.name,
                    rationale=(
                        f"profile already pinned by upstream policy: "
                        f"{ctx.profile.profile_id}; "
                        f"persona_pin{'_recorded' if ctx.hassh else '_skipped_no_hassh'}"
                    ),
                )
            ]

        # Check stored cross-session pin.
        stored_profile_id = None
        if ctx.hassh:
            stored_profile_id = self._lookup_stored_pin(ctx.hassh, ctx.src_ip)

        if stored_profile_id is not None:
            profile = self._persona_registry.get(stored_profile_id)
            if profile is None:
                profile = self._persona_registry.default
                rationale = (
                    f"stored pin {stored_profile_id!r} not in current registry; "
                    f"falling back to default {profile.profile_id!r}"
                )
            else:
                rationale = (
                    f"reused stored pin profile_id={profile.profile_id!r} "
                    f"for (hassh={ctx.hassh[:8]}…, src_ip={ctx.src_ip})"
                )
        else:
            profile = self._persona_registry.pick(
                bucket=ctx.bucket,
                hassh=ctx.hassh,
                src_ip=ctx.src_ip,
            )
            rationale = (
                f"new pin via persona_registry "
                f"(bucket={ctx.bucket!r}, hassh_available={ctx.hassh is not None})"
            )

        # Persist if HASSH is available — always, whether reused or new.
        if ctx.hassh:
            self._record_pin(
                hassh=ctx.hassh,
                src_ip=ctx.src_ip,
                profile_id=profile.profile_id,
                bucket=ctx.bucket,
            )

        ctx.profile = profile
        return [
            AssignProfileDecision(
                policy=self.name,
                profile_id=profile.profile_id,
                rationale=rationale,
            )
        ]

    # ----- storage helpers ---------------------------------------------

    def _lookup_stored_pin(self, hassh: str, src_ip: str) -> str | None:
        if self._storage is None:
            return None
        try:
            return self._storage.get_persona_pin(hassh, src_ip)
        except Exception:
            return None

    def _record_pin(
        self,
        hassh: str,
        src_ip: str,
        profile_id: str,
        bucket: str | None,
    ) -> None:
        if self._storage is None:
            return
        try:
            from datetime import datetime, timezone

            now = datetime.now(timezone.utc)
            ts = now.strftime("%Y-%m-%dT%H:%M:%S.") + f"{now.microsecond // 1000:03d}Z"
            self._storage.upsert_persona_pin(
                hassh=hassh,
                src_ip=src_ip,
                profile_id=profile_id,
                bucket=bucket,
                timestamp_iso=ts,
            )
        except Exception:
            pass

    @safe_policy_call(policy_name="p2_fingerprint_consistency", hook="command")
    def on_command(self, ctx: PolicyContext, **kwargs: Any) -> list[Decision]:
        """Detect fingerprinting variant within the first N commands.

        After N commands we stop reclassifying (CLAUDE.md §18 #6) and
        emit nothing for fingerprint commands beyond that window.
        """
        line: str = kwargs.get("command", "") or ""
        already_classified = bool(
            ctx.policy_state.get(self._state_key_classified, False)
        )
        commands_seen = ctx.commands_seen  # set by engine.on_command
        fp_count = int(ctx.policy_state.get(self._state_key_fp_count, 0))

        # Is this command a fingerprint probe?
        kind = self._classify_command(line)
        if kind is None:
            # Past the detection window with no fingerprint detected:
            # finalize as "none" so downstream policies can read it.
            if (
                commands_seen >= self._detect_n
                and not already_classified
            ):
                ctx.policy_state[self._state_key_variant] = "none"
                ctx.policy_state[self._state_key_classified] = True
                return [
                    LogOnlyDecision(
                        policy=self.name,
                        rationale=(
                            f"no fingerprint probe in first {self._detect_n} commands; "
                            "variant=none"
                        ),
                    )
                ]
            return []

        # Past the detection window: log but do not reclassify.
        if already_classified:
            ctx.policy_state[self._state_key_fp_count] = fp_count + 1
            current = ctx.policy_state.get(self._state_key_variant, "unknown")
            return [
                LogOnlyDecision(
                    policy=self.name,
                    rationale=(
                        f"fingerprint command after detection window; "
                        f"variant remains {current!r}"
                    ),
                )
            ]

        fp_count += 1
        ctx.policy_state[self._state_key_fp_count] = fp_count

        # Terse pattern wins immediately (it's a single-command signal).
        if kind == "terse":
            variant = "terse"
            ctx.policy_state[self._state_key_variant] = variant
            ctx.policy_state[self._state_key_classified] = True
            return [
                LogOnlyDecision(
                    policy=self.name,
                    rationale=(
                        f"variant=terse on command={line!r} "
                        f"(fingerprint_count={fp_count})"
                    ),
                )
            ]

        # kind == "comprehensive". Two comprehensive probes within the
        # window is enough to commit; one is suggestive but we wait until
        # the window closes (or one more probe arrives) to finalize.
        if fp_count >= 2:
            variant = "comprehensive"
            ctx.policy_state[self._state_key_variant] = variant
            ctx.policy_state[self._state_key_classified] = True
            return [
                LogOnlyDecision(
                    policy=self.name,
                    rationale=(
                        f"variant=comprehensive on command={line!r} "
                        f"(fingerprint_count={fp_count})"
                    ),
                )
            ]

        # One fingerprint command seen so far. If we're at the last
        # command of the window, commit as comprehensive (single probe).
        if commands_seen >= self._detect_n:
            ctx.policy_state[self._state_key_variant] = "comprehensive"
            ctx.policy_state[self._state_key_classified] = True
            return [
                LogOnlyDecision(
                    policy=self.name,
                    rationale=(
                        f"variant=comprehensive (sole probe in window) "
                        f"on command={line!r}"
                    ),
                )
            ]

        return [
            LogOnlyDecision(
                policy=self.name,
                rationale=(
                    f"observed comprehensive-style probe; awaiting more signal "
                    f"(fingerprint_count={fp_count}, commands_seen={commands_seen})"
                ),
            )
        ]

    # ----- internals ----------------------------------------------------

    def _classify_command(self, line: str) -> str | None:
        """Return "comprehensive", "terse", or None.

        Terse is checked first because it is more specific."""
        stripped = line.strip()
        if not stripped:
            return None
        for r in self._terse_res:
            if r.search(stripped):
                return "terse"
        for r in self._comprehensive_res:
            if r.search(stripped):
                return "comprehensive"
        return None


__all__ = ["P2FingerprintConsistency"]
