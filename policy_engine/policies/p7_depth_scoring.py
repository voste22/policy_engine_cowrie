# SPDX-License-Identifier: BSD-3-Clause
# SPDX-FileCopyrightText: 2026 Steve Osoro
"""
P7 — Deception Depth Scoring and Controlled Decoy Exposure.

Spec: CLAUDE.md §23. Phase: 8.

**Heuristic.** The score is not a validated detector of attacker intent.
It is a coarse, configurable indicator that combines simple session
metrics. Every emitted rationale labels the score as heuristic so
downstream consumers (and the paper) cannot accidentally treat it as
attribution.

Formula (CLAUDE.md §23 "Initial Heuristic"):

    score = command_count + 1.5 * unique_command_count + keyword_bonus

where `keyword_bonus` is 10 (configurable via `keyword_bonus`) when any
of the configured suspicious keywords has appeared anywhere in the
session, and 0 otherwise. The bonus is binary by spec; the set of
matched keywords is logged separately for analytical use.

**Decoy exposure is stubbed.** CLAUDE.md §23 #2-#3 explicitly defer
runtime filesystem modification until persona coherence with P1/P2 has
been tested. Even when `decoy_exposure_enabled = true`, P7 only
records a LogOnly note acknowledging the operator's intent. No
filesystem state is mutated. A later phase (post-Phase 8 refinement)
can add the actual decoys when persona-coherent fixtures exist.

**RouterOS / MikroTik warning** (CLAUDE.md §23): P7 does not introduce
RouterOS responses into a Linux persona. The persona was chosen by P1
at auth time; P7 reads ctx.profile but never overrides it. Operators
who want a RouterOS persona must define one under
`policies.p2_fingerprint_consistency.personas` and route via P1
buckets; this policy stays neutral.

**Must NOT** (CLAUDE.md §23 "Must Not"):

- claim validated attacker-intent detection (every rationale says
  "heuristic");
- modify filesystem state before testing (we don't touch protocol.fs);
- expose decoys that contradict the selected persona (we don't expose
  decoys at all yet);
- mix incompatible operating-system personas (we never override
  ctx.profile).
"""

from __future__ import annotations

import re
from typing import TYPE_CHECKING, Any

from policy_engine.decisions import (
    Decision,
    LogOnlyDecision,
    UpdateDepthScoreDecision,
)
from policy_engine.policies.base import BasePolicy
from policy_engine.safety import safe_policy_call

if TYPE_CHECKING:
    from policy_engine.context import PolicyContext
    from policy_engine.loader import EngineConfig, PolicyToggle


# CLAUDE.md §23 example keywords. Operators override via YAML.
_DEFAULT_KEYWORDS = [
    "miner",
    r"\.local/share/TelegramDesktop",
    "locate",
    r"/home/.*/Documents",
    "history",
    "ec2-metadata",
]


# State keys inside ctx.policy_state. Namespaced so they don't clash
# with other policies' scratch space.
_KEY_COMMANDS_SEEN = "p7.commands_seen"
_KEY_UNIQUE_HEADS = "p7.unique_commands"
_KEY_UNIQUE_KEYWORDS = "p7.unique_keywords_matched"
_KEY_LAST_SCORE = "p7.last_score"
_KEY_THRESHOLD_CROSSED = "p7.threshold_crossed"
_KEY_DECOY_WARNED = "p7.decoy_warning_emitted"


class P7DepthScoring(BasePolicy):
    name = "p7_depth_scoring"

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
        self._threshold = toggle.get_float("threshold", 25.0)
        self._keyword_bonus = toggle.get_int("keyword_bonus", 10)
        self._decoy_exposure_enabled = toggle.get_bool(
            "decoy_exposure_enabled", False
        )

        # Compile keyword patterns from YAML. Each entry is treated as a
        # regex (case-insensitive); operators who want literal-string
        # matching can wrap their entry in re.escape() inside their YAML.
        cfg = (
            engine_config.yaml.get("policies", {})
            .get("p7_depth_scoring", {})
            or {}
        )
        raw_keywords = cfg.get("keywords") or _DEFAULT_KEYWORDS
        self._keyword_res: list[tuple[str, re.Pattern[str]]] = []
        for kw in raw_keywords:
            try:
                self._keyword_res.append((str(kw), re.compile(str(kw), re.IGNORECASE)))
            except re.error:
                # Malformed pattern: skip rather than crash bootstrap.
                continue

    # ----- hook implementations ------------------------------------------

    @safe_policy_call(policy_name="p7_depth_scoring", hook="command")
    def on_command(self, ctx: PolicyContext, **kwargs: Any) -> list[Decision]:
        line: str = kwargs.get("command", "") or ""
        if not line.strip():
            return []

        # ---- update per-session counters ---------------------------
        state = ctx.policy_state
        commands_seen = int(state.get(_KEY_COMMANDS_SEEN, 0)) + 1
        state[_KEY_COMMANDS_SEEN] = commands_seen

        unique_heads: set[str] = state.setdefault(_KEY_UNIQUE_HEADS, set())
        unique_heads.add(_head_word(line))

        unique_keywords: set[str] = state.setdefault(_KEY_UNIQUE_KEYWORDS, set())
        for label, pattern in self._keyword_res:
            if pattern.search(line):
                unique_keywords.add(label)

        # Reflect the keyword set on the context for other policies / logs.
        # We re-assign rather than mutate so PolicyContext field updates
        # are visible to consumers that hold the list reference.
        ctx.keywords_matched = sorted(unique_keywords)

        # ---- compute heuristic score --------------------------------
        # CLAUDE.md §23 #1 + "Initial Heuristic" — binary keyword bonus.
        keyword_bonus = self._keyword_bonus if unique_keywords else 0
        new_score = (
            commands_seen
            + 1.5 * len(unique_heads)
            + keyword_bonus
        )
        prior_score = float(state.get(_KEY_LAST_SCORE, 0.0))
        delta = new_score - prior_score
        state[_KEY_LAST_SCORE] = new_score

        threshold_already_crossed = bool(
            state.get(_KEY_THRESHOLD_CROSSED, False)
        )
        crossing_now = (
            not threshold_already_crossed and new_score >= self._threshold
        )

        decisions: list[Decision] = [
            UpdateDepthScoreDecision(
                policy=self.name,
                delta=delta,
                threshold_crossed=crossing_now,
                rationale=(
                    f"heuristic: score={new_score:.1f} = "
                    f"{commands_seen} (commands) "
                    f"+ {1.5 * len(unique_heads):.1f} (unique_heads={len(unique_heads)}) "
                    f"+ {keyword_bonus} (keyword_bonus, {len(unique_keywords)} unique); "
                    f"threshold={self._threshold:.1f}; "
                    f"NOT a validated attacker-intent detector"
                ),
            )
        ]

        if crossing_now:
            state[_KEY_THRESHOLD_CROSSED] = True
            decisions.append(
                LogOnlyDecision(
                    policy=self.name,
                    rationale=(
                        f"depth threshold crossed: score={new_score:.1f} "
                        f">= threshold={self._threshold:.1f}; "
                        f"commands_seen={commands_seen}, "
                        f"unique_heads={sorted(unique_heads)}, "
                        f"keywords={sorted(unique_keywords)}; "
                        f"label: heuristic"
                    ),
                )
            )
            # Decoy exposure is a separate concern; even at the crossing
            # moment we only emit a stub note when operator opted in.
            if self._decoy_exposure_enabled and not state.get(
                _KEY_DECOY_WARNED
            ):
                state[_KEY_DECOY_WARNED] = True
                decisions.append(
                    LogOnlyDecision(
                        policy=self.name,
                        rationale=(
                            "decoy_exposure_enabled=true but Phase 8 ships "
                            "scoring only; runtime filesystem modification "
                            "deferred per CLAUDE.md §23 #2-#3 until "
                            "persona-coherent fixtures are defined for the "
                            f"active profile "
                            f"(profile_id={getattr(ctx.profile, 'profile_id', None)!r})"
                        ),
                    )
                )

        return decisions


def _head_word(line: str) -> str:
    """First word of the command, stripped of any leading absolute path.

    "ls -la /tmp"            -> "ls"
    "/usr/bin/find /etc"     -> "find"
    "./malware --opt"        -> "malware"
    "echo a; echo b"         -> "echo" (we only look at the first segment)
    """
    head = line.strip().split(None, 1)[0] if line.strip() else ""
    if "/" in head:
        head = head.rsplit("/", 1)[-1]
    return head


__all__ = ["P7DepthScoring"]
