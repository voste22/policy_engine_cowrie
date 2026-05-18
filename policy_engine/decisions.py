# SPDX-License-Identifier: BSD-3-Clause
# SPDX-FileCopyrightText: 2026 Steve Osoro
"""
Typed decisions produced by policies and applied by the engine.

A decision is a small frozen dataclass tagged with the policy that
produced it and, for diagnostics, a free-text rationale. The engine
collects decisions from every policy that runs at a hook, applies them
in order, and logs them all (one JSONL line per decision).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass(frozen=True, slots=True)
class Decision:
    """Base type for every decision. Never instantiated directly."""

    policy: str
    rationale: str = ""


@dataclass(frozen=True, slots=True)
class AllowDecision(Decision):
    """Explicit allow. Distinct from LogOnly so logs can show intent."""


@dataclass(frozen=True, slots=True)
class LogOnlyDecision(Decision):
    """No behavioural change; only a log entry. The default safe fallback."""


@dataclass(frozen=True, slots=True)
class DelayDecision(Decision):
    """Insert a Twisted-safe delay before the next reactor work for this session.

    seconds: the delay in seconds (engine clamps to [0, 30]).
    """

    seconds: float = 0.0


@dataclass(frozen=True, slots=True)
class CloseDecision(Decision):
    """Tell the engine to lose the session connection.

    `reason` is for the log only; it is not sent to the attacker.
    """

    reason: str = ""


@dataclass(frozen=True, slots=True)
class RewriteResponseDecision(Decision):
    """Substitute the response of the current command.

    `replacement_bytes` is the full new stdout to send. The engine wires
    this into the command-dispatch path; until P2 is implemented this
    decision is recorded but not enacted.
    """

    replacement_bytes: bytes = b""


@dataclass(frozen=True, slots=True)
class AssignBucketDecision(Decision):
    """Mark the session's credential bucket. Frozen after first success."""

    bucket: str = ""


@dataclass(frozen=True, slots=True)
class AssignProfileDecision(Decision):
    """Bind a HostProfile (by id) to the current session."""

    profile_id: str = ""


@dataclass(frozen=True, slots=True)
class EnterDeepEngagementDecision(Decision):
    """Mark the session (and persistently the (HASSH, src_ip) pair) as
    in deep engagement mode. Subsequent commands may be handled differently
    by later policies."""

    ttl_hours: int = 72


@dataclass(frozen=True, slots=True)
class UpdateDepthScoreDecision(Decision):
    """P7 score update. Engine sums incremental updates into ctx.depth_score."""

    delta: float = 0.0
    threshold_crossed: bool = False


@dataclass(frozen=True, slots=True)
class RecordArtifactDecision(Decision):
    """Record a research artifact (extracted key, URL, tunnel destination)
    into the SQLite store. `kind` distinguishes artifact classes."""

    kind: str = ""
    payload: dict[str, Any] = field(default_factory=dict)


__all__ = [
    "Decision",
    "AllowDecision",
    "LogOnlyDecision",
    "DelayDecision",
    "CloseDecision",
    "RewriteResponseDecision",
    "AssignBucketDecision",
    "AssignProfileDecision",
    "EnterDeepEngagementDecision",
    "UpdateDepthScoreDecision",
    "RecordArtifactDecision",
]
