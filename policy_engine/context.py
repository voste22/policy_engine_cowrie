# SPDX-License-Identifier: BSD-3-Clause
# SPDX-FileCopyrightText: 2026 Steve Osoro
"""
Per-session mutable policy state. One PolicyContext per Cowrie transport.

The context is created when the SSH transport calls on_connect() and is
released by on_session_close(). Policies read and mutate fields here;
the engine carries the same instance into every hook for a session so
state is consistent across command_receive, etc.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from policy_engine.persona import HostProfile


@dataclass(slots=True)
class PolicyContext:
    """Per-session state shared across policies and hooks.

    Lifetime is one SSH connection. Field values may be None until the
    corresponding event fires (e.g., hassh stays None until KEXINIT, username
    stays None until auth success).
    """

    # Identity (set at connect)
    transport_id: str
    src_ip: str
    src_port: int

    # SSH client fingerprint (set at KEXINIT; requires patch 01)
    hassh: str | None = None
    hassh_algorithms: str | None = None

    # Authentication (set at auth success / failure)
    username: str | None = None
    auth_succeeded: bool = False

    # P8 — visit history. is_repeat_attacker reflects whether the (HASSH,
    # src_ip) pair has been seen before. visit_count is the new count
    # after the current visit is recorded (so a first-time attacker sees
    # 1, a returning attacker sees 2+). first_seen is the ISO timestamp
    # stored on the original attacker_history row (None if unknown).
    is_repeat_attacker: bool = False
    visit_count: int = 0
    first_seen: str | None = None

    # P1 — credential bucket, frozen after first auth success.
    bucket: str | None = None
    bucket_frozen: bool = False

    # P2 — pinned persona for this session.
    profile: HostProfile | None = None
    fingerprint_variant: str | None = None  # "comprehensive" | "terse" | None

    # P4 — deep engagement mode, persisted across visits by P8.
    deep_engagement: bool = False

    # P7 — running depth score.
    depth_score: float = 0.0
    keywords_matched: list[str] = field(default_factory=list)

    # Command history. Bounded to avoid unbounded memory in long sessions.
    command_history: list[str] = field(default_factory=list)
    command_history_limit: int = 256

    # Free-form scratch space for policies to coordinate within one session.
    # Keys must be namespaced by policy name (e.g., "p4.last_match").
    policy_state: dict[str, Any] = field(default_factory=dict)

    # Most recent Cowrie protocol object handling this session. Used by
    # P4 to reach protocol.fs for in-session read-after-write writes
    # (CLAUDE.md §12). NOT logged; the underscore-prefix is a hint to
    # callers that this is an engine-internal field, not policy state.
    protocol_ref: Any = None

    def record_command(self, line: str) -> None:
        """Append a command, trimming to history limit."""
        self.command_history.append(line)
        if len(self.command_history) > self.command_history_limit:
            # Drop from the head; we care about the most recent 256.
            del self.command_history[: -self.command_history_limit]

    @property
    def commands_seen(self) -> int:
        """Total commands observed this session (uses history length).

        Not strictly equal to commands_executed; that distinction is
        irrelevant for the current policies.
        """
        return len(self.command_history)

    def freeze_bucket(self, bucket: str) -> None:
        """Set the credential bucket and prevent further changes."""
        if self.bucket_frozen:
            return
        self.bucket = bucket
        self.bucket_frozen = True


__all__ = ["PolicyContext"]
