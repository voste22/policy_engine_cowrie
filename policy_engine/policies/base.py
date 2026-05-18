# SPDX-License-Identifier: BSD-3-Clause
# SPDX-FileCopyrightText: 2026 Steve Osoro
"""
BasePolicy — interface for all eight policies.

Phase 1 stubs subclass this and override `enabled` from configuration.
Subclasses implement zero or more of the on_<hook>() methods. The
engine ignores hooks the policy does not implement.

Every on_<hook>() must be decorated with @safe_policy_call(name, hook)
so exceptions become LogOnlyDecision fallbacks.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from policy_engine.decisions import Decision

if TYPE_CHECKING:
    from policy_engine.context import PolicyContext
    from policy_engine.loader import EngineConfig, PolicyToggle
    from policy_engine.persona_registry import PersonaRegistry
    from policy_engine.storage import PolicyStorage


class BasePolicy:
    """Common attributes for every policy.

    All Phase 2+ policies receive `engine_config`, `persona_registry`,
    and `storage` via kwargs. Phase 1 stubs ignored the latter two; the
    bootstrap loader handles both signatures.
    """

    #: Stable identifier; matches the section name in cowrie.cfg
    #: ("p1_credential_router", etc.). Subclasses set this.
    name: str = ""

    def __init__(
        self,
        toggle: PolicyToggle,
        engine_config: EngineConfig,
        persona_registry: PersonaRegistry | None = None,
        storage: PolicyStorage | None = None,
    ) -> None:
        self._toggle = toggle
        self._engine_config = engine_config
        self._persona_registry = persona_registry
        self._storage = storage

    @property
    def enabled(self) -> bool:
        return self._toggle.enabled

    @property
    def toggle(self) -> PolicyToggle:
        return self._toggle

    @property
    def engine_config(self) -> EngineConfig:
        return self._engine_config

    @property
    def storage(self) -> PolicyStorage | None:
        return self._storage

    @property
    def persona_registry(self) -> PersonaRegistry | None:
        return self._persona_registry

    # Optional hook methods. Subclasses override the ones they care about.
    # Each must return list[Decision] (possibly empty). The @safe_policy_call
    # decorator on subclass overrides turns single Decision / None returns
    # into list[Decision].

    def on_connect(self, ctx: PolicyContext, **kwargs: Any) -> list[Decision]:
        return []

    def on_kex(self, ctx: PolicyContext, **kwargs: Any) -> list[Decision]:
        return []

    def on_auth(self, ctx: PolicyContext, **kwargs: Any) -> list[Decision]:
        return []

    def on_command(self, ctx: PolicyContext, **kwargs: Any) -> list[Decision]:
        return []

    def on_tunnel(self, ctx: PolicyContext, **kwargs: Any) -> list[Decision]:
        return []

    def on_session_close(self, ctx: PolicyContext, **kwargs: Any) -> list[Decision]:
        return []


__all__ = ["BasePolicy"]
