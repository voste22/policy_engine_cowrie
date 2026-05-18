# SPDX-License-Identifier: BSD-3-Clause
# SPDX-FileCopyrightText: 2026 Steve Osoro
"""
P1 — Credential-Adaptive Response.

Classifies successful credential pairs into buckets and pins a HostProfile
for the session. Bucket regexes come from
`policies.p1_credential_router.buckets` in policy_engine.yaml; the
HostProfile selection is delegated to PersonaRegistry.

Spec: CLAUDE.md §17. Phase: 2.

Bucket freeze: per CLAUDE.md §17 #3, the bucket is frozen on first
successful authentication. The PolicyContext owns the freeze flag
(`bucket_frozen`); P1 only sets it once.

The decision sequence at on_auth(success=True, first time):

    AssignBucketDecision(bucket=<name>)
    AssignProfileDecision(profile_id=<from persona registry>)

On failure (success=False) or already-frozen, P1 emits LogOnlyDecision.
"""

from __future__ import annotations

import math
import re
from collections import Counter
from typing import TYPE_CHECKING, Any

from policy_engine.decisions import (
    AssignBucketDecision,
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


class P1CredentialRouter(BasePolicy):
    name = "p1_credential_router"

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
        self._buckets = self._compile_buckets(engine_config.yaml)
        self._high_entropy_min_bits = self._get_entropy_threshold(engine_config.yaml)

    # ----- hook implementations -----------------------------------------

    @safe_policy_call(policy_name="p1_credential_router", hook="auth")
    def on_auth(self, ctx: PolicyContext, **kwargs: Any) -> list[Decision]:
        username = kwargs.get("username") or ""
        success = bool(kwargs.get("success"))

        # P1 only acts on successful authentications (CLAUDE.md §17 #3).
        if not success:
            return [
                LogOnlyDecision(
                    policy=self.name,
                    rationale="auth failed; no bucket assigned",
                )
            ]

        # Once frozen, the bucket cannot change within the session
        # (CLAUDE.md §17 #3 "freeze after first successful authentication").
        if ctx.bucket_frozen:
            return [
                LogOnlyDecision(
                    policy=self.name,
                    rationale=f"bucket already frozen as {ctx.bucket!r}",
                )
            ]

        # Bucket lookup. We don't have the password at this site (the
        # checker hook fires with username + ip only). For username-only
        # rules this is fine; password-based rules degrade to "no match".
        bucket_name, matched_rule = self._classify(username, password=None)

        decisions: list[Decision] = [
            AssignBucketDecision(
                policy=self.name,
                bucket=bucket_name,
                rationale=f"matched rule {matched_rule!r} for username={username!r}",
            )
        ]

        assert self._persona_registry is not None  # construction invariant
        profile = self._persona_registry.pick(
            bucket=bucket_name,
            hassh=ctx.hassh,
            src_ip=ctx.src_ip,
        )
        ctx.profile = profile
        decisions.append(
            AssignProfileDecision(
                policy=self.name,
                profile_id=profile.profile_id,
                rationale=f"bucket={bucket_name!r} → {profile.profile_id!r}",
            )
        )
        return decisions

    # ----- classifier ---------------------------------------------------

    def _classify(
        self,
        username: str,
        password: str | None,
    ) -> tuple[str, str]:
        """Return (bucket_name, matched_rule). Falls back to "unknown"."""
        for bucket in self._buckets:
            for rule in bucket.rules:
                if rule.matches(username, password, self._high_entropy_min_bits):
                    return bucket.name, rule.description
        return "unknown", "no-rule-matched"

    # ----- YAML parsing -------------------------------------------------

    @staticmethod
    def _compile_buckets(yaml_data: dict[str, Any]) -> list[_Bucket]:
        cfg = (
            yaml_data.get("policies", {})
            .get("p1_credential_router", {})
            or {}
        )
        raw = cfg.get("buckets", {}) or {}
        buckets: list[_Bucket] = []
        for bucket_name, rules_raw in raw.items():
            if not isinstance(rules_raw, dict):
                continue
            buckets.append(_Bucket.from_yaml(bucket_name, rules_raw))
        return buckets

    @staticmethod
    def _get_entropy_threshold(yaml_data: dict[str, Any]) -> float:
        cfg = (
            yaml_data.get("policies", {})
            .get("p1_credential_router", {})
            or {}
        )
        return float(
            (cfg.get("anomalous", {}) or {}).get(
                "high_entropy_min_shannon_bits", 4.0
            )
        )


# ---- supporting types --------------------------------------------------


class _Rule:
    """One classification rule. Subclass to support different match kinds."""

    description: str

    def matches(
        self, username: str, password: str | None, entropy_threshold: float
    ) -> bool:
        raise NotImplementedError


class _UsernamePatternRule(_Rule):
    """Match when username matches any of the compiled regexes."""

    def __init__(self, patterns: list[str], description: str) -> None:
        self._regexes = [re.compile(p) for p in patterns]
        self.description = description

    def matches(
        self, username: str, password: str | None, entropy_threshold: float
    ) -> bool:
        return any(r.search(username) for r in self._regexes)


class _PasswordPatternRule(_Rule):
    """Match when both username and password match (when both regex lists
    provided), or username only when no password regex list is configured."""

    def __init__(
        self,
        username_patterns: list[str],
        password_patterns: list[str],
        description: str,
    ) -> None:
        self._user_regexes = [re.compile(p) for p in username_patterns]
        self._pass_regexes = [re.compile(p) for p in password_patterns]
        self.description = description

    def matches(
        self, username: str, password: str | None, entropy_threshold: float
    ) -> bool:
        if not any(r.search(username) for r in self._user_regexes):
            return False
        if self._pass_regexes and password is not None:
            return any(r.search(password) for r in self._pass_regexes)
        # No password regex list configured → username match is sufficient.
        return not self._pass_regexes


class _UsernameEqualsPasswordRule(_Rule):
    description = "username_equals_password"

    def matches(
        self, username: str, password: str | None, entropy_threshold: float
    ) -> bool:
        return password is not None and username == password and bool(username)


class _HighEntropyRule(_Rule):
    description = "high_entropy_credential"

    def matches(
        self, username: str, password: str | None, entropy_threshold: float
    ) -> bool:
        candidates = [s for s in (username, password) if s]
        return any(
            _shannon_entropy_bits(s) >= entropy_threshold for s in candidates
        )


class _Bucket:
    """A named credential bucket with an ordered list of rules."""

    def __init__(self, name: str, rules: list[_Rule]) -> None:
        self.name = name
        self.rules = rules

    @classmethod
    def from_yaml(cls, name: str, fields: dict[str, Any]) -> _Bucket:
        rules: list[_Rule] = []
        user_patterns = _as_str_list(fields.get("username_patterns"))
        pass_patterns = _as_str_list(fields.get("password_patterns"))

        if user_patterns and pass_patterns:
            rules.append(
                _PasswordPatternRule(
                    username_patterns=user_patterns,
                    password_patterns=pass_patterns,
                    description=f"{name}.username+password_patterns",
                )
            )
        elif user_patterns:
            rules.append(
                _UsernamePatternRule(
                    patterns=user_patterns,
                    description=f"{name}.username_patterns",
                )
            )

        if fields.get("username_equals_password") is True:
            rules.append(_UsernameEqualsPasswordRule())
        if fields.get("high_entropy_password") is True or fields.get("high_entropy") is True:
            rules.append(_HighEntropyRule())

        return cls(name=name, rules=rules)


def _as_str_list(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        return [value]
    if isinstance(value, list):
        return [str(v) for v in value]
    return []


def _shannon_entropy_bits(s: str) -> float:
    """Shannon entropy of `s` in bits per symbol × length, i.e., total bits.

    A 12-character password drawn uniformly from [a-zA-Z0-9] has roughly
    log2(62) ≈ 5.95 bits per symbol; total ≈ 71 bits. The threshold in
    YAML is bits-per-symbol (default 4.0), which catches anything
    obviously random-looking (≥ 16 distinct characters). Short common
    passwords like "admin" score ~2.3 and don't trigger.
    """
    if not s:
        return 0.0
    counts = Counter(s)
    length = len(s)
    entropy = 0.0
    for count in counts.values():
        p = count / length
        entropy -= p * math.log2(p)
    return entropy


__all__ = ["P1CredentialRouter"]
