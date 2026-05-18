# SPDX-License-Identifier: BSD-3-Clause
# SPDX-FileCopyrightText: 2026 Steve Osoro
"""
Configuration loader.

CLAUDE.md §15.4 requires every policy behaviour be configurable. We use:

- Cowrie's existing INI for engine-level keys and per-policy enable/threshold
  values, accessed through CowrieConfig (which adds env-var overrides).
- A separate YAML side-file for nested structures (bucket regex lists,
  persona definitions) where INI is awkward.

The loader is a thin shim. It validates required fields, rejects unsafe
combinations (e.g., refusing to start P6 with research_mode_enabled
without a documented IRB flag), and returns a typed EngineConfig.

This module deliberately does NOT mutate CowrieConfig. It just reads.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml


_POLICY_SECTIONS = {
    "p1_credential_router": "policy_p1_credential_router",
    "p2_fingerprint_consistency": "policy_p2_fingerprint_consistency",
    "p3_rate_throttling": "policy_p3_rate_throttling",
    "p4_key_injection": "policy_p4_key_injection",
    "p5_malware_capture": "policy_p5_malware_capture",
    "p6_tunnel_logging": "policy_p6_tunnel_logging",
    "p7_depth_scoring": "policy_p7_depth_scoring",
    "p8_repeat_attacker": "policy_p8_repeat_attacker",
}


class ConfigError(ValueError):
    """Raised when configuration is invalid. The engine catches this at
    bootstrap and refuses to enable; Cowrie continues at baseline."""


@dataclass(frozen=True, slots=True)
class PolicyToggle:
    """Per-policy settings from the INI. Phase 1 reads enabled + a small
    set of numeric/boolean thresholds. Free-form structures live in
    EngineConfig.yaml."""

    name: str
    enabled: bool
    raw: dict[str, str] = field(default_factory=dict)

    def get_int(self, key: str, default: int) -> int:
        v = self.raw.get(key)
        if v is None or v == "":
            return default
        try:
            return int(v)
        except ValueError as exc:
            raise ConfigError(
                f"[{self.name}] {key} must be an integer, got {v!r}"
            ) from exc

    def get_float(self, key: str, default: float) -> float:
        v = self.raw.get(key)
        if v is None or v == "":
            return default
        try:
            return float(v)
        except ValueError as exc:
            raise ConfigError(
                f"[{self.name}] {key} must be a number, got {v!r}"
            ) from exc

    def get_bool(self, key: str, default: bool) -> bool:
        v = self.raw.get(key)
        if v is None or v == "":
            return default
        s = str(v).strip().lower()
        if s in {"1", "true", "yes", "on"}:
            return True
        if s in {"0", "false", "no", "off"}:
            return False
        raise ConfigError(f"[{self.name}] {key} must be boolean, got {v!r}")


@dataclass(frozen=True, slots=True)
class EngineConfig:
    """Top-level engine configuration. Frozen; mutate by reloading."""

    enabled: bool
    deployment_seed: str
    decision_log: Path
    error_log: Path
    sqlite_path: Path
    retention_days: int
    policies: dict[str, PolicyToggle]
    yaml: dict[str, Any]
    config_yaml_path: Path | None


def load_from_cowrie_config(
    cowrie_config: Any,
    yaml_loader: Any = None,
) -> EngineConfig:
    """Build an EngineConfig from CowrieConfig (Cowrie's ConfigParser
    instance) and the YAML side-file referenced from it.

    `cowrie_config` is a duck-typed ConfigParser-like object. We accept
    any object that implements has_section, has_option, get, getboolean,
    getint, sections.

    `yaml_loader` defaults to yaml.safe_load and can be overridden in
    tests.
    """
    if yaml_loader is None:
        yaml_loader = yaml.safe_load

    if not cowrie_config.has_section("policy_engine"):
        # Engine-disabled mode. The engine bootstrap handles this by
        # returning a no-op singleton. We still return a frozen config
        # so callers can introspect what defaults look like.
        return EngineConfig(
            enabled=False,
            deployment_seed="",
            decision_log=Path("var/log/cowrie/policy_decisions.log"),
            error_log=Path("var/log/cowrie/policy_errors.log"),
            sqlite_path=Path("var/lib/cowrie/policy_state.sqlite"),
            retention_days=90,
            policies={
                name: PolicyToggle(name=name, enabled=False)
                for name in _POLICY_SECTIONS
            },
            yaml={},
            config_yaml_path=None,
        )

    enabled = _read_bool(cowrie_config, "policy_engine", "enabled", default=False)

    seed = _read_str(cowrie_config, "policy_engine", "deployment_seed", default="")
    if enabled and (not seed or seed == "change-me-before-deployment"):
        raise ConfigError(
            "[policy_engine] deployment_seed must be set to a real value before enabling"
        )

    decision_log = Path(
        _read_str(
            cowrie_config,
            "policy_engine",
            "decision_log",
            default="var/log/cowrie/policy_decisions.log",
        )
    )
    error_log = Path(
        _read_str(
            cowrie_config,
            "policy_engine",
            "error_log",
            default="var/log/cowrie/policy_errors.log",
        )
    )
    sqlite_path = Path(
        _read_str(
            cowrie_config,
            "policy_engine",
            "sqlite_path",
            default="var/lib/cowrie/policy_state.sqlite",
        )
    )
    retention_days = _read_int(
        cowrie_config, "policy_engine", "retention_days", default=90
    )
    if retention_days < 1:
        raise ConfigError(
            f"[policy_engine] retention_days must be >= 1, got {retention_days}"
        )

    yaml_raw: dict[str, Any] = {}
    config_yaml_path: Path | None = None
    yaml_str = _read_str(cowrie_config, "policy_engine", "config_yaml", default="")
    if yaml_str:
        config_yaml_path = Path(yaml_str)
        if config_yaml_path.is_file():
            try:
                with config_yaml_path.open("r", encoding="utf-8") as f:
                    parsed = yaml_loader(f) or {}
                if not isinstance(parsed, dict):
                    raise ConfigError(
                        f"YAML at {config_yaml_path} must be a mapping at top level"
                    )
                yaml_raw = parsed
            except ConfigError:
                raise
            except Exception as exc:
                raise ConfigError(
                    f"Failed to read YAML at {config_yaml_path}: {exc}"
                ) from exc
        elif enabled:
            raise ConfigError(
                f"[policy_engine] config_yaml points at {config_yaml_path} which does not exist"
            )

    policies = {
        name: _read_policy_section(cowrie_config, name, section)
        for name, section in _POLICY_SECTIONS.items()
    }

    _validate_safety_invariants(policies, yaml_raw, cowrie_config)

    return EngineConfig(
        enabled=enabled,
        deployment_seed=seed,
        decision_log=decision_log,
        error_log=error_log,
        sqlite_path=sqlite_path,
        retention_days=retention_days,
        policies=policies,
        yaml=yaml_raw,
        config_yaml_path=config_yaml_path,
    )


def _read_policy_section(
    cowrie_config: Any, name: str, section: str
) -> PolicyToggle:
    if not cowrie_config.has_section(section):
        return PolicyToggle(name=name, enabled=False)

    raw: dict[str, str] = {}
    # ConfigParser exposes .items(section) returning (key, value) tuples;
    # tolerate either signature.
    try:
        for k, v in cowrie_config.items(section):
            raw[k] = v
    except Exception:
        pass

    return PolicyToggle(
        name=name,
        enabled=_read_bool(cowrie_config, section, "enabled", default=False),
        raw=raw,
    )


def _validate_safety_invariants(
    policies: dict[str, PolicyToggle],
    yaml_raw: dict[str, Any],
    cowrie_config: Any,
) -> None:
    """Refuse to start with combinations that violate CLAUDE.md §5."""
    p6 = policies["p6_tunnel_logging"]
    if p6.enabled and p6.get_bool("research_mode_enabled", default=False):
        # Operator must explicitly acknowledge in YAML.
        irb_ack = (
            yaml_raw.get("data_handling", {}).get("irb_approved_research_mode", False)
        )
        if not irb_ack:
            raise ConfigError(
                "P6 research_mode_enabled=true requires "
                "data_handling.irb_approved_research_mode=true in policy_engine.yaml"
            )

    # Phase 7: when P6 is enabled, refuse to start if Cowrie's own
    # `[ssh] forward_redirect` or `[ssh] forward_tunnel` are turned on.
    # Both bypass Cowrie's default FakeForwardingChannel (which already
    # refuses traffic) and route the channel to a real backend — that's
    # an attacker-usable open relay. Phase 0 Risk R-3 / CLAUDE.md §5 #11.
    if p6.enabled:
        for key in ("forward_redirect", "forward_tunnel"):
            if _read_bool(cowrie_config, "ssh", key, default=False):
                raise ConfigError(
                    f"P6 cannot be enabled while [ssh] {key}=true in cowrie.cfg: "
                    f"that combination would forward attacker tunnels through "
                    f"to a real backend (open relay). Disable [ssh] {key} "
                    f"first, or disable P6."
                )

    p5 = policies["p5_malware_capture"]
    if p5.enabled and p5.get_bool("threat_intel_submission_enabled", default=False):
        allow = (
            yaml_raw.get("data_handling", {}).get("allow_third_party_submission", False)
        )
        if not allow:
            raise ConfigError(
                "P5 threat_intel_submission_enabled=true requires "
                "data_handling.allow_third_party_submission=true in policy_engine.yaml"
            )

    # P4 public-key regex sanity: compile to validate, if YAML provides one.
    p4_cfg = yaml_raw.get("policies", {}).get("p4_key_injection", {})
    pk_regex = p4_cfg.get("public_key_regex")
    if pk_regex:
        try:
            re.compile(pk_regex)
        except re.error as exc:
            raise ConfigError(
                f"policies.p4_key_injection.public_key_regex is not a valid regex: {exc}"
            ) from exc


# -------- ConfigParser duck-typing helpers --------

def _read_str(cfg: Any, section: str, key: str, default: str) -> str:
    if cfg.has_option(section, key):
        return cfg.get(section, key)
    return default


def _read_int(cfg: Any, section: str, key: str, default: int) -> int:
    if cfg.has_option(section, key):
        try:
            return cfg.getint(section, key)
        except Exception as exc:
            raise ConfigError(
                f"[{section}] {key} must be an integer: {exc}"
            ) from exc
    return default


def _read_bool(cfg: Any, section: str, key: str, default: bool) -> bool:
    if cfg.has_option(section, key):
        try:
            return cfg.getboolean(section, key)
        except Exception as exc:
            raise ConfigError(
                f"[{section}] {key} must be boolean: {exc}"
            ) from exc
    return default


__all__ = [
    "ConfigError",
    "EngineConfig",
    "PolicyToggle",
    "load_from_cowrie_config",
]
