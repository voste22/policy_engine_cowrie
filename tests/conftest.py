# SPDX-License-Identifier: BSD-3-Clause
# SPDX-FileCopyrightText: 2026 Steve Osoro
"""
Shared pytest fixtures and helpers for Phase 1 tests.

The tests deliberately do NOT import Cowrie itself. They exercise the
policy_engine package against a fake ConfigParser duck-type and a tmp
SQLite path. Cowrie integration is verified by the smoke test in
make test-cowrie, not here.
"""

from __future__ import annotations

import configparser
from pathlib import Path

import pytest

from policy_engine.loader import load_from_cowrie_config


@pytest.fixture
def tmp_var(tmp_path: Path) -> Path:
    """A tmp directory the tests use for sqlite + log files."""
    (tmp_path / "log").mkdir()
    (tmp_path / "lib").mkdir()
    return tmp_path


def build_cowrie_config(
    sections: dict[str, dict[str, str]],
) -> configparser.ConfigParser:
    """Build a ConfigParser populated from a {section: {key: value}} mapping.

    We use the stdlib ConfigParser to keep tests independent of Cowrie's
    EnvironmentConfigParser; loader.load_from_cowrie_config duck-types
    so the stdlib version works fine.
    """
    cfg = configparser.ConfigParser(interpolation=None)
    for section, kvs in sections.items():
        cfg[section] = {}
        for k, v in kvs.items():
            cfg[section][k] = v
    return cfg


def baseline_engine_section(tmp_var: Path) -> dict[str, str]:
    """A minimal valid [policy_engine] block pointing at tmp paths."""
    return {
        "enabled": "true",
        "deployment_seed": "test-seed-do-not-use-in-prod",
        "decision_log": str(tmp_var / "log" / "policy_decisions.log"),
        "error_log": str(tmp_var / "log" / "policy_errors.log"),
        "sqlite_path": str(tmp_var / "lib" / "policy_state.sqlite"),
        "retention_days": "90",
    }


def load_engine_config(sections):
    cfg = build_cowrie_config(sections)
    return load_from_cowrie_config(cfg)


def build_live_engine(
    tmp_var: Path,
    policy_overrides: dict[str, dict[str, str]] | None = None,
    yaml_path: Path | None = None,
):
    """Build a fully wired Engine instance (Phase 2+).

    Mirrors what policy_engine.bootstrap does but returns the engine
    directly so tests can drive it without depending on the module-level
    singleton.
    """
    from policy_engine.engine import Engine
    from policy_engine.persona_registry import build_from_yaml
    from policy_engine.policies.base import BasePolicy
    from policy_engine.policies.p1_credential_router import P1CredentialRouter
    from policy_engine.policies.p2_fingerprint_consistency import (
        P2FingerprintConsistency,
    )
    from policy_engine.policies.p3_rate_throttling import P3RateThrottling
    from policy_engine.policies.p4_key_injection import P4KeyInjection
    from policy_engine.policies.p5_malware_capture import P5MalwareCapture
    from policy_engine.policies.p6_tunnel_logging import P6TunnelLogging
    from policy_engine.policies.p7_depth_scoring import P7DepthScoring
    from policy_engine.policies.p8_repeat_attacker import P8RepeatAttacker
    from policy_engine.storage import PolicyStorage

    sections = {"policy_engine": baseline_engine_section(tmp_var)}
    if yaml_path is not None:
        sections["policy_engine"]["config_yaml"] = str(yaml_path)
    sections.update(policy_overrides or {})
    config = load_engine_config(sections)

    storage = PolicyStorage(config.sqlite_path)
    storage.open()
    registry = build_from_yaml(config.yaml, deployment_seed=config.deployment_seed)

    classes: list[type[BasePolicy]] = [
        P1CredentialRouter,
        P2FingerprintConsistency,
        P3RateThrottling,
        P4KeyInjection,
        P5MalwareCapture,
        P6TunnelLogging,
        P7DepthScoring,
        P8RepeatAttacker,
    ]
    policies: list[BasePolicy] = []
    for cls in classes:
        toggle = config.policies[cls.name]
        try:
            policies.append(
                cls(
                    toggle=toggle,
                    engine_config=config,
                    persona_registry=registry,
                    storage=storage,
                )
            )
        except TypeError:
            policies.append(cls(toggle=toggle, engine_config=config))

    return Engine(
        config=config, storage=storage, policies=policies, persona_registry=registry
    )
