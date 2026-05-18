# SPDX-License-Identifier: BSD-3-Clause
# SPDX-FileCopyrightText: 2026 Steve Osoro
"""
CLAUDE.md §30 item 3 (policy enable/disable behaviour).
"""

from __future__ import annotations

from pathlib import Path

import policy_engine
from policy_engine.engine import Engine

from tests.conftest import baseline_engine_section, load_engine_config


def _build_engine(tmp_var: Path, policy_settings: dict[str, dict[str, str]]) -> Engine:
    """Backwards-compatible wrapper around build_live_engine."""
    from tests.conftest import build_live_engine

    return build_live_engine(tmp_var, policy_overrides=policy_settings)


def test_engine_disabled_when_master_off(tmp_var: Path) -> None:
    sections = {"policy_engine": dict(baseline_engine_section(tmp_var), enabled="false")}
    config = load_engine_config(sections)
    assert config.enabled is False


def test_all_policies_disabled_by_default(tmp_var: Path) -> None:
    engine = _build_engine(tmp_var, {})
    assert engine.enabled is True
    assert all(not p.enabled for p in engine.policies())


def test_individual_policy_toggle(tmp_var: Path) -> None:
    """Per CLAUDE.md §29 #7, each policy must be independently enableable."""
    engine = _build_engine(
        tmp_var,
        {
            "policy_p1_credential_router": {"enabled": "true"},
            "policy_p3_rate_throttling": {"enabled": "false"},
            "policy_p7_depth_scoring": {"enabled": "true"},
        },
    )
    by_name = {p.name: p for p in engine.policies()}
    assert by_name["p1_credential_router"].enabled is True
    assert by_name["p3_rate_throttling"].enabled is False
    assert by_name["p7_depth_scoring"].enabled is True
    assert by_name["p2_fingerprint_consistency"].enabled is False


def test_bootstrap_with_disabled_engine_returns_none() -> None:
    """When [policy_engine] enabled=false, bootstrap returns None and
    get_engine() stays None — confirming the safe-baseline path."""
    policy_engine.shutdown()  # reset module-level state
    from tests.conftest import build_cowrie_config

    cfg = build_cowrie_config({"policy_engine": {"enabled": "false"}})
    result = policy_engine.bootstrap(cfg)
    try:
        assert result is None
        assert policy_engine.get_engine() is None
    finally:
        policy_engine.shutdown()


def test_bootstrap_with_bad_config_returns_none() -> None:
    """A ConfigError during bootstrap must NOT propagate; engine stays
    None so Cowrie falls back to baseline. CLAUDE.md §15.3."""
    policy_engine.shutdown()
    from tests.conftest import build_cowrie_config

    cfg = build_cowrie_config(
        {
            "policy_engine": {
                "enabled": "true",
                "deployment_seed": "change-me-before-deployment",  # invalid
            }
        }
    )
    result = policy_engine.bootstrap(cfg)
    try:
        assert result is None
        assert policy_engine.get_engine() is None
    finally:
        policy_engine.shutdown()
