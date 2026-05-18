# SPDX-License-Identifier: BSD-3-Clause
# SPDX-FileCopyrightText: 2026 Steve Osoro
"""
CLAUDE.md §30 item 1 (config loading) and item 2 (invalid rejection).
"""

from __future__ import annotations

from pathlib import Path

import pytest

from policy_engine.loader import ConfigError, load_from_cowrie_config

from tests.conftest import (
    baseline_engine_section,
    build_cowrie_config,
    load_engine_config,
)


def test_loads_disabled_when_no_section() -> None:
    """If [policy_engine] is missing, the engine is disabled and all
    policies have enabled=False. CLAUDE.md §29: 'fail safely to baseline'."""
    cfg = build_cowrie_config({"honeypot": {"hostname": "svr04"}})
    engine_cfg = load_from_cowrie_config(cfg)
    assert engine_cfg.enabled is False
    assert all(not p.enabled for p in engine_cfg.policies.values())


def test_loads_full_engine_section(tmp_var: Path) -> None:
    """Happy path: all eight policies present, defaults applied."""
    sections = {"policy_engine": baseline_engine_section(tmp_var)}
    cfg = load_engine_config(sections)
    assert cfg.enabled is True
    assert cfg.retention_days == 90
    assert cfg.deployment_seed == "test-seed-do-not-use-in-prod"
    assert cfg.decision_log == tmp_var / "log" / "policy_decisions.log"
    assert cfg.sqlite_path == tmp_var / "lib" / "policy_state.sqlite"
    # All eight expected policy toggles exist; all default to disabled.
    expected = {
        "p1_credential_router",
        "p2_fingerprint_consistency",
        "p3_rate_throttling",
        "p4_key_injection",
        "p5_malware_capture",
        "p6_tunnel_logging",
        "p7_depth_scoring",
        "p8_repeat_attacker",
    }
    assert set(cfg.policies.keys()) == expected
    assert all(not t.enabled for t in cfg.policies.values())


def test_rejects_placeholder_seed(tmp_var: Path) -> None:
    """The example file ships a placeholder seed; loader must refuse it
    when the engine is enabled. CLAUDE.md §29 #14 reproducibility."""
    engine = baseline_engine_section(tmp_var)
    engine["deployment_seed"] = "change-me-before-deployment"
    sections = {"policy_engine": engine}
    with pytest.raises(ConfigError, match="deployment_seed"):
        load_engine_config(sections)


def test_rejects_negative_retention(tmp_var: Path) -> None:
    engine = baseline_engine_section(tmp_var)
    engine["retention_days"] = "0"
    sections = {"policy_engine": engine}
    with pytest.raises(ConfigError, match="retention_days"):
        load_engine_config(sections)


def test_rejects_p6_research_mode_without_irb(tmp_var: Path) -> None:
    """Safety invariant: P6 research_mode_enabled requires explicit IRB ack
    in the YAML side-file. CLAUDE.md §5 #5."""
    sections = {
        "policy_engine": baseline_engine_section(tmp_var),
        "policy_p6_tunnel_logging": {
            "enabled": "true",
            "research_mode_enabled": "true",
        },
    }
    with pytest.raises(ConfigError, match="research_mode"):
        load_engine_config(sections)


def test_rejects_p5_ti_submission_without_yaml_ack(tmp_var: Path) -> None:
    """Safety invariant: P5 third-party submission requires explicit YAML
    allow_third_party_submission. CLAUDE.md §5 #12."""
    sections = {
        "policy_engine": baseline_engine_section(tmp_var),
        "policy_p5_malware_capture": {
            "enabled": "true",
            "threat_intel_submission_enabled": "true",
        },
    }
    with pytest.raises(ConfigError, match="third_party"):
        load_engine_config(sections)


def test_invalid_p4_regex_rejected(tmp_var: Path, tmp_path: Path) -> None:
    """P4 public_key_regex is compiled at load time; broken regex is fatal."""
    yaml_path = tmp_path / "policy_engine.yaml"
    yaml_path.write_text(
        "policies:\n"
        "  p4_key_injection:\n"
        "    public_key_regex: '['  # deliberately broken\n",
        encoding="utf-8",
    )
    engine = baseline_engine_section(tmp_var)
    engine["config_yaml"] = str(yaml_path)
    sections = {"policy_engine": engine}
    with pytest.raises(ConfigError, match="regex"):
        load_engine_config(sections)


def test_loads_yaml_side_file(tmp_var: Path, tmp_path: Path) -> None:
    """YAML side-file is parsed and exposed on EngineConfig.yaml."""
    yaml_path = tmp_path / "policy_engine.yaml"
    yaml_path.write_text(
        "data_handling:\n"
        "  retention_days: 30\n"
        "policies:\n"
        "  p1_credential_router:\n"
        "    buckets:\n"
        "      admin-default:\n"
        "        username_patterns: ['^admin$']\n",
        encoding="utf-8",
    )
    engine = baseline_engine_section(tmp_var)
    engine["config_yaml"] = str(yaml_path)
    cfg = load_engine_config({"policy_engine": engine})
    assert cfg.yaml["data_handling"]["retention_days"] == 30
    p1 = cfg.yaml["policies"]["p1_credential_router"]["buckets"]
    assert p1["admin-default"]["username_patterns"] == ["^admin$"]


def test_missing_yaml_path_rejected_when_enabled(tmp_var: Path) -> None:
    engine = baseline_engine_section(tmp_var)
    engine["config_yaml"] = "/nonexistent/policy_engine.yaml"
    sections = {"policy_engine": engine}
    with pytest.raises(ConfigError, match="does not exist"):
        load_engine_config(sections)


def test_policy_toggle_parses_int_bool(tmp_var: Path) -> None:
    sections = {
        "policy_engine": baseline_engine_section(tmp_var),
        "policy_p3_rate_throttling": {
            "enabled": "true",
            "sessions_per_minute_threshold": "42",
            "close_excess_sessions": "false",
        },
    }
    cfg = load_engine_config(sections)
    p3 = cfg.policies["p3_rate_throttling"]
    assert p3.enabled is True
    assert p3.get_int("sessions_per_minute_threshold", 0) == 42
    assert p3.get_bool("close_excess_sessions", True) is False
    # Falls back to default for unknown key.
    assert p3.get_int("missing_key", 99) == 99


def test_policy_toggle_rejects_bad_int(tmp_var: Path) -> None:
    sections = {
        "policy_engine": baseline_engine_section(tmp_var),
        "policy_p3_rate_throttling": {
            "enabled": "true",
            "sessions_per_minute_threshold": "not-a-number",
        },
    }
    cfg = load_engine_config(sections)
    with pytest.raises(ConfigError, match="integer"):
        cfg.policies["p3_rate_throttling"].get_int(
            "sessions_per_minute_threshold", 0
        )
