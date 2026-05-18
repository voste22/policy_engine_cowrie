# SPDX-License-Identifier: BSD-3-Clause
# SPDX-FileCopyrightText: 2026 Steve Osoro
"""
Smoke tests for the exception barrier. Not on CLAUDE.md §30's headline
list but the engine relies on this for every other test, so we exercise
it directly.
"""

from __future__ import annotations

from pathlib import Path

from policy_engine.context import PolicyContext
from policy_engine.decisions import (
    AllowDecision,
    LogOnlyDecision,
)
from policy_engine.logger import configure_fallback_paths
from policy_engine.safety import safe_policy_call


def _setup_fallback(tmp_var: Path) -> None:
    configure_fallback_paths(
        tmp_var / "log" / "policy_decisions.log",
        tmp_var / "log" / "policy_errors.log",
    )


def test_safe_call_returns_log_only_on_exception(tmp_var: Path) -> None:
    _setup_fallback(tmp_var)

    @safe_policy_call(policy_name="p_test", hook="test_hook")
    def broken(ctx: PolicyContext):
        raise RuntimeError("boom")

    ctx = PolicyContext(transport_id="t", src_ip="1.1.1.1", src_port=22)
    result = broken(ctx)
    assert len(result) == 1
    assert isinstance(result[0], LogOnlyDecision)
    assert result[0].policy == "p_test"

    # Error log got an entry.
    err_path = tmp_var / "log" / "policy_errors.log"
    assert err_path.exists()
    contents = err_path.read_text(encoding="utf-8")
    assert "p_test" in contents
    assert "RuntimeError" in contents
    assert "boom" in contents


def test_safe_call_passes_through_single_decision(tmp_var: Path) -> None:
    _setup_fallback(tmp_var)

    @safe_policy_call(policy_name="p_test", hook="test_hook")
    def emit(ctx: PolicyContext):
        return AllowDecision(policy="p_test", rationale="happy path")

    ctx = PolicyContext(transport_id="t", src_ip="1.1.1.1", src_port=22)
    result = emit(ctx)
    assert len(result) == 1
    assert isinstance(result[0], AllowDecision)
    assert result[0].rationale == "happy path"


def test_safe_call_passes_through_list(tmp_var: Path) -> None:
    _setup_fallback(tmp_var)

    @safe_policy_call(policy_name="p_test", hook="test_hook")
    def emit_many(ctx: PolicyContext):
        return [
            AllowDecision(policy="p_test", rationale="first"),
            LogOnlyDecision(policy="p_test", rationale="second"),
        ]

    ctx = PolicyContext(transport_id="t", src_ip="1.1.1.1", src_port=22)
    result = emit_many(ctx)
    assert len(result) == 2


def test_safe_call_treats_none_as_no_decision(tmp_var: Path) -> None:
    _setup_fallback(tmp_var)

    @safe_policy_call(policy_name="p_test", hook="test_hook")
    def emit_none(ctx: PolicyContext):
        return None

    ctx = PolicyContext(transport_id="t", src_ip="1.1.1.1", src_port=22)
    result = emit_none(ctx)
    assert result == []
