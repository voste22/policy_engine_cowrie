# SPDX-License-Identifier: BSD-3-Clause
# SPDX-FileCopyrightText: 2026 Steve Osoro
"""
CLAUDE.md §30 items 4 and 5 (decision-log format, error-log format).

Twisted's log.msg() observer pipeline is not active in unit tests, so the
logger falls back to writing JSONL directly to the configured fallback
path. That's exactly what configure_fallback_paths() is for.
"""

from __future__ import annotations

import json
from pathlib import Path

from policy_engine.context import PolicyContext
from policy_engine.decisions import AllowDecision, LogOnlyDecision
from policy_engine.logger import (
    configure_fallback_paths,
    log_decision,
    log_error,
)


def _read_jsonl(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]


def test_decision_log_jsonl_schema(tmp_var: Path) -> None:
    decisions_path = tmp_var / "log" / "policy_decisions.log"
    errors_path = tmp_var / "log" / "policy_errors.log"
    configure_fallback_paths(decisions_path, errors_path)

    ctx = PolicyContext(
        transport_id="abc123",
        src_ip="203.0.113.42",
        src_port=52714,
        hassh="ec4cd6dfe5b8e7e80ad1f37a3ec8d1cc",
        username="root",
    )
    log_decision(
        ctx=ctx,
        policy="p4_key_injection",
        hook="command",
        inputs={"matched_command": "echo 'ssh-rsa AAAA' >> authorized_keys"},
        decision=AllowDecision(policy="p4_key_injection", rationale="test allow"),
    )
    rows = _read_jsonl(decisions_path)
    assert len(rows) == 1
    row = rows[0]

    # CLAUDE.md §15.1 mandatory fields:
    expected_keys = {
        "timestamp",
        "session_id",
        "src_ip",
        "src_port",
        "hassh",
        "username",
        "policy",
        "hook",
        "inputs",
        "decision",
        "rationale",
    }
    assert expected_keys.issubset(row.keys()), (
        f"missing fields: {expected_keys - set(row.keys())}"
    )

    # Field values match what we passed:
    assert row["session_id"] == "abc123"
    assert row["src_ip"] == "203.0.113.42"
    assert row["src_port"] == 52714
    assert row["hassh"] == "ec4cd6dfe5b8e7e80ad1f37a3ec8d1cc"
    assert row["username"] == "root"
    assert row["policy"] == "p4_key_injection"
    assert row["hook"] == "command"
    assert row["decision"] == "AllowDecision"
    assert row["rationale"] == "test allow"
    assert row["inputs"]["matched_command"].startswith("echo 'ssh-rsa")

    # ISO 8601 in UTC with millisecond precision (ends in 'Z').
    assert row["timestamp"].endswith("Z")
    assert "T" in row["timestamp"]


def test_decision_log_null_hassh_when_unavailable(tmp_var: Path) -> None:
    """CLAUDE.md §11: when HASSH is unavailable, log hassh: null (not omitted)."""
    decisions_path = tmp_var / "log" / "policy_decisions.log"
    errors_path = tmp_var / "log" / "policy_errors.log"
    configure_fallback_paths(decisions_path, errors_path)

    ctx = PolicyContext(transport_id="t1", src_ip="1.2.3.4", src_port=22)
    log_decision(
        ctx=ctx,
        policy="p1_credential_router",
        hook="auth",
        inputs=None,
        decision=LogOnlyDecision(policy="p1_credential_router"),
    )
    rows = _read_jsonl(decisions_path)
    assert rows[0]["hassh"] is None
    assert rows[0]["username"] is None
    assert rows[0]["inputs"] == {}


def test_decision_log_redacts_password_inputs(tmp_var: Path) -> None:
    """Inputs with key 'password' must be redacted."""
    decisions_path = tmp_var / "log" / "policy_decisions.log"
    errors_path = tmp_var / "log" / "policy_errors.log"
    configure_fallback_paths(decisions_path, errors_path)

    ctx = PolicyContext(transport_id="t1", src_ip="1.2.3.4", src_port=22)
    log_decision(
        ctx=ctx,
        policy="p1_credential_router",
        hook="auth",
        inputs={"username": "root", "password": "hunter2"},
        decision=LogOnlyDecision(policy="p1_credential_router"),
    )
    rows = _read_jsonl(decisions_path)
    assert rows[0]["inputs"]["password"] == "<redacted>"
    assert rows[0]["inputs"]["username"] == "root"


def test_error_log_jsonl_schema(tmp_var: Path) -> None:
    decisions_path = tmp_var / "log" / "policy_decisions.log"
    errors_path = tmp_var / "log" / "policy_errors.log"
    configure_fallback_paths(decisions_path, errors_path)

    ctx = PolicyContext(transport_id="abc123", src_ip="203.0.113.42", src_port=22)
    try:
        raise ValueError("authorized_keys: file too large to parse")
    except ValueError as exc:
        log_error(ctx, "p4_key_injection", "command", exc)

    rows = _read_jsonl(errors_path)
    assert len(rows) == 1
    row = rows[0]

    # CLAUDE.md §15.2 mandatory fields:
    expected_keys = {
        "timestamp",
        "session_id",
        "src_ip",
        "hassh",
        "policy",
        "hook",
        "error_type",
        "error_message",
        "fallback",
    }
    assert expected_keys.issubset(row.keys()), (
        f"missing fields: {expected_keys - set(row.keys())}"
    )
    assert row["error_type"] == "ValueError"
    assert row["error_message"].startswith("authorized_keys")
    assert row["fallback"] == "baseline_cowrie_behavior"


def test_error_log_with_null_context(tmp_var: Path) -> None:
    """log_error must accept ctx=None (engine-level failures before any
    session is established)."""
    decisions_path = tmp_var / "log" / "policy_decisions.log"
    errors_path = tmp_var / "log" / "policy_errors.log"
    configure_fallback_paths(decisions_path, errors_path)

    log_error(None, "engine", "bootstrap", RuntimeError("nope"))
    rows = _read_jsonl(errors_path)
    assert rows[0]["session_id"] is None
    assert rows[0]["src_ip"] is None
    assert rows[0]["error_type"] == "RuntimeError"


def test_error_log_bounds_message_length(tmp_var: Path) -> None:
    decisions_path = tmp_var / "log" / "policy_decisions.log"
    errors_path = tmp_var / "log" / "policy_errors.log"
    configure_fallback_paths(decisions_path, errors_path)

    ctx = PolicyContext(transport_id="t1", src_ip="1.2.3.4", src_port=22)
    big = "X" * 10000
    log_error(ctx, "test", "h", ValueError(big))
    rows = _read_jsonl(errors_path)
    # Bounded to 512 chars in logger._short_safe_str.
    assert len(rows[0]["error_message"]) <= 512
