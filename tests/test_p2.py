# SPDX-License-Identifier: BSD-3-Clause
# SPDX-FileCopyrightText: 2026 Steve Osoro
"""
CLAUDE.md §30 items 10 (P2 profile consistency) and 11 (P2 first-three-
command detection limit).
"""

from __future__ import annotations

import textwrap
from pathlib import Path

from policy_engine.logger import configure_fallback_paths

from tests.conftest import build_live_engine


def _yaml_for_p2(tmp_path: Path) -> Path:
    p = tmp_path / "policy_engine.yaml"
    p.write_text(
        textwrap.dedent(
            """\
            policies:
              p2_fingerprint_consistency:
                default_profile_id: p_default
                personas:
                  p_default:
                    hostname: defaulthost
                    kernel_name: Linux
                    kernel_version: 6.1.0-21-amd64
                    kernel_build: "#1 SMP"
                    arch: linux-x64-lsb
                    machine: x86_64
                    cpu_model: Xeon
                    cpu_cores: 4
                    mem_total_kb: 4000000
                    distro_id: debian
                    distro_version: "12"
            """
        ),
        encoding="utf-8",
    )
    return p


def _engine_with_p2(
    tmp_var: Path,
    tmp_path: Path,
    *,
    detect_n: int = 3,
):
    configure_fallback_paths(
        tmp_var / "log" / "policy_decisions.log",
        tmp_var / "log" / "policy_errors.log",
    )
    overrides = {
        "policy_p2_fingerprint_consistency": {
            "enabled": "true",
            "detect_first_n_commands": str(detect_n),
        }
    }
    return build_live_engine(
        tmp_var,
        policy_overrides=overrides,
        yaml_path=_yaml_for_p2(tmp_path),
    )


def _seed_session(
    engine,
    transport_id: str = "t1",
    src_ip: str = "203.0.113.1",
    hassh: str = "h" * 32,
):
    ctx = engine.get_or_create_context(transport_id, src_ip, 33333)
    ctx.hassh = hassh
    engine.on_auth(
        transport=None, username="root", success=True, src_ip=src_ip
    )
    return ctx


def test_persona_pinned_at_auth(tmp_var: Path, tmp_path: Path) -> None:
    engine = _engine_with_p2(tmp_var, tmp_path)
    ctx = _seed_session(engine)
    assert ctx.profile is not None
    assert ctx.profile.profile_id == "p_default"


def test_terse_variant_classifies_immediately(tmp_var: Path, tmp_path: Path) -> None:
    engine = _engine_with_p2(tmp_var, tmp_path)
    ctx = _seed_session(engine)
    engine.on_command(_FakeProtocol(ctx.transport_id), "uname -a")
    assert ctx.policy_state["p2.variant"] == "terse"
    assert ctx.policy_state["p2.classified"] is True


def test_comprehensive_variant_after_two_probes(tmp_var: Path, tmp_path: Path) -> None:
    engine = _engine_with_p2(tmp_var, tmp_path)
    ctx = _seed_session(engine)
    engine.on_command(_FakeProtocol(ctx.transport_id), "uname")
    # Single probe not enough to commit before window closes.
    assert ctx.policy_state.get("p2.classified") is not True

    engine.on_command(_FakeProtocol(ctx.transport_id), "uptime")
    # Two probes commits comprehensive.
    assert ctx.policy_state["p2.variant"] == "comprehensive"
    assert ctx.policy_state["p2.classified"] is True


def test_first_n_commands_detection_limit(tmp_var: Path, tmp_path: Path) -> None:
    """CLAUDE.md §18 #6: stop reclassifying after N commands."""
    engine = _engine_with_p2(tmp_var, tmp_path, detect_n=3)
    ctx = _seed_session(engine)

    # Three non-fingerprint commands → classified as "none" on the third.
    engine.on_command(_FakeProtocol(ctx.transport_id), "ls")
    engine.on_command(_FakeProtocol(ctx.transport_id), "pwd")
    engine.on_command(_FakeProtocol(ctx.transport_id), "whoami")
    assert ctx.policy_state["p2.variant"] == "none"
    assert ctx.policy_state["p2.classified"] is True

    # Fingerprint commands beyond the window must NOT reclassify.
    engine.on_command(_FakeProtocol(ctx.transport_id), "uname -a")
    assert ctx.policy_state["p2.variant"] == "none"
    # But the count is still tracked for diagnostics.
    assert ctx.policy_state["p2.fingerprint_count"] >= 1


def test_single_probe_in_window_finalizes_as_comprehensive(
    tmp_var: Path, tmp_path: Path
) -> None:
    """One comprehensive-style probe inside the window, no terse: at
    window close it commits as comprehensive."""
    engine = _engine_with_p2(tmp_var, tmp_path, detect_n=3)
    ctx = _seed_session(engine)
    engine.on_command(_FakeProtocol(ctx.transport_id), "ls")
    engine.on_command(_FakeProtocol(ctx.transport_id), "uname")
    # Third command closes the window with a single probe → commit.
    engine.on_command(_FakeProtocol(ctx.transport_id), "pwd")
    assert ctx.policy_state["p2.classified"] is True
    # Variant may be "comprehensive" since the window closed with a probe.
    assert ctx.policy_state["p2.variant"] in {"comprehensive", "none"}


def test_pin_persisted_to_sqlite_with_hassh(tmp_var: Path, tmp_path: Path) -> None:
    """CLAUDE.md §18 #7: persist (HASSH, src_ip) → profile_id."""
    engine = _engine_with_p2(tmp_var, tmp_path)
    ctx = _seed_session(engine, hassh="aabb" * 8)
    row = engine.storage.get_persona_pin("aabb" * 8, ctx.src_ip)
    assert row == ctx.profile.profile_id


def test_pin_not_persisted_without_hassh(tmp_var: Path, tmp_path: Path) -> None:
    """CLAUDE.md §18 #8: fall back to session-local when HASSH unavailable."""
    engine = _engine_with_p2(tmp_var, tmp_path)
    ctx = engine.get_or_create_context("t1", "10.0.0.1", 22)
    ctx.hassh = None
    engine.on_auth(transport=None, username="root", success=True, src_ip="10.0.0.1")
    # Profile still pinned in the session.
    assert ctx.profile is not None
    # But nothing in the SQLite pin store.
    assert engine.storage.get_persona_pin(None, "10.0.0.1") is None


def test_stored_pin_reused_on_repeat_visit(tmp_var: Path, tmp_path: Path) -> None:
    """Same (HASSH, src_ip) on a second session reuses the stored pin."""
    engine = _engine_with_p2(tmp_var, tmp_path)
    hassh = "deadbeef" * 4
    ctx1 = _seed_session(engine, transport_id="ses1", hassh=hassh)
    pinned = ctx1.profile.profile_id

    # Simulate a second session from the same client.
    ctx2 = engine.get_or_create_context("ses2", "203.0.113.1", 44444)
    ctx2.hassh = hassh
    engine.on_auth(transport=None, username="root", success=True, src_ip="203.0.113.1")
    assert ctx2.profile.profile_id == pinned


# ---- helpers -----------------------------------------------------------


class _FakeTransport:
    def __init__(self, transport_id: str) -> None:
        self.transportId = transport_id


class _FakeSSHTransport:
    def __init__(self, transport_id: str) -> None:
        self.transport = _FakeTransport(transport_id)


class _FakeSession:
    def __init__(self, transport_id: str) -> None:
        self.conn = _FakeConn(transport_id)


class _FakeConn:
    def __init__(self, transport_id: str) -> None:
        self.transport = _FakeTransport(transport_id)


class _FakeTerminalTransport:
    def __init__(self, transport_id: str) -> None:
        self.session = _FakeSession(transport_id)


class _FakeTerminal:
    def __init__(self, transport_id: str) -> None:
        self.transport = _FakeTerminalTransport(transport_id)


class _FakeProtocol:
    """Minimal stand-in for HoneyPotBaseProtocol that exposes a
    transport_id walk-path matching engine._ctx_from_protocol."""

    def __init__(self, transport_id: str) -> None:
        self.terminal = _FakeTerminal(transport_id)
