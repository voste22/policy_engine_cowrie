# SPDX-License-Identifier: BSD-3-Clause
# SPDX-FileCopyrightText: 2026 Steve Osoro
"""
CLAUDE.md §30 items 20 (P6 tunnel refusal decision) and 21 (P6 research
mode disabled by default). Plus IOC dedup, open-relay safety, no-forward
enforcement, JSON IOC export shape.
"""

from __future__ import annotations

import textwrap
from pathlib import Path

import pytest

from policy_engine.decisions import (
    LogOnlyDecision,
    RecordArtifactDecision,
)
from policy_engine.loader import ConfigError
from policy_engine.logger import configure_fallback_paths

from tests.conftest import (
    baseline_engine_section,
    build_cowrie_config,
    build_live_engine,
    load_engine_config,
)


def _engine(tmp_var: Path, *, yaml_path: Path | None = None):
    configure_fallback_paths(
        tmp_var / "log" / "policy_decisions.log",
        tmp_var / "log" / "policy_errors.log",
    )
    return build_live_engine(
        tmp_var,
        policy_overrides={
            "policy_p6_tunnel_logging": {
                "enabled": "true",
                "refuse_by_default": "true",
            }
        },
        yaml_path=yaml_path,
    )


def _seed_session(engine, transport_id: str = "t1", src_ip: str = "203.0.113.10"):
    ctx = engine.get_or_create_context(transport_id, src_ip, 22222)
    ctx.hassh = "h" * 32
    engine.on_auth(transport=None, username="root", success=True, src_ip=src_ip)
    return ctx


# ---- Basic on_tunnel behaviour ----------------------------------------


def test_tunnel_request_emits_record_and_log(tmp_var: Path) -> None:
    engine = _engine(tmp_var)
    ctx = _seed_session(engine)
    fake_avatar = _FakeAvatar(ctx.transport_id)
    decisions = engine.on_tunnel_request(
        avatar=fake_avatar,
        dst_ip="198.51.100.7",
        dst_port=443,
        src_ip=ctx.src_ip,
        src_port=12345,
    )
    kinds = {type(d).__name__ for d in decisions}
    assert "RecordArtifactDecision" in kinds
    assert "LogOnlyDecision" in kinds

    artifact = next(d for d in decisions if isinstance(d, RecordArtifactDecision))
    assert artifact.kind == "tunnel_request"
    assert artifact.payload["destination_ip"] == "198.51.100.7"
    assert artifact.payload["destination_port"] == 443
    # No source-bytes capture by default.
    assert "captured_bytes" not in artifact.payload


def test_ioc_deduped(tmp_var: Path) -> None:
    """Same (dst_ip, dst_port) across multiple sessions collapses into
    one row with incremented request_count, matching CLAUDE.md §22 IOC
    shape."""
    engine = _engine(tmp_var)
    for i in range(3):
        ctx = _seed_session(engine, transport_id=f"s{i}")
        avatar = _FakeAvatar(ctx.transport_id)
        engine.on_tunnel_request(
            avatar=avatar,
            dst_ip="203.0.113.99",
            dst_port=443,
            src_ip=ctx.src_ip,
            src_port=10000 + i,
        )
    row = engine.storage.get_tunnel_request("203.0.113.99", 443)
    assert row is not None
    assert row["request_count"] == 3
    assert row["first_seen"] <= row["last_seen"]


def test_distinct_destinations_distinct_rows(tmp_var: Path) -> None:
    engine = _engine(tmp_var)
    ctx = _seed_session(engine)
    avatar = _FakeAvatar(ctx.transport_id)
    engine.on_tunnel_request(
        avatar=avatar,
        dst_ip="203.0.113.1",
        dst_port=80,
        src_ip=ctx.src_ip,
        src_port=10000,
    )
    engine.on_tunnel_request(
        avatar=avatar,
        dst_ip="203.0.113.1",
        dst_port=443,
        src_ip=ctx.src_ip,
        src_port=10001,
    )
    rows = engine.storage.list_tunnel_requests()
    ports = sorted(r["destination_port"] for r in rows)
    assert ports == [80, 443]


def test_ioc_export_shape_matches_spec(tmp_var: Path) -> None:
    """CLAUDE.md §22 IOC export JSON shape: destination_ip, destination_port,
    first_seen, last_seen, request_count."""
    engine = _engine(tmp_var)
    ctx = _seed_session(engine)
    engine.on_tunnel_request(
        avatar=_FakeAvatar(ctx.transport_id),
        dst_ip="198.51.100.10",
        dst_port=443,
        src_ip=ctx.src_ip,
        src_port=12345,
    )
    rows = engine.storage.list_tunnel_requests()
    assert len(rows) == 1
    row = rows[0]
    assert set(row.keys()) == {
        "destination_ip",
        "destination_port",
        "first_seen",
        "last_seen",
        "request_count",
    }


def test_empty_destination_logs_only(tmp_var: Path) -> None:
    engine = _engine(tmp_var)
    ctx = _seed_session(engine)
    decisions = engine.on_tunnel_request(
        avatar=_FakeAvatar(ctx.transport_id),
        dst_ip="",
        dst_port=443,
        src_ip=ctx.src_ip,
        src_port=12345,
    )
    assert all(isinstance(d, LogOnlyDecision) for d in decisions)


def test_per_attempt_attribution_in_payload(tmp_var: Path) -> None:
    """The RecordArtifactDecision carries src_ip + hassh + session so the
    audit trail in policy_decisions.log is complete."""
    engine = _engine(tmp_var)
    ctx = _seed_session(engine, src_ip="10.10.10.10")
    ctx.hassh = "feedface" * 4
    avatar = _FakeAvatar(ctx.transport_id)
    decisions = engine.on_tunnel_request(
        avatar=avatar,
        dst_ip="93.184.216.34",
        dst_port=443,
        src_ip="10.10.10.10",
        src_port=44444,
    )
    artifact = next(d for d in decisions if isinstance(d, RecordArtifactDecision))
    payload = artifact.payload
    assert payload["policy_src_ip"] == "10.10.10.10"
    assert payload["hassh"] == "feedface" * 4
    assert payload["session_id"] == ctx.transport_id


# ---- Research mode defaults ------------------------------------------


def test_research_mode_disabled_by_default(tmp_var: Path) -> None:
    """CLAUDE.md §30 #21: research mode must default off, must not auto-enable."""
    engine = _engine(tmp_var)
    p6 = next(p for p in engine.policies() if p.name == "p6_tunnel_logging")
    assert p6._research_mode_enabled is False


def test_research_mode_rejected_without_irb_ack(tmp_var: Path) -> None:
    """CLAUDE.md §5 #5 + §22: research_mode_enabled=true requires explicit
    YAML acknowledgement of IRB approval. The loader refuses otherwise."""
    sections = {
        "policy_engine": baseline_engine_section(tmp_var),
        "policy_p6_tunnel_logging": {
            "enabled": "true",
            "research_mode_enabled": "true",
        },
    }
    with pytest.raises(ConfigError, match="research_mode"):
        load_engine_config(sections)


def test_research_mode_accepted_with_yaml_ack(tmp_var: Path, tmp_path: Path) -> None:
    yaml_path = tmp_path / "policy_engine.yaml"
    yaml_path.write_text(
        textwrap.dedent(
            """\
            data_handling:
              irb_approved_research_mode: true
            """
        ),
        encoding="utf-8",
    )
    sections = {
        "policy_engine": dict(
            baseline_engine_section(tmp_var), config_yaml=str(yaml_path)
        ),
        "policy_p6_tunnel_logging": {
            "enabled": "true",
            "research_mode_enabled": "true",
        },
    }
    # Must not raise; loader accepts the combination.
    cfg = load_engine_config(sections)
    assert cfg.policies["p6_tunnel_logging"].enabled is True


# ---- Open-relay safety (CLAUDE.md §5 #11 / Phase 0 R-3) ---------------


@pytest.mark.parametrize("forwarding_key", ["forward_redirect", "forward_tunnel"])
def test_p6_rejects_cowrie_forward_settings(
    tmp_var: Path, forwarding_key: str
) -> None:
    """P6 must refuse to enable when cowrie.cfg [ssh] forward_redirect or
    forward_tunnel = true (would create an open relay)."""
    sections = {
        "policy_engine": baseline_engine_section(tmp_var),
        "policy_p6_tunnel_logging": {"enabled": "true"},
        "ssh": {forwarding_key: "true"},
    }
    cfg = build_cowrie_config(sections)
    from policy_engine.loader import load_from_cowrie_config

    with pytest.raises(ConfigError, match="open relay"):
        load_from_cowrie_config(cfg)


def test_p6_disabled_tolerates_cowrie_forward_settings(tmp_var: Path) -> None:
    """If P6 is OFF, the safety check does not fire — cowrie.cfg's
    settings are the operator's own risk."""
    sections = {
        "policy_engine": dict(baseline_engine_section(tmp_var)),
        "policy_p6_tunnel_logging": {"enabled": "false"},
        "ssh": {"forward_redirect": "true"},
    }
    cfg = build_cowrie_config(sections)
    from policy_engine.loader import load_from_cowrie_config

    # Must not raise; the safety check only triggers with P6 on.
    load_from_cowrie_config(cfg)


def test_no_outbound_socket_in_module() -> None:
    """CLAUDE.md §22 must-not: P6 must never connect to attacker-requested
    destinations. Static defence-in-depth: grep the module for socket-
    style calls."""
    import importlib.util

    spec = importlib.util.find_spec("policy_engine.policies.p6_tunnel_logging")
    assert spec is not None and spec.origin is not None
    source = Path(spec.origin).read_text(encoding="utf-8")
    forbidden = (
        "socket.socket",
        "socket.create_connection",
        "connectTCP",
        "Popen",
        "subprocess.",
        "urllib.request",
        "requests.",
        "httpx.",
    )
    for needle in forbidden:
        assert needle not in source, f"P6 source contains forbidden token: {needle}"


# ---- helpers -------------------------------------------------------


class _FakeAvatar:
    """Minimal avatar with the conn.transport.transportId chain so the
    engine's _ctx_from_avatar resolves to our seeded context."""

    def __init__(self, transport_id: str) -> None:
        inner = type("T", (), {"transportId": transport_id})
        self.conn = type("C", (), {"transport": inner})
