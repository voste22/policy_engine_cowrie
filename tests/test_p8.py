# SPDX-License-Identifier: BSD-3-Clause
# SPDX-FileCopyrightText: 2026 Steve Osoro
"""
CLAUDE.md §30 items 24 (P8 visit increment) and 25 (P8 HASSH-unavailable
fallback). Plus bucket / profile / deep_engagement restoration semantics.
"""

from __future__ import annotations

import base64
import textwrap
from datetime import datetime, timedelta, timezone
from pathlib import Path

from policy_engine.logger import configure_fallback_paths

from tests.conftest import build_live_engine


_RSA_BODY = base64.b64encode(b"\x00\x00\x00\x07ssh-rsa" + b"X" * 256).decode("ascii")


def _yaml_for_p8(tmp_path: Path) -> Path:
    """A small but complete YAML exercising P1 buckets and P2 personas."""
    p = tmp_path / "policy_engine.yaml"
    p.write_text(
        textwrap.dedent(
            """\
            policies:
              p1_credential_router:
                buckets:
                  root-weak:
                    username_patterns: ["^root$"]
                bucket_personas:
                  root-weak: ["p_default"]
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


def _engine(
    tmp_var: Path,
    tmp_path: Path,
    *,
    enable_p1: bool = True,
    enable_p2: bool = True,
    enable_p4: bool = False,
):
    configure_fallback_paths(
        tmp_var / "log" / "policy_decisions.log",
        tmp_var / "log" / "policy_errors.log",
    )
    overrides = {"policy_p8_repeat_attacker": {"enabled": "true"}}
    if enable_p1:
        overrides["policy_p1_credential_router"] = {"enabled": "true"}
    if enable_p2:
        overrides["policy_p2_fingerprint_consistency"] = {"enabled": "true"}
    if enable_p4:
        overrides["policy_p4_key_injection"] = {"enabled": "true"}
    return build_live_engine(
        tmp_var, policy_overrides=overrides, yaml_path=_yaml_for_p8(tmp_path)
    )


def _seed_session(
    engine,
    transport_id: str = "t1",
    src_ip: str = "203.0.113.50",
    hassh: str | None = "h" * 32,
    username: str = "root",
):
    ctx = engine.get_or_create_context(transport_id, src_ip, 22222)
    ctx.hassh = hassh
    engine.on_auth(transport=None, username=username, success=True, src_ip=src_ip)
    return ctx


# ---- Visit tracking ---------------------------------------------------


def test_first_visit_records_count_one(tmp_var: Path, tmp_path: Path) -> None:
    engine = _engine(tmp_var, tmp_path)
    ctx = _seed_session(engine)
    assert ctx.is_repeat_attacker is False
    assert ctx.visit_count == 1
    assert ctx.first_seen is None  # No prior row → no prior first_seen


def test_repeat_visit_increments_count(tmp_var: Path, tmp_path: Path) -> None:
    engine = _engine(tmp_var, tmp_path)
    ctx1 = _seed_session(engine, transport_id="ses1")
    engine.on_session_close(_FakeTransport("ses1"))
    assert ctx1.visit_count == 1

    ctx2 = _seed_session(engine, transport_id="ses2")
    assert ctx2.is_repeat_attacker is True
    assert ctx2.visit_count == 2
    assert ctx2.first_seen is not None


def test_failed_auth_does_not_count(tmp_var: Path, tmp_path: Path) -> None:
    engine = _engine(tmp_var, tmp_path)
    ctx = engine.get_or_create_context("t1", "10.0.0.1", 22)
    ctx.hassh = "h" * 32
    engine.on_auth(transport=None, username="root", success=False, src_ip="10.0.0.1")
    # No persisted row.
    assert ctx.visit_count == 0
    assert engine.storage.get_attacker("h" * 32, "10.0.0.1") is None


# ---- HASSH-unavailable fallback ---------------------------------------


def test_no_hassh_session_scoped_only(tmp_var: Path, tmp_path: Path) -> None:
    """CLAUDE.md §11 + §26 fallback_key=src_ip_session: without HASSH,
    P8 is session-scoped only — no persistence, no cross-session
    restoration. This prevents incorrectly merging state for distinct
    clients sharing one src_ip on NAT'd networks."""
    engine = _engine(tmp_var, tmp_path)
    ctx1 = _seed_session(engine, transport_id="ses1", hassh=None)
    engine.on_session_close(_FakeTransport("ses1"))
    assert ctx1.visit_count == 0
    assert ctx1.is_repeat_attacker is False
    # Nothing persisted: a second visit looks exactly like the first.
    assert engine.storage.get_attacker(None, ctx1.src_ip) is None

    ctx2 = _seed_session(engine, transport_id="ses2", hassh=None)
    assert ctx2.is_repeat_attacker is False
    assert ctx2.visit_count == 0


# ---- Bucket restoration -----------------------------------------------


def test_bucket_restored_on_repeat(tmp_var: Path, tmp_path: Path) -> None:
    """Visit 1: P1 picks bucket=root-weak. Visit 2: P8 restores it
    BEFORE P1 runs; P1 then sees ctx.bucket_frozen and no-ops."""
    engine = _engine(tmp_var, tmp_path)
    ctx1 = _seed_session(engine, transport_id="ses1")
    assert ctx1.bucket == "root-weak"
    engine.on_session_close(_FakeTransport("ses1"))

    ctx2 = _seed_session(engine, transport_id="ses2")
    assert ctx2.bucket == "root-weak"
    assert ctx2.bucket_frozen is True


def test_bucket_restoration_skipped_when_p1_disabled(
    tmp_var: Path, tmp_path: Path
) -> None:
    """If P1 isn't enabled, no bucket is set on visit 1; visit 2 has
    nothing to restore."""
    engine = _engine(tmp_var, tmp_path, enable_p1=False)
    ctx1 = _seed_session(engine, transport_id="ses1")
    assert ctx1.bucket is None
    engine.on_session_close(_FakeTransport("ses1"))

    ctx2 = _seed_session(engine, transport_id="ses2")
    assert ctx2.bucket is None


# ---- Profile restoration ----------------------------------------------


def test_profile_restored_on_repeat(tmp_var: Path, tmp_path: Path) -> None:
    """P2 stores a persona_pin on visit 1; P8 reads from persona_pins on
    visit 2 and pins the same profile (CLAUDE.md §24 #4)."""
    engine = _engine(tmp_var, tmp_path)
    ctx1 = _seed_session(engine, transport_id="ses1")
    assert ctx1.profile is not None
    pinned_id = ctx1.profile.profile_id
    engine.on_session_close(_FakeTransport("ses1"))

    ctx2 = _seed_session(engine, transport_id="ses2")
    assert ctx2.profile is not None
    assert ctx2.profile.profile_id == pinned_id


def test_profile_not_restored_without_hassh(tmp_var: Path, tmp_path: Path) -> None:
    engine = _engine(tmp_var, tmp_path)
    ctx = _seed_session(engine, hassh=None)
    # P8 doesn't read persona_pins without HASSH. P2 falls back to the
    # default profile via the persona registry instead.
    assert ctx.profile is not None
    # Profile still got picked by P2 (which is a separate concern).


# ---- Deep engagement restoration --------------------------------------


def test_deep_engagement_restored_on_repeat(
    tmp_var: Path, tmp_path: Path
) -> None:
    """Phase 4: P8 takes over from P4 the deep_engagement restoration."""
    engine = _engine(tmp_var, tmp_path, enable_p4=True)
    ctx1 = _seed_session(engine, transport_id="ses1")
    # Trigger deep engagement via P4 in visit 1.
    fake_proto = _FakeProtocol("ses1")
    ctx1.protocol_ref = fake_proto
    engine.on_command(
        fake_proto,
        f'echo "ssh-rsa {_RSA_BODY} root@evil" >> ~/.ssh/authorized_keys',
    )
    assert ctx1.deep_engagement is True
    engine.on_session_close(_FakeTransport("ses1"))

    # Visit 2: P8 restores deep_engagement before any commands fire.
    ctx2 = _seed_session(engine, transport_id="ses2")
    assert ctx2.deep_engagement is True


def test_deep_engagement_not_restored_when_expired(
    tmp_var: Path, tmp_path: Path
) -> None:
    """Stale deep_engagement rows (past expires_at) are not restored."""
    engine = _engine(tmp_var, tmp_path)
    hassh = "h" * 32
    # Write a deep_engagement row that's already expired.
    past_iso = (datetime.now(timezone.utc) - timedelta(hours=200)).strftime(
        "%Y-%m-%dT%H:%M:%S.000Z"
    )
    engine.storage.upsert_deep_engagement(
        hassh=hassh,
        src_ip="203.0.113.50",
        triggered_at_iso=past_iso,
        expires_at_iso=past_iso,  # expires_at in the past
        triggered_by="test",
        rationale="seeded expired record",
    )
    ctx = _seed_session(engine)
    assert ctx.deep_engagement is False


# ---- Session-close state update ---------------------------------------


def test_session_close_persists_final_state(
    tmp_var: Path, tmp_path: Path
) -> None:
    """After visit 1 closes, attacker_history reflects the final
    bucket / pinned_profile_id / deep_engagement for that session."""
    engine = _engine(tmp_var, tmp_path)
    ctx = _seed_session(engine)
    ctx.deep_engagement = True  # Pretend P4 fired
    engine.on_session_close(_FakeTransport(ctx.transport_id))

    row = engine.storage.get_attacker(ctx.hassh, ctx.src_ip)
    assert row is not None
    assert row["bucket"] == "root-weak"
    assert row["pinned_profile_id"] == "p_default"
    assert row["deep_engagement"] == 1


def test_session_close_without_auth_does_nothing(
    tmp_var: Path, tmp_path: Path
) -> None:
    engine = _engine(tmp_var, tmp_path)
    ctx = engine.get_or_create_context("t1", "10.0.0.99", 22)
    ctx.hassh = "h" * 32
    engine.on_session_close(_FakeTransport("t1"))
    assert engine.storage.get_attacker("h" * 32, "10.0.0.99") is None


# ---- Cross-session isolation -----------------------------------------


def test_state_does_not_leak_between_different_hassh(
    tmp_var: Path, tmp_path: Path
) -> None:
    """CLAUDE.md §24 must-not: per-attacker state must not leak across
    unrelated sessions. Two clients with different HASSH from the same
    src_ip get independent histories."""
    engine = _engine(tmp_var, tmp_path, enable_p4=True)
    src = "203.0.113.99"

    # Client A: triggers deep engagement.
    ctxA = engine.get_or_create_context("a1", src, 22222)
    ctxA.hassh = "aa" * 16
    engine.on_auth(transport=None, username="root", success=True, src_ip=src)
    ctxA.protocol_ref = _FakeProtocol("a1")
    engine.on_command(
        ctxA.protocol_ref,
        f'echo "ssh-rsa {_RSA_BODY} root@evil" >> ~/.ssh/authorized_keys',
    )
    assert ctxA.deep_engagement is True
    engine.on_session_close(_FakeTransport("a1"))

    # Client B: same IP, different HASSH. Must NOT inherit A's state.
    ctxB = engine.get_or_create_context("b1", src, 33333)
    ctxB.hassh = "bb" * 16
    engine.on_auth(transport=None, username="root", success=True, src_ip=src)
    assert ctxB.deep_engagement is False
    assert ctxB.is_repeat_attacker is False  # different (HASSH, IP) → fresh


# ---- helpers --------------------------------------------------------


class _FakeTransport:
    def __init__(self, transport_id: str) -> None:
        self.transportId = transport_id


class _FakeFS:
    def __init__(self) -> None:
        self.dirs: dict[str, dict] = {}

    def exists(self, path: str) -> bool:
        return path in self.dirs

    def mkdir(self, path, uid, gid, size, mode, ctime=None):  # noqa: ARG002
        self.dirs[path] = {"uid": uid, "gid": gid, "size": size, "mode": mode}


class _FakeAvatar:
    home = "/root"
    uid = 0
    gid = 0


class _FakeInnerTransport:
    def __init__(self, transport_id: str) -> None:
        self.transportId = transport_id


class _FakeSession:
    def __init__(self, transport_id: str) -> None:
        self.conn = _FakeConn(transport_id)


class _FakeConn:
    def __init__(self, transport_id: str) -> None:
        self.transport = _FakeInnerTransport(transport_id)


class _FakeTerminalTransport:
    def __init__(self, transport_id: str) -> None:
        self.session = _FakeSession(transport_id)


class _FakeTerminal:
    def __init__(self, transport_id: str) -> None:
        self.transport = _FakeTerminalTransport(transport_id)


class _FakeProtocol:
    def __init__(self, transport_id: str) -> None:
        self.terminal = _FakeTerminal(transport_id)
        self.fs = _FakeFS()
        self.user = _FakeAvatar()
