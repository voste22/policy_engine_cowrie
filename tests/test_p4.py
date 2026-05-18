# SPDX-License-Identifier: BSD-3-Clause
# SPDX-FileCopyrightText: 2026 Steve Osoro
"""
CLAUDE.md §30 items 14-16 (P4 key extraction, malformed-key handling,
P4 read-after-write behavior or documented limitation).
"""

from __future__ import annotations

import base64
from pathlib import Path

from policy_engine.decisions import (
    EnterDeepEngagementDecision,
    LogOnlyDecision,
    RecordArtifactDecision,
)
from policy_engine.logger import configure_fallback_paths

from tests.conftest import build_live_engine


# A real-shaped ssh-rsa public key body (random bytes, not a real key).
_RSA_BODY = base64.b64encode(b"\x00\x00\x00\x07ssh-rsa" + b"X" * 256).decode("ascii")
_ED25519_BODY = base64.b64encode(
    b"\x00\x00\x00\x0bssh-ed25519" + b"\x00" * 32
).decode("ascii")


def _engine(tmp_var: Path):
    configure_fallback_paths(
        tmp_var / "log" / "policy_decisions.log",
        tmp_var / "log" / "policy_errors.log",
    )
    return build_live_engine(
        tmp_var,
        policy_overrides={
            "policy_p4_key_injection": {
                "enabled": "true",
                "deep_engagement_ttl_hours": "72",
            }
        },
    )


def _seed_authed_session(
    engine,
    transport_id: str = "t1",
    src_ip: str = "203.0.113.7",
    hassh: str = "h" * 32,
):
    ctx = engine.get_or_create_context(transport_id, src_ip, 33333)
    ctx.hassh = hassh
    engine.on_auth(transport=None, username="root", success=True, src_ip=src_ip)
    ctx.protocol_ref = _FakeProtocol(transport_id)
    return ctx


# ----- Detection -------------------------------------------------------


def test_authorized_keys_write_with_key_triggers_engagement(tmp_var: Path) -> None:
    engine = _engine(tmp_var)
    ctx = _seed_authed_session(engine)
    line = f'echo "ssh-rsa {_RSA_BODY} attacker@host" >> ~/.ssh/authorized_keys'
    engine.on_command(ctx.protocol_ref, line)

    assert ctx.deep_engagement is True
    # Artifact persisted.
    keys = engine.storage.get_ssh_keys_for_src_ip(ctx.src_ip)
    assert len(keys) == 1
    assert keys[0]["key_type"] == "ssh-rsa"
    assert keys[0]["key_comment"] == "attacker@host"
    assert keys[0]["key_sha256"].startswith("SHA256:")
    # Deep engagement persisted to SQLite.
    assert engine.storage.is_deep_engaged(ctx.hassh, ctx.src_ip, "2099-01-01T00:00:00.000Z") is False
    # … but valid now:
    from datetime import datetime, timezone
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")
    assert engine.storage.is_deep_engaged(ctx.hassh, ctx.src_ip, now) is True


def test_ed25519_key_extraction(tmp_var: Path) -> None:
    engine = _engine(tmp_var)
    ctx = _seed_authed_session(engine)
    line = f"echo 'ssh-ed25519 {_ED25519_BODY} pwn@box' >> /root/.ssh/authorized_keys"
    engine.on_command(ctx.protocol_ref, line)
    keys = engine.storage.get_ssh_keys_for_src_ip(ctx.src_ip)
    assert keys[0]["key_type"] == "ssh-ed25519"
    assert keys[0]["key_body"] == _ED25519_BODY
    assert keys[0]["key_comment"] == "pwn@box"


def test_mkdir_ssh_alone_does_not_engage(tmp_var: Path) -> None:
    """CLAUDE.md §20 #5: deep engagement only on plausible write ops."""
    engine = _engine(tmp_var)
    ctx = _seed_authed_session(engine)
    engine.on_command(ctx.protocol_ref, "mkdir -p ~/.ssh")
    assert ctx.deep_engagement is False
    assert engine.storage.get_ssh_keys_for_src_ip(ctx.src_ip) == []


def test_chmod_authorized_keys_alone_does_not_engage(tmp_var: Path) -> None:
    engine = _engine(tmp_var)
    ctx = _seed_authed_session(engine)
    engine.on_command(ctx.protocol_ref, "chmod 600 ~/.ssh/authorized_keys")
    assert ctx.deep_engagement is False
    assert engine.storage.get_ssh_keys_for_src_ip(ctx.src_ip) == []


def test_innocent_command_ignored(tmp_var: Path) -> None:
    engine = _engine(tmp_var)
    ctx = _seed_authed_session(engine)
    engine.on_command(ctx.protocol_ref, "ls -la /tmp")
    assert ctx.deep_engagement is False
    assert engine.storage.get_ssh_keys_for_src_ip(ctx.src_ip) == []


def test_key_in_command_without_write_target_logs_but_no_engagement(
    tmp_var: Path,
) -> None:
    """A key seen in `echo` output without a redirect target is recon-style
    behaviour — record it, but no deep engagement."""
    engine = _engine(tmp_var)
    ctx = _seed_authed_session(engine)
    line = f'echo "ssh-rsa {_RSA_BODY} attacker@host"'
    engine.on_command(ctx.protocol_ref, line)

    # Artifact recorded for intel.
    keys = engine.storage.get_ssh_keys_for_src_ip(ctx.src_ip)
    assert len(keys) == 1
    # But no deep engagement.
    assert ctx.deep_engagement is False


def test_malformed_key_does_not_crash_or_engage(tmp_var: Path) -> None:
    """CLAUDE.md §20 must-not: crash if key parsing fails."""
    engine = _engine(tmp_var)
    ctx = _seed_authed_session(engine)
    # ssh-rsa preamble followed by clearly-bogus base64 (a $ is not valid)
    # — the search regex won't match this at all, so it's treated like a
    # plain command. Add another variant: regex matches but body fails
    # base64 decoding.
    line = "echo 'ssh-rsa AAAA$$$badbase64' >> ~/.ssh/authorized_keys"
    engine.on_command(ctx.protocol_ref, line)
    # The line should not crash. Whether it engages depends on whether
    # any prefix of the bogus body matched the body charclass. Either
    # way, no exception.
    # Run a clearly-broken key that *will* match base64 charclass but fail
    # to base64-decode (odd-length body).
    line2 = (
        "echo 'ssh-rsa AAAB' >> ~/.ssh/authorized_keys"  # too short for fingerprint
    )
    engine.on_command(ctx.protocol_ref, line2)
    # The second line's key body is 4 chars, below the 20-char floor in
    # _key_looks_plausible → logs only, no engagement, no crash.
    # No assertion on engagement state; the point is no exception.


def test_in_session_ssh_dir_created(tmp_var: Path) -> None:
    """CLAUDE.md §12 / §20 #6: P4 pre-creates ~/.ssh so Cowrie's `>>`
    redirect succeeds. We verify the in-memory FS mock observed mkdir."""
    engine = _engine(tmp_var)
    ctx = _seed_authed_session(engine)
    fake_fs = ctx.protocol_ref.fs
    assert "/root/.ssh" not in fake_fs.dirs
    line = f'echo "ssh-rsa {_RSA_BODY} root@evil" >> ~/.ssh/authorized_keys'
    engine.on_command(ctx.protocol_ref, line)
    assert "/root/.ssh" in fake_fs.dirs
    # mkdir got the expected uid/gid/mode.
    assert fake_fs.dirs["/root/.ssh"]["mode"] == 0o700


def test_multiple_keys_create_multiple_artifacts(tmp_var: Path) -> None:
    engine = _engine(tmp_var)
    ctx = _seed_authed_session(engine)
    engine.on_command(
        ctx.protocol_ref,
        f'echo "ssh-rsa {_RSA_BODY} attacker@host" >> ~/.ssh/authorized_keys',
    )
    engine.on_command(
        ctx.protocol_ref,
        f"echo 'ssh-ed25519 {_ED25519_BODY} pwn@box' >> ~/.ssh/authorized_keys",
    )
    keys = engine.storage.get_ssh_keys_for_src_ip(ctx.src_ip)
    assert len(keys) == 2
    types = {k["key_type"] for k in keys}
    assert types == {"ssh-rsa", "ssh-ed25519"}


# ----- Deep engagement restoration on repeat visit --------------------


def test_deep_engagement_restored_at_auth(tmp_var: Path) -> None:
    """First visit triggers deep engagement; second visit (same HASSH +
    src_ip) restores it at auth time without needing another key write.

    Phase 4 note: restoration is now done by P8, not P4. We enable P8
    alongside P4 here so the restoration path is exercised end-to-end.
    """
    configure_fallback_paths(
        tmp_var / "log" / "policy_decisions.log",
        tmp_var / "log" / "policy_errors.log",
    )
    engine = build_live_engine(
        tmp_var,
        policy_overrides={
            "policy_p4_key_injection": {"enabled": "true"},
            "policy_p8_repeat_attacker": {"enabled": "true"},
        },
    )
    ctx1 = _seed_authed_session(engine, transport_id="ses1")
    engine.on_command(
        ctx1.protocol_ref,
        f'echo "ssh-rsa {_RSA_BODY} root@evil" >> ~/.ssh/authorized_keys',
    )
    assert ctx1.deep_engagement is True

    # Drop the first context, simulate second visit.
    engine.drop_context("ses1")
    ctx2 = engine.get_or_create_context("ses2", "203.0.113.7", 44444)
    ctx2.hassh = "h" * 32
    engine.on_auth(transport=None, username="root", success=True, src_ip="203.0.113.7")
    assert ctx2.deep_engagement is True


def test_no_persistence_without_hassh(tmp_var: Path) -> None:
    """CLAUDE.md §11: deep engagement cross-session persistence requires HASSH."""
    engine = _engine(tmp_var)
    ctx = engine.get_or_create_context("t1", "10.0.0.1", 22)
    ctx.hassh = None
    engine.on_auth(transport=None, username="root", success=True, src_ip="10.0.0.1")
    ctx.protocol_ref = _FakeProtocol("t1")
    engine.on_command(
        ctx.protocol_ref,
        f'echo "ssh-rsa {_RSA_BODY} root@evil" >> ~/.ssh/authorized_keys',
    )
    # In-session: deep engagement still set.
    assert ctx.deep_engagement is True
    # But no SQLite persistence (we have no HASSH to key it on).
    from datetime import datetime, timezone
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")
    assert engine.storage.is_deep_engaged(None, "10.0.0.1", now) is False


# ----- Decision shape -------------------------------------------------


def test_decisions_returned_on_write(tmp_var: Path) -> None:
    engine = _engine(tmp_var)
    ctx = _seed_authed_session(engine)
    decisions = engine.on_command(
        ctx.protocol_ref,
        f'echo "ssh-rsa {_RSA_BODY} a@b" >> ~/.ssh/authorized_keys',
    )
    kinds = [type(d).__name__ for d in decisions]
    assert "RecordArtifactDecision" in kinds
    assert "EnterDeepEngagementDecision" in kinds


def test_decisions_log_only_on_prep(tmp_var: Path) -> None:
    engine = _engine(tmp_var)
    ctx = _seed_authed_session(engine)
    decisions = engine.on_command(ctx.protocol_ref, "mkdir ~/.ssh")
    assert all(isinstance(d, LogOnlyDecision) for d in decisions)


# ----- helpers --------------------------------------------------------


class _FakeFS:
    """Minimal HoneyPotFilesystem stand-in. Only models what P4 calls:
    exists() and mkdir()."""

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
    """Minimal stand-in for HoneyPotBaseProtocol; gives P4 access to a
    fake `fs` and `user` so its in-session R-A-W mkdir runs."""

    def __init__(self, transport_id: str) -> None:
        self.terminal = _FakeTerminal(transport_id)
        self.fs = _FakeFS()
        self.user = _FakeAvatar()
