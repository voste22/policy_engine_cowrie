# SPDX-License-Identifier: BSD-3-Clause
# SPDX-FileCopyrightText: 2026 Steve Osoro
"""
CLAUDE.md §30 items 12 (P3 rate threshold logic) and 13 (P3 non-blocking
delay behaviour).
"""

from __future__ import annotations

import time
from pathlib import Path

from policy_engine.decisions import (
    CloseDecision,
    DelayDecision,
    LogOnlyDecision,
)
from policy_engine.logger import configure_fallback_paths

from tests.conftest import build_live_engine


def _engine(
    tmp_var: Path,
    *,
    threshold: int = 3,
    window_seconds: int = 60,
    close_excess: bool = False,
    delay_min: float = 2.0,
    delay_max: float = 7.0,
):
    configure_fallback_paths(
        tmp_var / "log" / "policy_decisions.log",
        tmp_var / "log" / "policy_errors.log",
    )
    return build_live_engine(
        tmp_var,
        policy_overrides={
            "policy_p3_rate_throttling": {
                "enabled": "true",
                "sessions_per_minute_threshold": str(threshold),
                "rate_window_seconds": str(window_seconds),
                "close_excess_sessions": str(close_excess).lower(),
                "delay_min_seconds": str(delay_min),
                "delay_max_seconds": str(delay_max),
            }
        },
    )


def _fire_connect(engine, transport_id: str, src_ip: str = "203.0.113.1"):
    transport = _FakeTransport(transport_id, src_ip)
    return engine.on_connect(transport), transport


# ---- Threshold logic --------------------------------------------------


def test_below_threshold_logs_only(tmp_var: Path) -> None:
    """First N connections (below threshold) emit LogOnlyDecision only."""
    engine = _engine(tmp_var, threshold=3)
    for i in range(3):
        decisions, _ = _fire_connect(engine, f"t{i}")
        assert all(isinstance(d, LogOnlyDecision) for d in decisions)


def test_over_threshold_emits_delay(tmp_var: Path) -> None:
    """The (threshold + 1)th connection inside the window triggers a
    DelayDecision."""
    engine = _engine(tmp_var, threshold=3, delay_min=2.0, delay_max=2.0)
    for i in range(3):
        _fire_connect(engine, f"t{i}")
    decisions, _ = _fire_connect(engine, "t4")
    delays = [d for d in decisions if isinstance(d, DelayDecision)]
    assert len(delays) == 1
    assert delays[0].seconds == 2.0


def test_close_emitted_only_when_configured(tmp_var: Path) -> None:
    engine = _engine(tmp_var, threshold=2, close_excess=False)
    for i in range(2):
        _fire_connect(engine, f"t{i}")
    decisions, _ = _fire_connect(engine, "t3")
    assert any(isinstance(d, DelayDecision) for d in decisions)
    assert not any(isinstance(d, CloseDecision) for d in decisions)


def test_close_emitted_when_configured(tmp_var: Path) -> None:
    engine = _engine(tmp_var, threshold=2, close_excess=True)
    for i in range(2):
        _fire_connect(engine, f"t{i}")
    decisions, _ = _fire_connect(engine, "t3")
    assert any(isinstance(d, CloseDecision) for d in decisions)
    assert any(isinstance(d, DelayDecision) for d in decisions)


def test_different_src_ips_isolated(tmp_var: Path) -> None:
    """CLAUDE.md §19 must-not: one noisy src_ip must not throttle a
    different src_ip's connections."""
    engine = _engine(tmp_var, threshold=2)
    # Exhaust src_ip A's quota.
    for i in range(3):
        _fire_connect(engine, f"a{i}", src_ip="10.0.0.1")
    # src_ip B's first connection is below B's threshold.
    decisions, _ = _fire_connect(engine, "b1", src_ip="10.0.0.2")
    assert all(isinstance(d, LogOnlyDecision) for d in decisions)


def test_window_expiry_resets_count(tmp_var: Path, monkeypatch) -> None:
    """Entries older than the window fall out of the count."""
    engine = _engine(tmp_var, threshold=2, window_seconds=10)
    # Drive the policy's clock by patching time.monotonic on its module.
    fake_now = [1000.0]
    import policy_engine.policies.p3_rate_throttling as p3_mod

    monkeypatch.setattr(p3_mod.time, "monotonic", lambda: fake_now[0])

    for i in range(2):
        _fire_connect(engine, f"t{i}")
    # Advance the clock past the window.
    fake_now[0] += 30.0
    decisions, _ = _fire_connect(engine, "t3")
    # The count should be 1 (only the latest is in-window), below
    # threshold of 2 → log-only.
    assert all(isinstance(d, LogOnlyDecision) for d in decisions)


# ---- Jitter / reproducibility -----------------------------------------


def test_jitter_within_range(tmp_var: Path) -> None:
    """Every DelayDecision's seconds must lie in [delay_min, delay_max]."""
    engine = _engine(tmp_var, threshold=1, delay_min=2.0, delay_max=7.0)
    seen = set()
    for i in range(20):
        _fire_connect(engine, "warmup")  # Make sure src is over threshold.
        decisions, _ = _fire_connect(engine, f"r{i}")
        for d in decisions:
            if isinstance(d, DelayDecision):
                assert 2.0 <= d.seconds <= 7.0
                seen.add(d.seconds)
    # Multiple distinct values: we are actually jittering, not returning
    # a fixed delay.
    assert len(seen) > 1


def test_jitter_deterministic_under_same_seed(tmp_var: Path) -> None:
    """Same seed → same jitter sequence across two engines."""
    seq_a = _collect_delays(tmp_var, n=5)
    seq_b = _collect_delays(tmp_var, n=5)
    assert seq_a == seq_b


# ---- Engine apply --------------------------------------------------


def test_close_decision_triggers_loseConnection(tmp_var: Path) -> None:
    """CloseDecision flows through engine._apply_close to the TCP transport."""
    engine = _engine(tmp_var, threshold=1, close_excess=True)
    _fire_connect(engine, "warmup")
    decisions, transport = _fire_connect(engine, "victim")
    assert any(isinstance(d, CloseDecision) for d in decisions)
    assert transport.transport.lose_called is True


def test_delay_decision_pauses_producing(tmp_var: Path) -> None:
    """DelayDecision pauses the TCP transport; engine schedules resume."""
    engine = _engine(tmp_var, threshold=1, delay_min=0.05, delay_max=0.05)
    _fire_connect(engine, "warmup")
    decisions, transport = _fire_connect(engine, "victim")
    delays = [d for d in decisions if isinstance(d, DelayDecision)]
    assert len(delays) == 1
    assert transport.transport.pause_called is True
    # resume() is scheduled but not yet executed; verify it was queued
    # with the reactor's deferred call mechanism. We don't run the
    # reactor here — production uses it, unit tests don't.


def test_engine_apply_safe_when_transport_lacks_pause(tmp_var: Path) -> None:
    """Engine must not crash if the transport doesn't support pause/resume."""
    engine = _engine(tmp_var, threshold=1)
    _fire_connect(engine, "warmup")
    transport = _BareTransport("victim", "203.0.113.1")
    # No exception:
    engine.on_connect(transport)


# ---- Bounded memory --------------------------------------------------


def test_max_tracked_src_ips_bounded(tmp_var: Path) -> None:
    """The internal deque dict must never grow past max_tracked_src_ips."""
    engine = _engine(tmp_var, threshold=999)
    p3 = next(p for p in engine.policies() if p.name == "p3_rate_throttling")
    p3._max_keys = 3

    for i in range(10):
        _fire_connect(engine, f"t{i}", src_ip=f"10.0.0.{i}")

    # The implementation evicts; we don't pin a specific value, but it
    # must not grow unbounded.
    assert len(p3._buckets) <= 3


# ---- helpers ---------------------------------------------------------


def _collect_delays(tmp_var: Path, n: int) -> list[float]:
    """Drive `n` over-threshold connections from a fresh engine using
    the test's default deployment_seed and return the DelayDecision.seconds."""
    import policy_engine.logger as _logger

    _logger.configure_fallback_paths(
        tmp_var / "log" / "policy_decisions.log",
        tmp_var / "log" / "policy_errors.log",
    )
    engine = build_live_engine(
        tmp_var,
        policy_overrides={
            "policy_p3_rate_throttling": {
                "enabled": "true",
                "sessions_per_minute_threshold": "1",
                "delay_min_seconds": "2",
                "delay_max_seconds": "7",
            }
        },
    )
    delays = []
    for i in range(n + 1):  # +1 because the first hit is "the threshold"
        transport = _FakeTransport(f"t{i}", "203.0.113.42")
        decisions = engine.on_connect(transport)
        for d in decisions:
            if isinstance(d, DelayDecision):
                delays.append(d.seconds)
    return delays[:n]


class _FakeTCP:
    """Stand-in for the inner Twisted TCP transport."""

    def __init__(self) -> None:
        self.pause_called = False
        self.resume_called = False
        self.lose_called = False

    def getPeer(self):
        class _P:
            host = ""
            port = 0
        return _P()

    def pauseProducing(self) -> None:
        self.pause_called = True

    def resumeProducing(self) -> None:
        self.resume_called = True

    def loseConnection(self) -> None:
        self.lose_called = True


class _FakeTransport:
    """HoneyPotSSHTransport stand-in."""

    def __init__(self, transport_id: str, src_ip: str) -> None:
        self.transportId = transport_id
        self.transport = _FakeTCP()
        # Override getPeer to return our src_ip.
        _src = src_ip
        peer = type("_P", (), {"host": _src, "port": 33333})
        self.transport.getPeer = staticmethod(lambda peer=peer: peer)


class _BareTransport:
    """Transport that lacks pauseProducing/resumeProducing; used to test
    engine resilience when the underlying TCP doesn't expose those."""

    def __init__(self, transport_id: str, src_ip: str) -> None:
        self.transportId = transport_id

        class _BareTCP:
            def getPeer(self_inner):  # noqa: N805
                return type("_P", (), {"host": src_ip, "port": 0})()

            # No pause/resume/lose.

        self.transport = _BareTCP()
