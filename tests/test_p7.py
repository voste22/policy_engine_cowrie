# SPDX-License-Identifier: BSD-3-Clause
# SPDX-FileCopyrightText: 2026 Steve Osoro
"""
CLAUDE.md §30 items 22 (P7 score computation) and 23 (P7 threshold
crossing). Plus heuristic labelling, decoy-stub warning, persona
coherence (P7 never overrides ctx.profile).
"""

from __future__ import annotations

import textwrap
from pathlib import Path

from policy_engine.decisions import (
    LogOnlyDecision,
    UpdateDepthScoreDecision,
)
from policy_engine.logger import configure_fallback_paths

from tests.conftest import build_live_engine


def _yaml_for_p7(tmp_path: Path) -> Path:
    p = tmp_path / "policy_engine.yaml"
    p.write_text(
        textwrap.dedent(
            """\
            policies:
              p7_depth_scoring:
                keywords:
                  - "miner"
                  - "\\\\.local/share/TelegramDesktop"
                  - "locate"
            """
        ),
        encoding="utf-8",
    )
    return p


def _engine(
    tmp_var: Path,
    tmp_path: Path,
    *,
    threshold: float = 10.0,
    keyword_bonus: int = 10,
    decoy_exposure: bool = False,
):
    configure_fallback_paths(
        tmp_var / "log" / "policy_decisions.log",
        tmp_var / "log" / "policy_errors.log",
    )
    overrides = {
        "policy_p7_depth_scoring": {
            "enabled": "true",
            "threshold": str(threshold),
            "keyword_bonus": str(keyword_bonus),
            "decoy_exposure_enabled": str(decoy_exposure).lower(),
        }
    }
    return build_live_engine(
        tmp_var, policy_overrides=overrides, yaml_path=_yaml_for_p7(tmp_path)
    )


def _seed_session(engine, transport_id: str = "t1", src_ip: str = "203.0.113.50"):
    ctx = engine.get_or_create_context(transport_id, src_ip, 33333)
    ctx.hassh = "h" * 32
    engine.on_auth(transport=None, username="root", success=True, src_ip=src_ip)
    return ctx


def _proto(transport_id: str):
    """Minimal protocol exposing the engine's `_ctx_from_protocol`
    walk path."""
    inner = type("T", (), {"transportId": transport_id})
    conn = type("C", (), {"transport": inner})
    sess = type("S", (), {"conn": conn})
    tt = type("TT", (), {"session": sess})
    term = type("Term", (), {"transport": tt})
    return type("P", (), {"terminal": term})()


def _decisions(engine, ctx, line: str) -> list:
    proto = _proto(ctx.transport_id)
    return engine.on_command(proto, line)


# ---- Score computation ------------------------------------------------


def test_score_first_command(tmp_var: Path, tmp_path: Path) -> None:
    """Single command, no keywords: 1 + 1.5*1 + 0 = 2.5"""
    engine = _engine(tmp_var, tmp_path, threshold=100)
    ctx = _seed_session(engine)
    decisions = _decisions(engine, ctx, "ls -la")
    updates = [d for d in decisions if isinstance(d, UpdateDepthScoreDecision)]
    assert len(updates) == 1
    # ctx.depth_score = previous_total + delta = 0 + 2.5
    assert abs(ctx.depth_score - 2.5) < 1e-6


def test_score_three_distinct_commands(tmp_var: Path, tmp_path: Path) -> None:
    """3 commands, 3 unique heads, no keywords: 3 + 1.5*3 + 0 = 7.5"""
    engine = _engine(tmp_var, tmp_path, threshold=100)
    ctx = _seed_session(engine)
    _decisions(engine, ctx, "ls")
    _decisions(engine, ctx, "pwd")
    _decisions(engine, ctx, "whoami")
    assert abs(ctx.depth_score - 7.5) < 1e-6


def test_score_repeat_command_inflates_count_not_unique(
    tmp_var: Path, tmp_path: Path
) -> None:
    """Same command N times: command_count grows, unique stays at 1.

    3 x `ls` → 3 + 1.5*1 + 0 = 4.5
    """
    engine = _engine(tmp_var, tmp_path, threshold=100)
    ctx = _seed_session(engine)
    for _ in range(3):
        _decisions(engine, ctx, "ls")
    assert abs(ctx.depth_score - 4.5) < 1e-6


def test_keyword_bonus_binary(tmp_var: Path, tmp_path: Path) -> None:
    """A single keyword match grants the bonus (10 by default).

    Command: `locate cred`
      cmd_count=1, unique=1, keyword_bonus=10
      score = 1 + 1.5 + 10 = 12.5
    """
    engine = _engine(tmp_var, tmp_path, threshold=100, keyword_bonus=10)
    ctx = _seed_session(engine)
    _decisions(engine, ctx, "locate cred")
    assert abs(ctx.depth_score - 12.5) < 1e-6
    assert "locate" in ctx.keywords_matched


def test_keyword_bonus_is_binary_not_per_match(
    tmp_var: Path, tmp_path: Path
) -> None:
    """Two keyword matches in the same command still give a single +10
    bonus per CLAUDE.md §23 spec (binary)."""
    engine = _engine(tmp_var, tmp_path, threshold=100, keyword_bonus=10)
    ctx = _seed_session(engine)
    _decisions(engine, ctx, "locate miner")
    # 1 command, 1 unique head, bonus=10 (binary): 1 + 1.5 + 10 = 12.5
    assert abs(ctx.depth_score - 12.5) < 1e-6


def test_path_in_head_stripped(tmp_var: Path, tmp_path: Path) -> None:
    """`/usr/bin/find` and `find` count as the same head word so unique
    count does not double on path variation."""
    engine = _engine(tmp_var, tmp_path, threshold=100)
    ctx = _seed_session(engine)
    _decisions(engine, ctx, "find / -type f")
    _decisions(engine, ctx, "/usr/bin/find / -name '*.key'")
    # 2 commands, 1 unique head: 2 + 1.5 + 0 = 3.5
    assert abs(ctx.depth_score - 3.5) < 1e-6


# ---- Threshold crossing -----------------------------------------------


def test_threshold_crossing_emitted_once(tmp_var: Path, tmp_path: Path) -> None:
    """The crossing decision (a LogOnly with 'depth threshold crossed')
    fires exactly once per session."""
    engine = _engine(tmp_var, tmp_path, threshold=4)
    ctx = _seed_session(engine)
    # Two unique commands gets us to score = 2 + 3 + 0 = 5 ≥ 4.
    _decisions(engine, ctx, "ls")
    decisions = _decisions(engine, ctx, "pwd")
    crossing_logs = [
        d
        for d in decisions
        if isinstance(d, LogOnlyDecision)
        and "threshold crossed" in d.rationale
    ]
    assert len(crossing_logs) == 1

    # Subsequent commands keep raising the score but do not re-fire the
    # crossing decision.
    decisions = _decisions(engine, ctx, "whoami")
    crossing_logs = [
        d
        for d in decisions
        if isinstance(d, LogOnlyDecision)
        and "threshold crossed" in d.rationale
    ]
    assert crossing_logs == []


def test_update_decision_flags_crossing_only_at_the_event(
    tmp_var: Path, tmp_path: Path
) -> None:
    """The UpdateDepthScoreDecision's threshold_crossed boolean is True
    exactly on the command that crossed the threshold."""
    engine = _engine(tmp_var, tmp_path, threshold=4)
    ctx = _seed_session(engine)
    d1 = _decisions(engine, ctx, "ls")
    d2 = _decisions(engine, ctx, "pwd")  # crosses
    d3 = _decisions(engine, ctx, "whoami")

    def crossed_flag(decisions):
        for d in decisions:
            if isinstance(d, UpdateDepthScoreDecision):
                return d.threshold_crossed
        return None

    assert crossed_flag(d1) is False
    assert crossed_flag(d2) is True
    assert crossed_flag(d3) is False


# ---- Heuristic labelling ---------------------------------------------


def test_every_rationale_labels_as_heuristic(tmp_var: Path, tmp_path: Path) -> None:
    """CLAUDE.md §23 #5 + must-not: never claim validated detection."""
    engine = _engine(tmp_var, tmp_path, threshold=3)
    ctx = _seed_session(engine)
    decisions = _decisions(engine, ctx, "ls")
    for d in decisions:
        if isinstance(d, UpdateDepthScoreDecision):
            assert "heuristic" in d.rationale.lower()

    decisions = _decisions(engine, ctx, "pwd")  # crosses
    crossing = next(
        d
        for d in decisions
        if isinstance(d, LogOnlyDecision)
        and "threshold crossed" in d.rationale
    )
    assert "heuristic" in crossing.rationale.lower()


# ---- Decoy exposure stub ---------------------------------------------


def test_decoy_exposure_off_emits_no_decoy_warning(
    tmp_var: Path, tmp_path: Path
) -> None:
    engine = _engine(tmp_var, tmp_path, threshold=3, decoy_exposure=False)
    ctx = _seed_session(engine)
    _decisions(engine, ctx, "ls")
    decisions = _decisions(engine, ctx, "pwd")
    warnings = [
        d
        for d in decisions
        if isinstance(d, LogOnlyDecision)
        and "decoy_exposure_enabled=true" in d.rationale
    ]
    assert warnings == []


def test_decoy_exposure_on_emits_stub_warning_once(
    tmp_var: Path, tmp_path: Path
) -> None:
    """When opted in, P7 logs a one-time note that decoy exposure is
    deferred per CLAUDE.md §23 #2-#3. No FS state is mutated."""
    engine = _engine(tmp_var, tmp_path, threshold=3, decoy_exposure=True)
    ctx = _seed_session(engine)
    _decisions(engine, ctx, "ls")
    decisions = _decisions(engine, ctx, "pwd")  # crosses
    warnings = [
        d
        for d in decisions
        if isinstance(d, LogOnlyDecision)
        and "decoy_exposure_enabled=true" in d.rationale
    ]
    assert len(warnings) == 1
    # Further commands do not re-warn.
    decisions = _decisions(engine, ctx, "whoami")
    warnings = [
        d
        for d in decisions
        if isinstance(d, LogOnlyDecision)
        and "decoy_exposure_enabled=true" in d.rationale
    ]
    assert warnings == []


# ---- Persona coherence (CLAUDE.md §23 RouterOS warning) ---------------


def test_p7_never_overrides_persona(tmp_var: Path, tmp_path: Path) -> None:
    """P7 must not change ctx.profile. Tested by setting a profile via
    P1/P2 in another flow; if P7 ran and changed it, this test fails."""
    engine = _engine(tmp_var, tmp_path, threshold=2)
    ctx = _seed_session(engine)
    # Pretend a P1/P2 outcome set the profile.
    from policy_engine.persona import HostProfile

    fake = HostProfile(
        profile_id="ubuntu-22",
        hostname="web-prod-01",
        kernel_name="Linux",
        kernel_version="5.15",
        kernel_build="#1",
        arch="linux-x64-lsb",
        machine="x86_64",
        cpu_model="Xeon",
        cpu_cores=4,
        mem_total_kb=4000000,
        distro_id="ubuntu",
        distro_version="22.04",
    )
    ctx.profile = fake
    _decisions(engine, ctx, "ls")
    _decisions(engine, ctx, "uptime")
    _decisions(engine, ctx, "locate cred")  # threshold crosses here
    assert ctx.profile is fake  # P7 did not reassign


# ---- Keyword tracking on context ---------------------------------------


def test_ctx_keywords_matched_reflects_session(
    tmp_var: Path, tmp_path: Path
) -> None:
    """ctx.keywords_matched is kept in sync with the unique keywords
    seen this session."""
    engine = _engine(tmp_var, tmp_path, threshold=100)
    ctx = _seed_session(engine)
    _decisions(engine, ctx, "echo hello")
    assert ctx.keywords_matched == []
    _decisions(engine, ctx, "locate cred")
    assert ctx.keywords_matched == ["locate"]
    _decisions(engine, ctx, "find /home -name *miner*")
    assert sorted(ctx.keywords_matched) == ["locate", "miner"]


# ---- Empty / whitespace commands --------------------------------------


def test_empty_command_ignored(tmp_var: Path, tmp_path: Path) -> None:
    engine = _engine(tmp_var, tmp_path, threshold=100)
    ctx = _seed_session(engine)
    _decisions(engine, ctx, "   ")
    assert ctx.depth_score == 0.0
