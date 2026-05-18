# SPDX-License-Identifier: BSD-3-Clause
# SPDX-FileCopyrightText: 2026 Steve Osoro
"""
CLAUDE.md §30 items 6 and 7 (SQLite schema init, write-failure fallback).
"""

from __future__ import annotations

import sqlite3
from pathlib import Path

from policy_engine.context import PolicyContext
from policy_engine.storage import PolicyStorage, _SCHEMA_VERSION


def test_open_creates_db_and_schema(tmp_var: Path) -> None:
    db = tmp_var / "lib" / "policy_state.sqlite"
    store = PolicyStorage(db)
    try:
        store.open()
        assert db.exists()
        # Schema version matches the module's current version.
        assert store.schema_version() == _SCHEMA_VERSION
        # Required tables are present.
        with sqlite3.connect(str(db)) as conn:
            tables = {
                row[0]
                for row in conn.execute(
                    "SELECT name FROM sqlite_master WHERE type='table'"
                )
            }
        assert "attacker_history" in tables
        assert "schema_meta" in tables
        assert "persona_pins" in tables  # Phase 2
    finally:
        store.close()


def test_open_is_idempotent(tmp_var: Path) -> None:
    db = tmp_var / "lib" / "policy_state.sqlite"
    store = PolicyStorage(db)
    try:
        store.open()
        store.open()  # second call must not error
        assert store.schema_version() == _SCHEMA_VERSION
    finally:
        store.close()


def test_upsert_attacker_visit_increments(tmp_var: Path) -> None:
    db = tmp_var / "lib" / "policy_state.sqlite"
    store = PolicyStorage(db)
    try:
        store.open()
        ctx = PolicyContext(
            transport_id="t1",
            src_ip="198.51.100.7",
            src_port=33333,
            hassh="abcdef01234567890abcdef012345678",
        )
        assert store.upsert_attacker_visit(ctx, "2026-05-13T12:00:00.000Z") is True
        assert store.upsert_attacker_visit(ctx, "2026-05-13T12:30:00.000Z") is True
        row = store.get_attacker(ctx.hassh, ctx.src_ip)
        assert row is not None
        assert row["visit_count"] == 2
        assert row["first_seen"] == "2026-05-13T12:00:00.000Z"
        assert row["last_seen"] == "2026-05-13T12:30:00.000Z"
    finally:
        store.close()


def test_upsert_handles_null_hassh(tmp_var: Path) -> None:
    """CLAUDE.md §11: HASSH may be None. Storage must accept it."""
    db = tmp_var / "lib" / "policy_state.sqlite"
    store = PolicyStorage(db)
    try:
        store.open()
        ctx = PolicyContext(transport_id="t1", src_ip="10.0.0.1", src_port=22)
        assert ctx.hassh is None
        assert store.upsert_attacker_visit(ctx, "2026-05-13T12:00:00.000Z") is True
        row = store.get_attacker(None, "10.0.0.1")
        assert row is not None
        assert row["visit_count"] == 1
    finally:
        store.close()


def test_purge_expired_bounded(tmp_var: Path) -> None:
    db = tmp_var / "lib" / "policy_state.sqlite"
    store = PolicyStorage(db)
    try:
        store.open()
        # Insert two rows: one old, one fresh.
        old_ctx = PolicyContext(
            transport_id="t1", src_ip="10.0.0.1", src_port=22, hassh="aa" * 16
        )
        fresh_ctx = PolicyContext(
            transport_id="t2", src_ip="10.0.0.2", src_port=22, hassh="bb" * 16
        )
        store.upsert_attacker_visit(old_ctx, "2024-01-01T00:00:00.000Z")
        store.upsert_attacker_visit(fresh_ctx, "2026-05-13T00:00:00.000Z")
        deleted = store.purge_expired("2026-01-01T00:00:00.000Z")
        assert deleted == 1
        assert store.get_attacker("aa" * 16, "10.0.0.1") is None
        assert store.get_attacker("bb" * 16, "10.0.0.2") is not None
    finally:
        store.close()


def test_operations_after_close_return_safely(tmp_var: Path) -> None:
    """CLAUDE.md §15.3: storage failure must not raise. Once closed, reads
    return None and writes return False — never an exception."""
    db = tmp_var / "lib" / "policy_state.sqlite"
    store = PolicyStorage(db)
    store.open()
    store.close()

    ctx = PolicyContext(transport_id="t", src_ip="1.1.1.1", src_port=22)
    # All public methods must return safe defaults.
    assert store.schema_version() is None
    assert store.get_attacker(None, "1.1.1.1") is None
    assert store.upsert_attacker_visit(ctx, "2026-05-13T00:00:00.000Z") is False
    assert store.purge_expired("2026-05-13T00:00:00.000Z") == -1


def test_open_creates_parent_directory(tmp_path: Path) -> None:
    db = tmp_path / "nested" / "dirs" / "policy_state.sqlite"
    assert not db.parent.exists()
    store = PolicyStorage(db)
    try:
        store.open()
        assert db.parent.is_dir()
        assert db.exists()
    finally:
        store.close()
