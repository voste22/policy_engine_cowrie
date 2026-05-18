# SPDX-License-Identifier: BSD-3-Clause
# SPDX-FileCopyrightText: 2026 Steve Osoro
"""
Reactor-safe SQLite store for policy state.

Twisted is single-threaded by default. Cowrie runs every command, every
auth check, and every direct-tcpip request on the reactor thread.
Blocking SQL inside that thread degrades all sessions. Rules
(CLAUDE.md §10):

- WAL mode, synchronous=NORMAL.
- A single connection owned by the engine; check_same_thread=False so
  the connection can be reused without per-thread overhead. Writes from
  off-reactor work serialize through SQLite's own locking.
- Only bounded primary-key reads and small upserts on the critical path.
- Larger work (purge of expired rows) is deferred via reactor.callLater.
- Every public method wraps SQL in try/except; on failure we log_error
  and return None or the supplied default.

Phase 1 ships only the schema needed for the engine itself; per-policy
tables are added in later phases. The `attacker_history` table from
CLAUDE.md §24 is created here because P8 will use it.
"""

from __future__ import annotations

import sqlite3
import threading
from pathlib import Path
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from policy_engine.context import PolicyContext


# SQL DDL. Each statement is idempotent (CREATE IF NOT EXISTS).
_DDL = [
    """
    CREATE TABLE IF NOT EXISTS schema_meta (
        key TEXT PRIMARY KEY,
        value TEXT NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS attacker_history (
        hassh TEXT,
        src_ip TEXT NOT NULL,
        first_seen TEXT NOT NULL,
        last_seen TEXT NOT NULL,
        visit_count INTEGER NOT NULL DEFAULT 1,
        bucket TEXT,
        deep_engagement INTEGER NOT NULL DEFAULT 0,
        pinned_profile_id TEXT,
        notes TEXT,
        PRIMARY KEY (hassh, src_ip)
    )
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_attacker_history_last_seen
        ON attacker_history(last_seen)
    """,
    # Phase 2 — persona_pins table. P2 uses this to pin the same profile
    # for a repeat (HASSH, src_ip) when HASSH is available
    # (CLAUDE.md §18 #7). When HASSH is null we fall back to session-local
    # assignment (CLAUDE.md §18 #8); rows with null HASSH are not stored
    # here.
    """
    CREATE TABLE IF NOT EXISTS persona_pins (
        hassh TEXT NOT NULL,
        src_ip TEXT NOT NULL,
        profile_id TEXT NOT NULL,
        bucket TEXT,
        first_seen TEXT NOT NULL,
        last_seen TEXT NOT NULL,
        PRIMARY KEY (hassh, src_ip)
    )
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_persona_pins_last_seen
        ON persona_pins(last_seen)
    """,
    # Phase 3 — deep_engagement table. P4 (and later P5/P7) flag a
    # (HASSH, src_ip) pair for deep engagement when an interesting
    # write attempt is observed. The row expires at `expires_at`; on
    # connect/auth, the engine restores ctx.deep_engagement=True only
    # if `now < expires_at`. CLAUDE.md §20 #10 default TTL is 72 h.
    """
    CREATE TABLE IF NOT EXISTS deep_engagement (
        hassh TEXT NOT NULL,
        src_ip TEXT NOT NULL,
        triggered_at TEXT NOT NULL,
        expires_at TEXT NOT NULL,
        triggered_by TEXT,
        rationale TEXT,
        PRIMARY KEY (hassh, src_ip)
    )
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_deep_engagement_expires_at
        ON deep_engagement(expires_at)
    """,
    # Phase 3 — ssh_keys artifact table. Each captured public key gets a
    # row keyed by autoincrement id. `key_sha256` is the standard
    # OpenSSH "SHA256:" fingerprint (base64 of sha256(raw_key_bytes))
    # without padding; used for dedup queries.
    """
    CREATE TABLE IF NOT EXISTS ssh_keys (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        hassh TEXT,
        src_ip TEXT NOT NULL,
        captured_at TEXT NOT NULL,
        key_type TEXT NOT NULL,
        key_body TEXT NOT NULL,
        key_comment TEXT,
        key_sha256 TEXT,
        command TEXT
    )
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_ssh_keys_key_sha256
        ON ssh_keys(key_sha256)
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_ssh_keys_src_ip
        ON ssh_keys(src_ip)
    """,
    # Phase 6 — malware_captures table. One row per Cowrie native
    # download attempt (wget / curl / sftp / scp / tftp via Cowrie's
    # Artifact + cowrie.session.file_download event pipeline). `shasum`
    # is Cowrie's own SHA256; we never recompute it. `outfile` is the
    # sha256-named file under [honeypot] download_path. `ti_submission_status`
    # encodes the decision made by P5's loader-validated knobs at the
    # time of capture (disabled / pending / submitted / rate_limited);
    # the actual TI worker is out of process per CLAUDE.md §5 #12.
    """
    CREATE TABLE IF NOT EXISTS malware_captures (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        hassh TEXT,
        src_ip TEXT NOT NULL,
        captured_at TEXT NOT NULL,
        url TEXT,
        outfile TEXT,
        shasum TEXT,
        size INTEGER,
        capture_method TEXT,
        command TEXT,
        status TEXT,
        error_message TEXT,
        ti_submission_status TEXT
    )
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_malware_captures_shasum
        ON malware_captures(shasum)
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_malware_captures_src_ip
        ON malware_captures(src_ip)
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_malware_captures_captured_at
        ON malware_captures(captured_at)
    """,
    # Phase 7 — tunnel_requests IOC table. One row per distinct
    # (destination_ip, destination_port) tuple that an attacker has
    # tried to direct-tcpip to. Matches the JSON IOC shape in
    # CLAUDE.md §22 ("IOC Export"). Per-attempt attribution stays in
    # the policy decision log (src_ip, hassh, etc.); this table is
    # the deduped destination view suitable for sharing as threat intel.
    """
    CREATE TABLE IF NOT EXISTS tunnel_requests (
        destination_ip TEXT NOT NULL,
        destination_port INTEGER NOT NULL,
        first_seen TEXT NOT NULL,
        last_seen TEXT NOT NULL,
        request_count INTEGER NOT NULL DEFAULT 1,
        PRIMARY KEY (destination_ip, destination_port)
    )
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_tunnel_requests_last_seen
        ON tunnel_requests(last_seen)
    """,
]

# Current schema version. Bumped when DDL changes.
_SCHEMA_VERSION = "5"


class PolicyStorage:
    """SQLite wrapper. Threadsafe enough for one Twisted reactor + an
    occasional callInThread for batch operations."""

    def __init__(self, sqlite_path: str | Path) -> None:
        self._path = Path(sqlite_path)
        self._lock = threading.Lock()
        self._conn: sqlite3.Connection | None = None

    @property
    def path(self) -> Path:
        return self._path

    def open(self) -> None:
        """Open the connection and initialise the schema. Idempotent.

        Raises sqlite3.Error on irrecoverable failure (only at startup;
        the engine bootstrap should catch and disable persistence-
        dependent policies).
        """
        if self._conn is not None:
            return
        self._path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(
            str(self._path),
            check_same_thread=False,
            isolation_level=None,  # autocommit; we manage transactions explicitly
            timeout=5.0,
        )
        # Improve concurrent reader performance and survive interrupted writes.
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA synchronous=NORMAL")
        conn.execute("PRAGMA foreign_keys=ON")
        conn.row_factory = sqlite3.Row
        self._conn = conn
        self._init_schema()

    def close(self) -> None:
        with self._lock:
            if self._conn is not None:
                try:
                    self._conn.close()
                finally:
                    self._conn = None

    def _init_schema(self) -> None:
        assert self._conn is not None
        with self._lock, self._conn:
            for stmt in _DDL:
                self._conn.execute(stmt)
            self._conn.execute(
                "INSERT OR REPLACE INTO schema_meta(key, value) VALUES('schema_version', ?)",
                (_SCHEMA_VERSION,),
            )

    # -------- Phase 1 minimal API --------

    def schema_version(self) -> str | None:
        """Return the recorded schema version, or None on error."""
        return self._fetchone_value(
            "SELECT value FROM schema_meta WHERE key = 'schema_version'"
        )

    def get_attacker(
        self,
        hassh: str | None,
        src_ip: str,
    ) -> dict[str, Any] | None:
        """Look up attacker history row. Phase 1: read-only stub for tests.
        Phase 4 (P8) uses this on connection accept."""
        if self._conn is None:
            return None
        try:
            with self._lock:
                cur = self._conn.execute(
                    """
                    SELECT * FROM attacker_history
                    WHERE hassh IS ? AND src_ip = ?
                    """,
                    (hassh, src_ip),
                )
                row = cur.fetchone()
        except sqlite3.Error as exc:
            self._safe_log_error("get_attacker", exc)
            return None
        return dict(row) if row else None

    def upsert_attacker_visit(
        self,
        ctx: PolicyContext,
        timestamp_iso: str,
    ) -> bool:
        """Backwards-compat shim: insert-or-increment + write all known
        fields in one call. Phase 4+ prefers register_visit/
        update_attacker_state because they don't double-count when called
        from both on_auth and on_session_close."""
        return self.register_visit(ctx, timestamp_iso) is not None and (
            self.update_attacker_state(ctx, timestamp_iso) is True
        )

    def register_visit(
        self,
        ctx: PolicyContext,
        timestamp_iso: str,
    ) -> int | None:
        """Insert a new attacker_history row or increment an existing
        row's visit_count and last_seen. Returns the new visit_count, or
        None on error.

        Does NOT write bucket / pinned_profile_id / deep_engagement —
        those land on the row via update_attacker_state once P1/P2/P4
        have made their decisions.
        """
        if self._conn is None:
            return None
        try:
            with self._lock, self._conn:
                self._conn.execute(
                    """
                    INSERT INTO attacker_history
                        (hassh, src_ip, first_seen, last_seen, visit_count)
                    VALUES (?, ?, ?, ?, 1)
                    ON CONFLICT(hassh, src_ip) DO UPDATE SET
                        last_seen = excluded.last_seen,
                        visit_count = attacker_history.visit_count + 1
                    """,
                    (ctx.hassh, ctx.src_ip, timestamp_iso, timestamp_iso),
                )
                cur = self._conn.execute(
                    """
                    SELECT visit_count FROM attacker_history
                    WHERE hassh IS ? AND src_ip = ?
                    """,
                    (ctx.hassh, ctx.src_ip),
                )
                row = cur.fetchone()
        except sqlite3.Error as exc:
            self._safe_log_error("register_visit", exc)
            return None
        return int(row["visit_count"]) if row is not None else None

    def update_attacker_state(
        self,
        ctx: PolicyContext,
        timestamp_iso: str,
    ) -> bool:
        """Update bucket / pinned_profile_id / deep_engagement on an
        existing attacker_history row, plus last_seen. Does NOT insert
        a row if none exists (use register_visit first) and does NOT
        change visit_count.
        """
        if self._conn is None:
            return False
        try:
            with self._lock, self._conn:
                self._conn.execute(
                    """
                    UPDATE attacker_history SET
                        last_seen = ?,
                        bucket = COALESCE(?, bucket),
                        deep_engagement = MAX(deep_engagement, ?),
                        pinned_profile_id = COALESCE(?, pinned_profile_id)
                    WHERE hassh IS ? AND src_ip = ?
                    """,
                    (
                        timestamp_iso,
                        ctx.bucket,
                        1 if ctx.deep_engagement else 0,
                        ctx.profile.profile_id if ctx.profile else None,
                        ctx.hassh,
                        ctx.src_ip,
                    ),
                )
        except sqlite3.Error as exc:
            self._safe_log_error("update_attacker_state", exc)
            return False
        return True

    # -------- Phase 2 persona pinning --------

    def get_persona_pin(
        self,
        hassh: str,
        src_ip: str,
    ) -> str | None:
        """Return the pinned profile_id for (hassh, src_ip), or None.

        HASSH must be provided; CLAUDE.md §11 forbids inventing a key
        substitute. Sessions without HASSH use session-local pinning
        only.
        """
        if not hassh:
            return None
        return self._fetchone_value(
            "SELECT profile_id FROM persona_pins WHERE hassh = ? AND src_ip = ?",
            (hassh, src_ip),
        )

    def upsert_persona_pin(
        self,
        hassh: str,
        src_ip: str,
        profile_id: str,
        bucket: str | None,
        timestamp_iso: str,
    ) -> bool:
        """Record the (hassh, src_ip) → profile_id pin. Last-seen is
        updated on every call; profile_id and bucket are only set on
        first insert (CLAUDE.md §18 #6 "stop reclassification")."""
        if self._conn is None:
            return False
        if not hassh:
            return False
        try:
            with self._lock, self._conn:
                self._conn.execute(
                    """
                    INSERT INTO persona_pins
                        (hassh, src_ip, profile_id, bucket, first_seen, last_seen)
                    VALUES (?, ?, ?, ?, ?, ?)
                    ON CONFLICT(hassh, src_ip) DO UPDATE SET
                        last_seen = excluded.last_seen
                    """,
                    (
                        hassh,
                        src_ip,
                        profile_id,
                        bucket,
                        timestamp_iso,
                        timestamp_iso,
                    ),
                )
        except sqlite3.Error as exc:
            self._safe_log_error("upsert_persona_pin", exc)
            return False
        return True

    # -------- Phase 3 deep engagement + ssh_keys --------

    def is_deep_engaged(
        self,
        hassh: str | None,
        src_ip: str,
        now_iso: str,
    ) -> bool:
        """Return True iff (hassh, src_ip) has a non-expired deep_engagement
        row. A NULL hassh never matches; deep engagement persistence
        across visits requires HASSH per CLAUDE.md §11."""
        if not hassh:
            return False
        if self._conn is None:
            return False
        try:
            with self._lock:
                cur = self._conn.execute(
                    """
                    SELECT 1 FROM deep_engagement
                    WHERE hassh = ? AND src_ip = ? AND expires_at > ?
                    LIMIT 1
                    """,
                    (hassh, src_ip, now_iso),
                )
                return cur.fetchone() is not None
        except sqlite3.Error as exc:
            self._safe_log_error("is_deep_engaged", exc)
            return False

    def upsert_deep_engagement(
        self,
        hassh: str | None,
        src_ip: str,
        triggered_at_iso: str,
        expires_at_iso: str,
        triggered_by: str,
        rationale: str,
    ) -> bool:
        """Insert or refresh a deep_engagement record.

        Rows with no HASSH are not stored (CLAUDE.md §11): persistent
        deep engagement requires the HASSH-keyed identity.
        """
        if not hassh:
            return False
        if self._conn is None:
            return False
        try:
            with self._lock, self._conn:
                self._conn.execute(
                    """
                    INSERT INTO deep_engagement
                        (hassh, src_ip, triggered_at, expires_at,
                         triggered_by, rationale)
                    VALUES (?, ?, ?, ?, ?, ?)
                    ON CONFLICT(hassh, src_ip) DO UPDATE SET
                        triggered_at = excluded.triggered_at,
                        expires_at  = excluded.expires_at,
                        triggered_by = excluded.triggered_by,
                        rationale    = excluded.rationale
                    """,
                    (
                        hassh,
                        src_ip,
                        triggered_at_iso,
                        expires_at_iso,
                        triggered_by,
                        rationale,
                    ),
                )
        except sqlite3.Error as exc:
            self._safe_log_error("upsert_deep_engagement", exc)
            return False
        return True

    def record_ssh_key(
        self,
        hassh: str | None,
        src_ip: str,
        captured_at_iso: str,
        key_type: str,
        key_body: str,
        key_comment: str | None,
        key_sha256: str | None,
        command: str | None,
    ) -> int | None:
        """Insert a captured SSH public key artifact. Returns the
        rowid on success, None on error or when storage is closed."""
        if self._conn is None:
            return None
        try:
            with self._lock, self._conn:
                cur = self._conn.execute(
                    """
                    INSERT INTO ssh_keys
                        (hassh, src_ip, captured_at, key_type, key_body,
                         key_comment, key_sha256, command)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        hassh,
                        src_ip,
                        captured_at_iso,
                        key_type,
                        key_body,
                        key_comment,
                        key_sha256,
                        command,
                    ),
                )
                return cur.lastrowid
        except sqlite3.Error as exc:
            self._safe_log_error("record_ssh_key", exc)
            return None

    def record_malware_capture(
        self,
        *,
        hassh: str | None,
        src_ip: str,
        captured_at_iso: str,
        url: str | None,
        outfile: str | None,
        shasum: str | None,
        size: int | None,
        capture_method: str,
        command: str | None,
        status: str,
        error_message: str | None,
        ti_submission_status: str,
    ) -> int | None:
        """Insert one malware_captures row. Returns rowid on success,
        None on error or when storage is closed.

        Cowrie's Artifact has already written the bytes byte-exact and
        computed `shasum`; we do NOT recompute or re-handle the file.
        """
        if self._conn is None:
            return None
        try:
            with self._lock, self._conn:
                cur = self._conn.execute(
                    """
                    INSERT INTO malware_captures
                        (hassh, src_ip, captured_at, url, outfile, shasum,
                         size, capture_method, command, status,
                         error_message, ti_submission_status)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        hassh,
                        src_ip,
                        captured_at_iso,
                        url,
                        outfile,
                        shasum,
                        size,
                        capture_method,
                        command,
                        status,
                        error_message,
                        ti_submission_status,
                    ),
                )
                return cur.lastrowid
        except sqlite3.Error as exc:
            self._safe_log_error("record_malware_capture", exc)
            return None

    def upsert_tunnel_request(
        self,
        destination_ip: str,
        destination_port: int,
        timestamp_iso: str,
    ) -> int | None:
        """Insert or increment a tunnel_requests row. Returns the new
        request_count, or None on error.

        Atomic upsert: a fresh destination starts at request_count=1;
        a recurring one bumps the count and refreshes last_seen.
        first_seen is preserved by COALESCE.
        """
        if self._conn is None:
            return None
        try:
            with self._lock, self._conn:
                self._conn.execute(
                    """
                    INSERT INTO tunnel_requests
                        (destination_ip, destination_port, first_seen,
                         last_seen, request_count)
                    VALUES (?, ?, ?, ?, 1)
                    ON CONFLICT(destination_ip, destination_port) DO UPDATE SET
                        last_seen = excluded.last_seen,
                        request_count = tunnel_requests.request_count + 1
                    """,
                    (destination_ip, destination_port, timestamp_iso, timestamp_iso),
                )
                cur = self._conn.execute(
                    """
                    SELECT request_count FROM tunnel_requests
                    WHERE destination_ip = ? AND destination_port = ?
                    """,
                    (destination_ip, destination_port),
                )
                row = cur.fetchone()
        except sqlite3.Error as exc:
            self._safe_log_error("upsert_tunnel_request", exc)
            return None
        return int(row["request_count"]) if row else None

    def get_tunnel_request(
        self, destination_ip: str, destination_port: int
    ) -> dict[str, Any] | None:
        """Look up a single IOC row."""
        if self._conn is None:
            return None
        try:
            with self._lock:
                cur = self._conn.execute(
                    """
                    SELECT destination_ip, destination_port, first_seen,
                           last_seen, request_count
                    FROM tunnel_requests
                    WHERE destination_ip = ? AND destination_port = ?
                    """,
                    (destination_ip, destination_port),
                )
                row = cur.fetchone()
        except sqlite3.Error as exc:
            self._safe_log_error("get_tunnel_request", exc)
            return None
        return dict(row) if row else None

    def list_tunnel_requests(
        self, limit: int = 1000
    ) -> list[dict[str, Any]]:
        """List IOC rows in CLAUDE.md §22 export shape, most-recent first."""
        if self._conn is None:
            return []
        try:
            with self._lock:
                cur = self._conn.execute(
                    """
                    SELECT destination_ip, destination_port, first_seen,
                           last_seen, request_count
                    FROM tunnel_requests
                    ORDER BY last_seen DESC
                    LIMIT ?
                    """,
                    (limit,),
                )
                return [dict(row) for row in cur.fetchall()]
        except sqlite3.Error as exc:
            self._safe_log_error("list_tunnel_requests", exc)
            return []

    def get_malware_captures_for_src_ip(
        self, src_ip: str, limit: int = 50
    ) -> list[dict[str, Any]]:
        """Diagnostic helper. Returns recent captures for one IP."""
        if self._conn is None:
            return []
        try:
            with self._lock:
                cur = self._conn.execute(
                    """
                    SELECT id, hassh, captured_at, url, outfile, shasum,
                           size, capture_method, command, status,
                           error_message, ti_submission_status
                    FROM malware_captures
                    WHERE src_ip = ?
                    ORDER BY id DESC
                    LIMIT ?
                    """,
                    (src_ip, limit),
                )
                return [dict(row) for row in cur.fetchall()]
        except sqlite3.Error as exc:
            self._safe_log_error("get_malware_captures_for_src_ip", exc)
            return []

    def count_recent_ti_submissions(self, since_iso: str) -> int:
        """How many captures already submitted to a TI service since
        `since_iso`. P5 uses this for the daily rate-limit check."""
        if self._conn is None:
            return 0
        try:
            with self._lock:
                cur = self._conn.execute(
                    """
                    SELECT COUNT(*) FROM malware_captures
                    WHERE captured_at >= ?
                      AND ti_submission_status IN ('submitted', 'pending')
                    """,
                    (since_iso,),
                )
                row = cur.fetchone()
        except sqlite3.Error as exc:
            self._safe_log_error("count_recent_ti_submissions", exc)
            return 0
        return int(row[0]) if row else 0

    def get_ssh_keys_for_src_ip(
        self, src_ip: str, limit: int = 50
    ) -> list[dict[str, Any]]:
        """Diagnostic helper. Returns recent captured keys for one IP."""
        if self._conn is None:
            return []
        try:
            with self._lock:
                cur = self._conn.execute(
                    """
                    SELECT id, hassh, captured_at, key_type, key_body,
                           key_comment, key_sha256, command
                    FROM ssh_keys
                    WHERE src_ip = ?
                    ORDER BY id DESC
                    LIMIT ?
                    """,
                    (src_ip, limit),
                )
                return [dict(row) for row in cur.fetchall()]
        except sqlite3.Error as exc:
            self._safe_log_error("get_ssh_keys_for_src_ip", exc)
            return []

    def purge_expired(self, cutoff_iso: str) -> int:
        """Delete rows whose last_seen is older than `cutoff_iso` from
        attacker_history, persona_pins, and ssh_keys; plus deep_engagement
        rows whose expires_at is older than `cutoff_iso`.

        Bounded to 1000 rows per table per call; the engine schedules
        repeats via reactor.callLater to keep individual transactions
        short. Returns the total number of rows deleted across tables;
        -1 on error.
        """
        if self._conn is None:
            return -1
        total = 0
        try:
            with self._lock, self._conn:
                cur = self._conn.execute(
                    """
                    DELETE FROM attacker_history
                    WHERE rowid IN (
                        SELECT rowid FROM attacker_history
                        WHERE last_seen < ?
                        LIMIT 1000
                    )
                    """,
                    (cutoff_iso,),
                )
                total += cur.rowcount
                cur = self._conn.execute(
                    """
                    DELETE FROM persona_pins
                    WHERE rowid IN (
                        SELECT rowid FROM persona_pins
                        WHERE last_seen < ?
                        LIMIT 1000
                    )
                    """,
                    (cutoff_iso,),
                )
                total += cur.rowcount
                # deep_engagement uses its own expiry field, not last_seen.
                cur = self._conn.execute(
                    """
                    DELETE FROM deep_engagement
                    WHERE rowid IN (
                        SELECT rowid FROM deep_engagement
                        WHERE expires_at < ?
                        LIMIT 1000
                    )
                    """,
                    (cutoff_iso,),
                )
                total += cur.rowcount
                # ssh_keys uses captured_at; we treat cutoff_iso as the
                # retention horizon.
                cur = self._conn.execute(
                    """
                    DELETE FROM ssh_keys
                    WHERE rowid IN (
                        SELECT rowid FROM ssh_keys
                        WHERE captured_at < ?
                        LIMIT 1000
                    )
                    """,
                    (cutoff_iso,),
                )
                total += cur.rowcount
                # malware_captures rows also age out on captured_at; the
                # actual binary on disk is keyed by sha256 and lives under
                # Cowrie's download_path — retention there is the
                # operator's concern (CLAUDE.md §6).
                cur = self._conn.execute(
                    """
                    DELETE FROM malware_captures
                    WHERE rowid IN (
                        SELECT rowid FROM malware_captures
                        WHERE captured_at < ?
                        LIMIT 1000
                    )
                    """,
                    (cutoff_iso,),
                )
                total += cur.rowcount
                # tunnel_requests rows age out on last_seen.
                cur = self._conn.execute(
                    """
                    DELETE FROM tunnel_requests
                    WHERE rowid IN (
                        SELECT rowid FROM tunnel_requests
                        WHERE last_seen < ?
                        LIMIT 1000
                    )
                    """,
                    (cutoff_iso,),
                )
                total += cur.rowcount
        except sqlite3.Error as exc:
            self._safe_log_error("purge_expired", exc)
            return -1
        return total

    # -------- internals --------

    def _fetchone_value(self, sql: str, params: tuple[Any, ...] = ()) -> Any | None:
        if self._conn is None:
            return None
        try:
            with self._lock:
                cur = self._conn.execute(sql, params)
                row = cur.fetchone()
        except sqlite3.Error as exc:
            self._safe_log_error("_fetchone_value", exc)
            return None
        if row is None:
            return None
        # row is sqlite3.Row; index 0 is the first column.
        return row[0]

    def _safe_log_error(self, op: str, exc: BaseException) -> None:
        """Storage errors go to the policy_errors log without breaking the
        caller. Storage callers always have a graceful fallback."""
        try:
            from policy_engine.logger import log_error

            log_error(None, "storage", op, exc, fallback="no_storage")
        except Exception:
            # Last-resort: storage error + logger error = give up silently.
            pass


__all__ = ["PolicyStorage"]
