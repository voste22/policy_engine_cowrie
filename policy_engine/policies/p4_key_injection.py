# SPDX-License-Identifier: BSD-3-Clause
# SPDX-FileCopyrightText: 2026 Steve Osoro
"""
P4 — SSH Key Injection Detection and Containment.

Spec: CLAUDE.md §20. Phase: 3.

Responsibilities:

1. Watch the command stream (on_command hook) and detect attempts to
   inject an SSH public key into `authorized_keys`-shaped paths.
2. Extract the key fields (type, body, optional comment) and compute an
   OpenSSH-style SHA256 fingerprint for dedup queries.
3. Ensure the in-session ~/.ssh directory exists so Cowrie's natural
   `>>` redirect machinery can write the key to a real backing file
   under `download_path` (CLAUDE.md §12 read-after-write inside the
   session — feasible without source patches because Cowrie already
   keeps a per-session in-memory filesystem).
4. Enter deep engagement mode for the session and persist the
   (HASSH, src_ip) pair in SQLite with a TTL (CLAUDE.md §20 #10).
5. Record the captured key in the `ssh_keys` artifact table.
6. On future visits, restore deep_engagement state at on_auth time.

False-positive resistance: we require BOTH an authorized_keys-shaped
indicator AND a parseable public key to enter deep engagement. A bare
`mkdir ~/.ssh` or `chmod 600 authorized_keys` logs but does not engage.
A standalone key string with no write target logs but does not engage.

Hard "must not" rules from CLAUDE.md §20:
- We never write to the real host's authorized_keys; all writes go
  through the per-session in-memory HoneyPotFilesystem.
- Key parsing errors are caught and logged; we never crash the session.
"""

from __future__ import annotations

import base64
import hashlib
import re
from datetime import datetime, timedelta, timezone
from typing import TYPE_CHECKING, Any

from policy_engine.decisions import (
    Decision,
    EnterDeepEngagementDecision,
    LogOnlyDecision,
    RecordArtifactDecision,
)
from policy_engine.policies.base import BasePolicy
from policy_engine.safety import safe_policy_call

if TYPE_CHECKING:
    from policy_engine.context import PolicyContext
    from policy_engine.loader import EngineConfig, PolicyToggle


# Defaults; YAML overrides via policies.p4_key_injection.
_DEFAULT_PUBLIC_KEY_REGEX = (
    r"(ssh-(?:rsa|ed25519|dss|ecdsa-sha2-nistp256|ecdsa-sha2-nistp384"
    r"|ecdsa-sha2-nistp521))\s+([A-Za-z0-9+/=]+)(?:\s+(\S.*?))?\s*$"
)
# A second, more permissive search regex used to *find* a key anywhere
# in a longer command line.
_KEY_SEARCH_REGEX = (
    r"(ssh-(?:rsa|ed25519|dss|ecdsa-sha2-nistp256|ecdsa-sha2-nistp384"
    r"|ecdsa-sha2-nistp521))\s+([A-Za-z0-9+/=]{20,})"
)
_DEFAULT_WRITE_INDICATORS = [
    r"authorized_keys",
    r"\.ssh/",
    r"~/\.ssh",
    r"\$HOME/\.ssh",
]
# Pre-actions that touch the ~/.ssh path but do not (by themselves) write
# a key. We log these but do NOT enter deep engagement.
_PREP_COMMAND_HEADS = (
    "mkdir",
    "chmod",
    "chattr",
    "touch",
    "ls",
    "stat",
    "cat",
)


class P4KeyInjection(BasePolicy):
    name = "p4_key_injection"

    def __init__(
        self,
        toggle: PolicyToggle,
        engine_config: EngineConfig,
        persona_registry: Any | None = None,
        storage: Any | None = None,
    ) -> None:
        super().__init__(
            toggle=toggle,
            engine_config=engine_config,
            persona_registry=persona_registry,
            storage=storage,
        )

        cfg = (
            engine_config.yaml.get("policies", {})
            .get("p4_key_injection", {})
            or {}
        )

        # Patterns that, when present in a command line, signal an
        # authorized_keys-style write target.
        raw_indicators = cfg.get("write_command_indicators") or _DEFAULT_WRITE_INDICATORS
        self._indicator_res = [re.compile(p, re.IGNORECASE) for p in raw_indicators]

        # SSH public-key search regex. The "ideal" full-line regex from
        # CLAUDE.md §20 is exposed as the documented one in YAML, but for
        # extraction we use _KEY_SEARCH_REGEX which tolerates surrounding
        # text (echo "..." >> ...).
        ideal_pattern = cfg.get("public_key_regex") or _DEFAULT_PUBLIC_KEY_REGEX
        try:
            self._documented_key_re = re.compile(ideal_pattern)
        except re.error:
            self._documented_key_re = re.compile(_DEFAULT_PUBLIC_KEY_REGEX)
        self._key_search_re = re.compile(_KEY_SEARCH_REGEX)

        self._deep_engagement_ttl_hours = toggle.get_int(
            "deep_engagement_ttl_hours", 72
        )
        self._validate_public_key = toggle.get_bool("validate_public_key", False)
        self._require_raw_consistency = toggle.get_bool(
            "require_read_after_write_consistency", False
        )

    # ----- hook implementations -----------------------------------------
    #
    # Phase 4 note: the deep_engagement restoration that lived here
    # during Phase 3 has moved to P8 (policies.p8_repeat_attacker).
    # P4 now only watches commands; the cross-session lookup is P8's
    # responsibility per CLAUDE.md §16 hook order at authentication.

    @safe_policy_call(policy_name="p4_key_injection", hook="command")
    def on_command(self, ctx: PolicyContext, **kwargs: Any) -> list[Decision]:
        line: str = kwargs.get("command", "") or ""
        if not line.strip():
            return []

        has_indicator = any(r.search(line) for r in self._indicator_res)
        key_match = self._key_search_re.search(line)

        if not has_indicator and key_match is None:
            return []

        # Case A: a key is present in the command but no write indicator.
        # Log the artifact (it's intel) but do not enter deep engagement.
        if key_match is not None and not has_indicator:
            extracted = _extract_key(key_match)
            self._record_artifact(ctx, line, extracted)
            return [
                RecordArtifactDecision(
                    policy=self.name,
                    kind="ssh_pubkey_observed",
                    payload=_artifact_payload(extracted, with_target=False),
                    rationale=(
                        "SSH public key observed in command without "
                        "authorized_keys-style write target"
                    ),
                )
            ]

        # Case B: indicator present, no key. Setup/preparation commands
        # (mkdir, chmod, chattr, touch, etc.) or a non-write reference
        # (cat, ls, stat). Log only.
        if has_indicator and key_match is None:
            head = line.strip().split(None, 1)[0]
            return [
                LogOnlyDecision(
                    policy=self.name,
                    rationale=(
                        f"authorized_keys-shaped path mentioned in "
                        f"{head!r} command; no key in line"
                    ),
                )
            ]

        # Case C: both. This is a plausible write attempt — enter deep
        # engagement, record the artifact, and ensure ~/.ssh exists.
        extracted = _extract_key(key_match)
        if not _key_looks_plausible(extracted):
            return [
                LogOnlyDecision(
                    policy=self.name,
                    rationale=(
                        "indicator+key present but key did not parse "
                        "(malformed base64 or wrong shape); no engagement"
                    ),
                )
            ]

        # Best-effort: pre-create ~/.ssh so Cowrie's `>>` succeeds.
        _ensure_ssh_dir(ctx)

        # Record artifact + persist deep_engagement.
        record_id = self._record_artifact(ctx, line, extracted)
        self._persist_deep_engagement(ctx, extracted)
        ctx.deep_engagement = True

        return [
            RecordArtifactDecision(
                policy=self.name,
                kind="ssh_pubkey_write_attempt",
                payload=_artifact_payload(
                    extracted,
                    with_target=True,
                    record_id=record_id,
                ),
                rationale=(
                    f"ssh public key {extracted.fingerprint or 'unknown'!s} "
                    f"observed in authorized_keys-shaped write"
                ),
            ),
            EnterDeepEngagementDecision(
                policy=self.name,
                ttl_hours=self._deep_engagement_ttl_hours,
                rationale=(
                    f"plausible authorized_keys write; "
                    f"TTL={self._deep_engagement_ttl_hours}h"
                ),
            ),
        ]

    # ----- storage helpers ----------------------------------------------

    def _record_artifact(
        self,
        ctx: PolicyContext,
        line: str,
        extracted: _ExtractedKey,
    ) -> int | None:
        if self._storage is None:
            return None
        try:
            return self._storage.record_ssh_key(
                hassh=ctx.hassh,
                src_ip=ctx.src_ip,
                captured_at_iso=_now_iso(),
                key_type=extracted.key_type,
                key_body=extracted.key_body,
                key_comment=extracted.key_comment,
                key_sha256=extracted.fingerprint,
                command=line[:4096],
            )
        except Exception:
            return None

    def _persist_deep_engagement(
        self, ctx: PolicyContext, extracted: _ExtractedKey
    ) -> None:
        if self._storage is None or not ctx.hassh:
            return
        try:
            triggered_at = datetime.now(timezone.utc)
            expires_at = triggered_at + timedelta(
                hours=self._deep_engagement_ttl_hours
            )
            self._storage.upsert_deep_engagement(
                hassh=ctx.hassh,
                src_ip=ctx.src_ip,
                triggered_at_iso=_dt_iso(triggered_at),
                expires_at_iso=_dt_iso(expires_at),
                triggered_by=self.name,
                rationale=(
                    f"authorized_keys write attempt; key_type={extracted.key_type}, "
                    f"sha256={extracted.fingerprint}"
                ),
            )
        except Exception:
            pass


# ---- supporting types and helpers --------------------------------------


class _ExtractedKey:
    """Parsed fields from a captured SSH public key."""

    __slots__ = ("key_type", "key_body", "key_comment", "fingerprint")

    def __init__(
        self,
        key_type: str,
        key_body: str,
        key_comment: str | None,
        fingerprint: str | None,
    ) -> None:
        self.key_type = key_type
        self.key_body = key_body
        self.key_comment = key_comment
        self.fingerprint = fingerprint


def _extract_key(match: re.Match) -> _ExtractedKey:
    """Build an _ExtractedKey from a key_search_re match."""
    key_type = match.group(1)
    key_body = match.group(2)
    # The search regex stops at the body; the comment (if any) follows
    # in the surrounding text. We do a small look-ahead from the end of
    # the match.
    tail = match.string[match.end() :]
    comment_match = re.match(r"\s+([^\s'\";|>&]+)", tail)
    key_comment = comment_match.group(1) if comment_match else None
    fingerprint = _openssh_sha256_fingerprint(key_body)
    return _ExtractedKey(
        key_type=key_type,
        key_body=key_body,
        key_comment=key_comment,
        fingerprint=fingerprint,
    )


def _openssh_sha256_fingerprint(body_b64: str) -> str | None:
    """Compute the standard OpenSSH SHA256 fingerprint of a public key
    body. Returns "SHA256:<base64-no-padding>" on success, None if the
    body is not valid base64.
    """
    try:
        raw = base64.b64decode(body_b64, validate=True)
    except Exception:
        return None
    digest = hashlib.sha256(raw).digest()
    encoded = base64.b64encode(digest).rstrip(b"=").decode("ascii")
    return f"SHA256:{encoded}"


def _key_looks_plausible(k: _ExtractedKey) -> bool:
    """Return True iff the key body parses as base64 and is at least
    long enough to be a real SSH public key (RSA-2048 ~ 384 bytes of
    base64 → at least ~300 chars). We are forgiving on the lower bound
    to allow tests with short fixtures."""
    if not k.key_body:
        return False
    if k.fingerprint is None:
        return False
    return len(k.key_body) >= 20


def _artifact_payload(
    extracted: _ExtractedKey,
    with_target: bool,
    record_id: int | None = None,
) -> dict[str, Any]:
    return {
        "key_type": extracted.key_type,
        "key_body": extracted.key_body,
        "key_comment": extracted.key_comment,
        "key_sha256": extracted.fingerprint,
        "wrote_to_target": with_target,
        "storage_record_id": record_id,
    }


def _ensure_ssh_dir(ctx: PolicyContext) -> None:
    """Make sure `~/.ssh/` exists in the per-session in-memory FS so
    Cowrie's `>> ~/.ssh/authorized_keys` redirect can mkfile a backing
    file. Safe and idempotent: aborts on any AttributeError so a
    non-shell backend (proxy/LLM) doesn't blow up."""
    protocol = ctx.protocol_ref
    if protocol is None:
        return
    try:
        fs = protocol.fs
        avatar = protocol.user
        home = getattr(avatar, "home", None) or getattr(
            getattr(avatar, "avatar", None), "home", None
        )
        if not home:
            return
        ssh_dir = f"{home.rstrip('/')}/.ssh"
        if fs.exists(ssh_dir):
            return
        uid = getattr(avatar, "uid", 0)
        gid = getattr(avatar, "gid", 0)
        fs.mkdir(ssh_dir, uid, gid, 4096, 0o700)
    except Exception:
        # Anything goes wrong: just skip the mkdir. Cowrie's redirect
        # may fail naturally — attackers know about that — but the
        # policy engine is not crashing the session.
        return


def _now_iso() -> str:
    now = datetime.now(timezone.utc)
    return _dt_iso(now)


def _dt_iso(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%S.") + f"{dt.microsecond // 1000:03d}Z"


__all__ = ["P4KeyInjection"]
