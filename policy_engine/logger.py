# SPDX-License-Identifier: BSD-3-Clause
# SPDX-FileCopyrightText: 2026 Steve Osoro
"""
Decision and error logging for the policy engine.

Implementation choice: every entry is emitted as a Twisted log event with
eventid `cowrie.policy.decision` or `cowrie.policy.error`. The two output
plugins under cowrie_plugins/cowrie/output/ subscribe to these and write
JSONL files. This means:

- the policy engine never owns file handles for these logs,
- external SIEMs registered as Cowrie output plugins see policy events
  automatically,
- when the policy_engine package is loaded but Twisted is not available
  (e.g., during unit tests that don't import twisted), we fall back to
  appending JSONL directly to a configured path.

Schemas: CLAUDE.md §15.1 (decision), §15.2 (error).
"""

from __future__ import annotations

import datetime
import json
import os
from pathlib import Path
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from policy_engine.context import PolicyContext
    from policy_engine.decisions import Decision

# Lazy-imported twisted log; None if we are running outside a reactor
# (unit tests, scripts). _twisted_log is set on first call.
_twisted_log: Any | None = None
_twisted_log_attempted: bool = False


def _get_twisted_log() -> Any | None:
    global _twisted_log, _twisted_log_attempted
    if _twisted_log_attempted:
        return _twisted_log
    _twisted_log_attempted = True
    try:
        from twisted.python import log as twisted_log  # type: ignore

        _twisted_log = twisted_log
    except Exception:
        _twisted_log = None
    return _twisted_log


# Module-level configurable fallback paths. The engine sets these from
# loader output at bootstrap; tests can set them directly.
_decision_fallback_path: Path | None = None
_error_fallback_path: Path | None = None


def configure_fallback_paths(
    decision_path: str | os.PathLike[str] | None,
    error_path: str | os.PathLike[str] | None,
) -> None:
    """Set on-disk JSONL paths used when Twisted logging is unavailable
    (unit tests, ad-hoc scripts). Production deployments rely on the two
    Cowrie output plugins; these paths are only a safety net."""
    global _decision_fallback_path, _error_fallback_path
    _decision_fallback_path = Path(decision_path) if decision_path else None
    _error_fallback_path = Path(error_path) if error_path else None


def _now_iso() -> str:
    """RFC 3339 / ISO 8601 in UTC with millisecond precision."""
    now = datetime.datetime.now(tz=datetime.timezone.utc)
    return now.strftime("%Y-%m-%dT%H:%M:%S.") + f"{now.microsecond // 1000:03d}Z"


def _ctx_fields(ctx: PolicyContext | None) -> dict[str, Any]:
    """Fields derived from PolicyContext that go in every event."""
    if ctx is None:
        return {
            "session_id": None,
            "src_ip": None,
            "src_port": None,
            "hassh": None,
            "username": None,
        }
    return {
        "session_id": ctx.transport_id,
        "src_ip": ctx.src_ip,
        "src_port": ctx.src_port,
        "hassh": ctx.hassh,
        "username": ctx.username,
    }


def log_decision(
    ctx: PolicyContext | None,
    policy: str,
    hook: str,
    inputs: dict[str, Any] | None,
    decision: Decision | str,
    rationale: str = "",
) -> None:
    """Emit one decision entry. Schema: CLAUDE.md §15.1.

    `decision` may be a Decision instance (preferred) or a string for the
    rare case where the engine wants to record a synthetic outcome.
    """
    if hasattr(decision, "__class__") and not isinstance(decision, str):
        decision_name = type(decision).__name__
        if not rationale:
            rationale = getattr(decision, "rationale", "") or ""
    else:
        decision_name = str(decision)

    event: dict[str, Any] = {
        "timestamp": _now_iso(),
        **_ctx_fields(ctx),
        "policy": policy,
        "hook": hook,
        "inputs": _redact_inputs(inputs or {}),
        "decision": decision_name,
        "rationale": rationale,
    }
    _emit("cowrie.policy.decision", event, _decision_fallback_path)


def log_error(
    ctx: PolicyContext | None,
    policy: str,
    hook: str,
    exc: BaseException,
    fallback: str = "baseline_cowrie_behavior",
) -> None:
    """Emit one error entry. Schema: CLAUDE.md §15.2.

    The exception message is included but not the traceback — attackers
    must never see stack traces. The traceback is logged separately via
    twisted's log.err() if available.
    """
    event: dict[str, Any] = {
        "timestamp": _now_iso(),
        **_ctx_fields(ctx),
        "policy": policy,
        "hook": hook,
        "error_type": type(exc).__name__,
        "error_message": _short_safe_str(exc),
        "fallback": fallback,
    }
    _emit("cowrie.policy.error", event, _error_fallback_path)

    # Also dump the traceback to the regular Cowrie log for operators.
    tlog = _get_twisted_log()
    if tlog is not None:
        try:
            tlog.err(exc, f"policy_engine error in {policy}/{hook}")
        except Exception:
            pass


def _emit(eventid: str, event: dict[str, Any], fallback_path: Path | None) -> None:
    """Send the event to Twisted's log if available; *also* write to the
    fallback JSONL file when a path is configured.

    Production deployments rely on the two cowrie.output.policy_* plugins
    observing the Twisted log stream, and do not configure a fallback
    path. Unit tests configure a fallback path so they can assert on the
    JSONL contents directly. When both are present we tee to both."""
    event_to_send = dict(event)
    event_to_send["eventid"] = eventid
    # `format` is needed for Cowrie's Output.emit() correlator (§14 of
    # PHASE0_REPORT.md). Provide a minimal one.
    event_to_send.setdefault("format", f"{eventid}: %(policy)s/%(hook)s")

    twisted_ok = False
    tlog = _get_twisted_log()
    if tlog is not None:
        try:
            tlog.msg(**event_to_send)
            twisted_ok = True
        except Exception:
            # Fall through; still try the fallback below if configured.
            pass

    if fallback_path is not None:
        try:
            fallback_path.parent.mkdir(parents=True, exist_ok=True)
            with fallback_path.open("a", encoding="utf-8") as f:
                json.dump(event, f, separators=(",", ":"))
                f.write("\n")
        except Exception:
            # Last-resort: don't raise, don't break Cowrie.
            pass
    elif not twisted_ok:
        # Neither sink available: nothing we can do silently. The caller
        # is exception-safe; we just drop the event.
        return


def _redact_inputs(inputs: dict[str, Any]) -> dict[str, Any]:
    """Defensive redaction. Phase 1 only protects against accidental
    inclusion of obvious secret-shaped keys; nuanced redaction is a
    Phase 2 concern when P1/P2 actually log credentials."""
    redacted = {}
    for k, v in inputs.items():
        if k.lower() in {"password", "passwd", "secret", "token"}:
            redacted[k] = "<redacted>"
        else:
            redacted[k] = _coerce_jsonable(v)
    return redacted


def _coerce_jsonable(value: Any) -> Any:
    """Best-effort conversion of non-JSON values to strings, bounded in size."""
    if isinstance(value, bytes):
        try:
            decoded = value.decode("utf-8", errors="replace")
        except Exception:
            decoded = repr(value)
        return decoded[:4096]
    if isinstance(value, str):
        return value[:4096]
    if isinstance(value, (int, float, bool, type(None))):
        return value
    if isinstance(value, (list, tuple)):
        return [_coerce_jsonable(v) for v in value][:64]
    if isinstance(value, dict):
        return {str(k): _coerce_jsonable(v) for k, v in list(value.items())[:64]}
    try:
        return repr(value)[:4096]
    except Exception:
        return "<unrepresentable>"


def _short_safe_str(exc: BaseException) -> str:
    """Get a single-line error message, bounded in length."""
    try:
        msg = str(exc)
    except Exception:
        msg = repr(exc)
    msg = msg.replace("\n", " ").replace("\r", " ").strip()
    return msg[:512]


__all__ = ["configure_fallback_paths", "log_decision", "log_error"]
