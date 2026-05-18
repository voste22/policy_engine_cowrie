# SPDX-License-Identifier: BSD-3-Clause
# SPDX-FileCopyrightText: 2026 Steve Osoro
"""
Exception barrier for policy execution.

CLAUDE.md §15.3 requires that a policy exception must never crash the
session, never crash Cowrie, never expose stack traces to the attacker,
and never break standard logging. This module is the single chokepoint
that enforces those rules.
"""

from __future__ import annotations

import functools
from collections.abc import Callable
from typing import TYPE_CHECKING, Any

from policy_engine.decisions import Decision, LogOnlyDecision

if TYPE_CHECKING:
    from policy_engine.context import PolicyContext


def safe_policy_call(
    policy_name: str,
    hook: str,
) -> Callable[
    [Callable[..., Decision | list[Decision] | None]],
    Callable[..., list[Decision]],
]:
    """Decorator. Wraps a policy hook method so any exception becomes a
    LogOnlyDecision and a log_error() call.

    The decorated function may return:
    - None  (interpreted as no decision)
    - a single Decision
    - a list of Decisions

    The wrapper always returns list[Decision] (possibly empty).
    """

    def decorator(
        func: Callable[..., Decision | list[Decision] | None],
    ) -> Callable[..., list[Decision]]:
        @functools.wraps(func)
        def wrapper(*args: Any, **kwargs: Any) -> list[Decision]:
            try:
                result = func(*args, **kwargs)
            except Exception as exc:
                _log_policy_error(policy_name, hook, exc, args, kwargs)
                return [
                    LogOnlyDecision(
                        policy=policy_name,
                        rationale=f"policy raised {type(exc).__name__}; falling back to baseline",
                    )
                ]
            if result is None:
                return []
            if isinstance(result, Decision):
                return [result]
            return list(result)

        return wrapper

    return decorator


def _log_policy_error(
    policy_name: str,
    hook: str,
    exc: BaseException,
    call_args: tuple[Any, ...],
    call_kwargs: dict[str, Any],
) -> None:
    """Report a policy exception. Defers to policy_engine.logger so all
    JSONL writes go through one place. Imported lazily to avoid an import
    cycle (logger -> safety -> logger)."""
    # Pull the PolicyContext out of args if present; the engine always
    # passes it positionally as the first argument after self.
    ctx = None
    for candidate in call_args:
        # Cheap structural check to avoid importing PolicyContext here.
        if hasattr(candidate, "transport_id") and hasattr(candidate, "src_ip"):
            ctx = candidate
            break
    try:
        from policy_engine.logger import log_error

        log_error(ctx, policy_name, hook, exc)
    except Exception:
        # If even the logger blows up, swallow it. Cowrie must keep running.
        try:
            from twisted.python import log as twisted_log

            twisted_log.err(
                f"policy_engine: error logging failed for {policy_name}/{hook}: {exc!r}"
            )
        except Exception:
            pass


def wrap_engine_entry(
    hook: str,
) -> Callable[[Callable[..., Any]], Callable[..., Any]]:
    """Wrap the engine's top-level hook entry (on_connect, on_command, ...).

    This is a coarser-grained barrier than safe_policy_call: even if the
    engine itself is in an inconsistent state, the call returns silently
    and Cowrie carries on. The per-policy barrier is still applied
    inside.
    """

    def decorator(func: Callable[..., Any]) -> Callable[..., Any]:
        @functools.wraps(func)
        def wrapper(*args: Any, **kwargs: Any) -> Any:
            try:
                return func(*args, **kwargs)
            except Exception as exc:
                try:
                    from policy_engine.logger import log_error

                    ctx = None
                    for candidate in args:
                        if hasattr(candidate, "transport_id"):
                            ctx = candidate
                            break
                    log_error(ctx, "engine", hook, exc)
                except Exception:
                    try:
                        from twisted.python import log as twisted_log

                        twisted_log.err(
                            f"policy_engine: engine entry {hook} crashed: {exc!r}"
                        )
                    except Exception:
                        pass
                return None

        return wrapper

    return decorator


__all__ = ["safe_policy_call", "wrap_engine_entry"]
