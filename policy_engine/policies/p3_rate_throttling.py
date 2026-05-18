# SPDX-License-Identifier: BSD-3-Clause
# SPDX-FileCopyrightText: 2026 Steve Osoro
"""
P3 — Shell-Probe and Session-Rate Throttling.

Spec: CLAUDE.md §19. Phase: 5.

Responsibilities:

1. Track recent connection timestamps per src_ip with a sliding window
   (in-memory deque; CLAUDE.md §19 #9 forbids persistent storage for
   this).
2. When a src_ip exceeds the threshold, return a `DelayDecision` with a
   jittered delay. The engine pauses the underlying TCP transport for
   that many seconds via reactor.callLater (CLAUDE.md §19 #4-#5).
3. Optionally return a `CloseDecision` to drop the connection when
   `close_excess_sessions` is true (§19 #7).
4. Use the engine's deployment-seeded random for jitter so behaviour is
   reproducible (§15.5).
5. Never block the Twisted reactor (§19 must-not).
6. Log src_ip, current rate, threshold, delay duration, close decision,
   rationale (§19 #10).

What this policy must NOT do (§19 must-not):
- block the Twisted reactor (we only return decisions; the engine
  schedules callLater);
- create fixed timing behaviour (we jitter the delay each time);
- silently drop sessions without logging (every drop is a CloseDecision
  whose rationale is logged via log_decision);
- degrade unrelated sessions (we key strictly on src_ip; one noisy
  client cannot slow down a different src_ip's connections).
"""

from __future__ import annotations

import time
from collections import deque
from typing import TYPE_CHECKING, Any

from policy_engine.decisions import (
    CloseDecision,
    Decision,
    DelayDecision,
    LogOnlyDecision,
)
from policy_engine.policies.base import BasePolicy
from policy_engine.safety import safe_policy_call

if TYPE_CHECKING:
    import random as _random

    from policy_engine.context import PolicyContext
    from policy_engine.loader import EngineConfig, PolicyToggle


# Defaults match CLAUDE.md §19 suggestions.
_DEFAULT_THRESHOLD = 10            # sessions
_DEFAULT_WINDOW_SECONDS = 60       # within this many seconds
_DEFAULT_DELAY_MIN = 2.0           # seconds
_DEFAULT_DELAY_MAX = 7.0           # seconds


class P3RateThrottling(BasePolicy):
    name = "p3_rate_throttling"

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
        self._threshold = toggle.get_int(
            "sessions_per_minute_threshold", _DEFAULT_THRESHOLD
        )
        # CLAUDE.md says "sessions per minute"; expose a separate knob
        # for the actual window in seconds so the operator can sweep.
        self._window_seconds = toggle.get_int(
            "rate_window_seconds", _DEFAULT_WINDOW_SECONDS
        )
        self._delay_min = toggle.get_float("delay_min_seconds", _DEFAULT_DELAY_MIN)
        self._delay_max = toggle.get_float("delay_max_seconds", _DEFAULT_DELAY_MAX)
        if self._delay_max < self._delay_min:
            self._delay_max = self._delay_min
        self._close_excess = toggle.get_bool("close_excess_sessions", False)
        # Anti-DOS: don't track unboundedly many src_ips.
        self._max_keys = toggle.get_int("max_tracked_src_ips", 10_000)

        # Sliding-window timestamps per src_ip.
        self._buckets: dict[str, deque[float]] = {}
        # Engine injects its seeded Random via the loader/yaml path
        # later. For now we fall back to time-based jitter on each call.
        self._rng: _random.Random | None = None

    # ----- one-time hookup -----------------------------------------------

    def attach_random(self, rng: Any) -> None:
        """Engine calls this after construction to give us its seeded
        deterministic random source."""
        self._rng = rng

    # ----- hook implementations ------------------------------------------

    @safe_policy_call(policy_name="p3_rate_throttling", hook="connect")
    def on_connect(self, ctx: PolicyContext, **kwargs: Any) -> list[Decision]:
        src_ip = ctx.src_ip or ""
        if not src_ip:
            # No src_ip we can key on — rate limiting is meaningless.
            return []

        now = time.monotonic()
        recent = self._record_and_count(src_ip, now)
        rate = len(recent)

        if rate <= self._threshold:
            return [
                LogOnlyDecision(
                    policy=self.name,
                    rationale=(
                        f"src_ip={src_ip} rate={rate}/{self._window_seconds}s "
                        f"<= threshold={self._threshold}"
                    ),
                )
            ]

        # Over threshold. Build a jittered delay (CLAUDE.md §19 #6).
        delay = self._jittered_delay()
        decisions: list[Decision] = [
            DelayDecision(
                policy=self.name,
                seconds=delay,
                rationale=(
                    f"src_ip={src_ip} rate={rate}/{self._window_seconds}s "
                    f"> threshold={self._threshold}; "
                    f"delay={delay:.2f}s "
                    f"(range={self._delay_min}-{self._delay_max})"
                ),
            )
        ]
        if self._close_excess:
            decisions.append(
                CloseDecision(
                    policy=self.name,
                    reason="rate_throttle_close",
                    rationale=(
                        f"src_ip={src_ip} rate={rate}/{self._window_seconds}s "
                        f"> threshold={self._threshold}; close_excess_sessions=true"
                    ),
                )
            )
        return decisions

    # ----- internals -----------------------------------------------------

    def _record_and_count(self, src_ip: str, now: float) -> deque[float]:
        """Append `now` to the src_ip's deque, trim entries older than the
        window, return the deque (callers read its length).

        Bounded-memory: at most `max_tracked_src_ips` distinct src_ips
        are tracked at any time. When the cap is hit and a new IP shows
        up, we drop one stale-looking IP to make room.
        """
        bucket = self._buckets.get(src_ip)
        if bucket is None:
            if len(self._buckets) >= self._max_keys:
                self._evict_one(now)
            bucket = deque()
            self._buckets[src_ip] = bucket
        bucket.append(now)

        cutoff = now - self._window_seconds
        while bucket and bucket[0] < cutoff:
            bucket.popleft()

        # If this src_ip's deque is now empty (e.g., negative window),
        # drop the entry to keep the dict small.
        if not bucket:
            self._buckets.pop(src_ip, None)
            return bucket
        return bucket

    def _evict_one(self, now: float) -> None:
        """Drop one src_ip whose deque is entirely outside the window.
        If nothing is stale, evict the oldest-first key."""
        cutoff = now - self._window_seconds
        for ip, bucket in list(self._buckets.items()):
            if not bucket or bucket[-1] < cutoff:
                self._buckets.pop(ip, None)
                return
        # Nothing stale; drop the first inserted entry.
        try:
            first_key = next(iter(self._buckets))
            self._buckets.pop(first_key, None)
        except StopIteration:
            pass

    def _jittered_delay(self) -> float:
        if self._rng is not None:
            return self._rng.uniform(self._delay_min, self._delay_max)
        # Fallback when no rng was attached. Use time-based jitter,
        # bounded to [delay_min, delay_max].
        span = max(0.0, self._delay_max - self._delay_min)
        offset = (time.monotonic() * 1000) % 1000 / 1000.0  # 0..1
        return self._delay_min + offset * span


__all__ = ["P3RateThrottling"]
