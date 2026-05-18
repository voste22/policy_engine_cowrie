# SPDX-License-Identifier: BSD-3-Clause
# SPDX-FileCopyrightText: 2026 Steve Osoro
"""
Cowrie output plugin: write JSONL `policy_decisions.log` from events
tagged eventid="cowrie.policy.decision".

Installed as a symlink into cowrie/src/cowrie/output/policy_decisions.py
by `make install`. Enable with [output_policy_decisions] enabled = true.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

import cowrie.core.output
from cowrie.core.config import CowrieConfig


# Fields we strip from the Twisted-formatted event before serialising.
# These are Twisted-internal metadata; the policy schema (CLAUDE.md §15.1)
# defines a small, stable field set.
_DROP_KEYS = {"log_namespace", "log_level", "log_format", "log_source", "format"}


class Output(cowrie.core.output.Output):
    """Filters to cowrie.policy.decision events and writes JSONL."""

    def start(self) -> None:
        fn = CowrieConfig.get(
            "output_policy_decisions",
            "logfile",
            fallback="var/log/cowrie/policy_decisions.log",
        )
        self._path = Path(fn)
        self._path.parent.mkdir(parents=True, exist_ok=True)
        self._fh = self._path.open("a", encoding="utf-8")

    def stop(self) -> None:
        try:
            if self._fh:
                self._fh.flush()
                self._fh.close()
        except Exception:
            pass

    def write(self, event: dict[str, Any]) -> None:
        if event.get("eventid") != "cowrie.policy.decision":
            return
        try:
            payload = {k: v for k, v in event.items() if k not in _DROP_KEYS}
            # `time` is Cowrie-internal float; `timestamp` is our ISO string.
            payload.pop("time", None)
            payload.pop("system", None)
            json.dump(payload, self._fh, separators=(",", ":"), default=_jsonify)
            self._fh.write("\n")
            self._fh.flush()
            os.fsync(self._fh.fileno()) if False else None  # noqa: B015 — explicit no-fsync
        except Exception:
            # Logging failure must not crash Cowrie.
            pass


def _jsonify(obj: Any) -> Any:
    """Last-resort coercion for objects json.dumps can't natively serialise."""
    if isinstance(obj, bytes):
        try:
            return obj.decode("utf-8", errors="replace")
        except Exception:
            return repr(obj)
    try:
        return str(obj)
    except Exception:
        return "<unrepresentable>"
