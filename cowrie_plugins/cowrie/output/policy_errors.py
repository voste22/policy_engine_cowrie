# SPDX-License-Identifier: BSD-3-Clause
# SPDX-FileCopyrightText: 2026 Steve Osoro
"""
Cowrie output plugin: write JSONL `policy_errors.log` from events tagged
eventid="cowrie.policy.error".

Installed as a symlink into cowrie/src/cowrie/output/policy_errors.py by
`make install`. Enable with [output_policy_errors] enabled = true.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import cowrie.core.output
from cowrie.core.config import CowrieConfig


_DROP_KEYS = {"log_namespace", "log_level", "log_format", "log_source", "format"}


class Output(cowrie.core.output.Output):
    """Filters to cowrie.policy.error events and writes JSONL."""

    def start(self) -> None:
        fn = CowrieConfig.get(
            "output_policy_errors",
            "logfile",
            fallback="var/log/cowrie/policy_errors.log",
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
        if event.get("eventid") != "cowrie.policy.error":
            return
        try:
            payload = {k: v for k, v in event.items() if k not in _DROP_KEYS}
            payload.pop("time", None)
            payload.pop("system", None)
            json.dump(payload, self._fh, separators=(",", ":"), default=_jsonify)
            self._fh.write("\n")
            self._fh.flush()
        except Exception:
            pass


def _jsonify(obj: Any) -> Any:
    if isinstance(obj, bytes):
        try:
            return obj.decode("utf-8", errors="replace")
        except Exception:
            return repr(obj)
    try:
        return str(obj)
    except Exception:
        return "<unrepresentable>"
