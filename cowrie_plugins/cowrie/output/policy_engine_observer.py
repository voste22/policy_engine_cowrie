# SPDX-License-Identifier: BSD-3-Clause
# SPDX-FileCopyrightText: 2026 Steve Osoro
"""
Cowrie output plugin: bridges Cowrie's log stream into the policy engine
for events the engine wants to observe but doesn't already see via a
patched hook site.

Phase 6: cowrie.session.file_download (and .failed) → policy_engine.hooks.on_file_download.

Installed as a symlink at cowrie/src/cowrie/output/policy_engine_observer.py
by `make install`. Enable with [output_policy_engine_observer] enabled = true.

This plugin does NO disk writes of its own. It is purely a forwarder
into the engine, which then decides whether to persist the artifact and
under what schema.
"""

from __future__ import annotations

from typing import Any

import cowrie.core.output


_FORWARDED_EVENTIDS = frozenset(
    {
        "cowrie.session.file_download",
        "cowrie.session.file_download.failed",
    }
)


class Output(cowrie.core.output.Output):
    """Filters to a small set of file-download eventids and forwards
    each matching event to policy_engine.hooks.on_file_download."""

    def start(self) -> None:
        pass

    def stop(self) -> None:
        pass

    def write(self, event: dict[str, Any]) -> None:
        eid = event.get("eventid")
        if eid not in _FORWARDED_EVENTIDS:
            return
        try:
            # Lazy import so the plugin still imports cleanly even when
            # policy_engine isn't on PYTHONPATH (operator may have
            # disabled the engine without disabling this plugin).
            from policy_engine.hooks import on_file_download

            on_file_download(event)
        except Exception:
            # The policy engine's own barriers handle internal failures;
            # we just refuse to let an observer error crash Cowrie's
            # log pipeline.
            pass
