# SPDX-License-Identifier: BSD-3-Clause
# SPDX-FileCopyrightText: 2026 Steve Osoro
"""
HostProfile is the single source of truth for persona-derived data.
Phase 2 (P1, P2) reads from it. Phase 1 defines the type only.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class HostProfile:
    """Coherent host identity. Every field must agree with every other:
    a profile whose `arch` is `linux-x64-lsb` cannot report `aarch64` from
    `uname -m`. The engine builds these from policy_engine.yaml.
    """

    profile_id: str
    hostname: str
    kernel_name: str
    kernel_version: str
    kernel_build: str
    arch: str
    machine: str
    cpu_model: str
    cpu_cores: int
    mem_total_kb: int
    distro_id: str
    distro_version: str


__all__ = ["HostProfile"]
