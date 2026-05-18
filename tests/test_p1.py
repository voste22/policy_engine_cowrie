# SPDX-License-Identifier: BSD-3-Clause
# SPDX-FileCopyrightText: 2026 Steve Osoro
"""
CLAUDE.md §30 items 8 (P1 classification) and 9 (P1 bucket freeze).
"""

from __future__ import annotations

import textwrap
from pathlib import Path

from policy_engine.decisions import (
    AssignBucketDecision,
    AssignProfileDecision,
    LogOnlyDecision,
)
from policy_engine.logger import configure_fallback_paths

from tests.conftest import build_live_engine


def _yaml_for_p1(tmp_path: Path) -> Path:
    p = tmp_path / "policy_engine.yaml"
    p.write_text(
        textwrap.dedent(
            """\
            policies:
              p1_credential_router:
                buckets:
                  admin-default:
                    username_patterns: ["^admin$"]
                  root-weak:
                    username_patterns: ["^root$"]
                  service-account:
                    username_patterns:
                      - "^(postgres|oracle|mysql|git|docker|hadoop)$"
                  anomalous:
                    username_equals_password: true
                    high_entropy: true
                    high_entropy_min_shannon_bits: 4.0
                bucket_personas:
                  admin-default: ["p_admin"]
                  root-weak: ["p_root"]
              p2_fingerprint_consistency:
                default_profile_id: p_default
                personas:
                  p_default:
                    hostname: defaulthost
                    kernel_name: Linux
                    kernel_version: 6.1.0-21-amd64
                    kernel_build: "#1 SMP"
                    arch: linux-x64-lsb
                    machine: x86_64
                    cpu_model: Xeon
                    cpu_cores: 4
                    mem_total_kb: 4000000
                    distro_id: debian
                    distro_version: "12"
                  p_admin:
                    hostname: admin-host
                    kernel_name: Linux
                    kernel_version: 6.1.0-21-amd64
                    kernel_build: "#1 SMP"
                    arch: linux-x64-lsb
                    machine: x86_64
                    cpu_model: Xeon
                    cpu_cores: 4
                    mem_total_kb: 4000000
                    distro_id: debian
                    distro_version: "12"
                  p_root:
                    hostname: root-host
                    kernel_name: Linux
                    kernel_version: 6.1.0-21-amd64
                    kernel_build: "#1 SMP"
                    arch: linux-x64-lsb
                    machine: x86_64
                    cpu_model: Xeon
                    cpu_cores: 4
                    mem_total_kb: 4000000
                    distro_id: debian
                    distro_version: "12"
            """
        ),
        encoding="utf-8",
    )
    return p


def _engine_with_p1(tmp_var: Path, tmp_path: Path):
    configure_fallback_paths(
        tmp_var / "log" / "policy_decisions.log",
        tmp_var / "log" / "policy_errors.log",
    )
    return build_live_engine(
        tmp_var,
        policy_overrides={"policy_p1_credential_router": {"enabled": "true"}},
        yaml_path=_yaml_for_p1(tmp_path),
    )


def test_admin_username_routes_to_admin_default(tmp_var: Path, tmp_path: Path) -> None:
    engine = _engine_with_p1(tmp_var, tmp_path)
    ctx = engine.get_or_create_context("t1", "1.2.3.4", 22)
    ctx.hassh = "h" * 32

    engine.on_auth(transport=None, username="admin", success=True, src_ip="1.2.3.4")

    assert ctx.bucket == "admin-default"
    assert ctx.bucket_frozen is True
    assert ctx.profile is not None
    assert ctx.profile.profile_id == "p_admin"


def test_root_routes_to_root_weak(tmp_var: Path, tmp_path: Path) -> None:
    engine = _engine_with_p1(tmp_var, tmp_path)
    ctx = engine.get_or_create_context("t2", "1.2.3.4", 22)
    engine.on_auth(transport=None, username="root", success=True, src_ip="1.2.3.4")
    assert ctx.bucket == "root-weak"
    assert ctx.profile.profile_id == "p_root"


def test_service_username_routes_to_service_account(tmp_var: Path, tmp_path: Path) -> None:
    engine = _engine_with_p1(tmp_var, tmp_path)
    ctx = engine.get_or_create_context("t3", "1.2.3.4", 22)
    engine.on_auth(transport=None, username="postgres", success=True, src_ip="1.2.3.4")
    assert ctx.bucket == "service-account"
    # service-account has no bucket_personas mapping → default profile.
    assert ctx.profile.profile_id == "p_default"


def test_unknown_username_routes_to_unknown(tmp_var: Path, tmp_path: Path) -> None:
    engine = _engine_with_p1(tmp_var, tmp_path)
    ctx = engine.get_or_create_context("t4", "1.2.3.4", 22)
    engine.on_auth(transport=None, username="banana", success=True, src_ip="1.2.3.4")
    assert ctx.bucket == "unknown"
    assert ctx.profile.profile_id == "p_default"


def test_failed_auth_does_not_assign_bucket(tmp_var: Path, tmp_path: Path) -> None:
    engine = _engine_with_p1(tmp_var, tmp_path)
    ctx = engine.get_or_create_context("t5", "1.2.3.4", 22)
    engine.on_auth(transport=None, username="admin", success=False, src_ip="1.2.3.4")
    assert ctx.bucket is None
    assert ctx.bucket_frozen is False
    assert ctx.profile is None


def test_bucket_frozen_after_first_success(tmp_var: Path, tmp_path: Path) -> None:
    """CLAUDE.md §17 #3: bucket frozen after first success. A subsequent
    auth (e.g., re-auth on a long-lived connection) must not change it."""
    engine = _engine_with_p1(tmp_var, tmp_path)
    ctx = engine.get_or_create_context("t6", "1.2.3.4", 22)
    engine.on_auth(transport=None, username="admin", success=True, src_ip="1.2.3.4")
    assert ctx.bucket == "admin-default"

    # Second auth as a different user: must not change the bucket.
    engine.on_auth(transport=None, username="root", success=True, src_ip="1.2.3.4")
    assert ctx.bucket == "admin-default"
    assert ctx.profile.profile_id == "p_admin"


def test_unmapped_bucket_uses_default_profile(tmp_var: Path, tmp_path: Path) -> None:
    """A bucket with no entry in bucket_personas should pick the default
    profile rather than failing."""
    engine = _engine_with_p1(tmp_var, tmp_path)
    ctx = engine.get_or_create_context("t7", "1.2.3.4", 22)
    engine.on_auth(transport=None, username="postgres", success=True, src_ip="1.2.3.4")
    assert ctx.bucket == "service-account"
    assert ctx.profile.profile_id == "p_default"
