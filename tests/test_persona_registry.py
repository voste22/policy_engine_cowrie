# SPDX-License-Identifier: BSD-3-Clause
# SPDX-FileCopyrightText: 2026 Steve Osoro
"""
Persona registry: YAML loading, default selection, deterministic picks.
"""

from __future__ import annotations

from policy_engine.persona_registry import (
    DEFAULT_PROFILE,
    PersonaRegistry,
    build_from_yaml,
)


def _profile_fields(hostname: str = "h", **overrides) -> dict:
    base = {
        "hostname": hostname,
        "kernel_name": "Linux",
        "kernel_version": "6.1.0-21-amd64",
        "kernel_build": "#1 SMP",
        "arch": "linux-x64-lsb",
        "machine": "x86_64",
        "cpu_model": "Intel(R) Xeon(R) CPU",
        "cpu_cores": 4,
        "mem_total_kb": 4_000_000,
        "distro_id": "debian",
        "distro_version": "12",
    }
    base.update(overrides)
    return base


def test_default_used_when_yaml_empty() -> None:
    """Empty YAML still produces a usable registry containing DEFAULT_PROFILE."""
    reg = build_from_yaml({}, deployment_seed="seed")
    assert reg.default.profile_id == DEFAULT_PROFILE.profile_id
    assert DEFAULT_PROFILE.profile_id in reg.all()


def test_yaml_personas_loaded() -> None:
    yaml_data = {
        "policies": {
            "p2_fingerprint_consistency": {
                "default_profile_id": "ubuntu",
                "personas": {
                    "ubuntu": _profile_fields(hostname="web01"),
                    "centos": _profile_fields(hostname="db01", distro_id="centos"),
                },
            }
        }
    }
    reg = build_from_yaml(yaml_data, deployment_seed="seed")
    assert set(reg.all().keys()) == {"ubuntu", "centos"}
    assert reg.default.profile_id == "ubuntu"
    assert reg.get("centos").hostname == "db01"


def test_malformed_persona_skipped_not_fatal() -> None:
    yaml_data = {
        "policies": {
            "p2_fingerprint_consistency": {
                "personas": {
                    "good": _profile_fields(),
                    "bad": {"hostname": "h"},  # missing required fields
                }
            }
        }
    }
    reg = build_from_yaml(yaml_data, deployment_seed="seed")
    # Bad persona was skipped; good and possibly the built-in default remain.
    assert "good" in reg.all()
    assert "bad" not in reg.all()


def test_bucket_personas_routing() -> None:
    yaml_data = {
        "policies": {
            "p2_fingerprint_consistency": {
                "personas": {
                    "p_admin": _profile_fields(hostname="admin-host"),
                    "p_service": _profile_fields(hostname="svc-host"),
                }
            },
            "p1_credential_router": {
                "bucket_personas": {
                    "admin-default": ["p_admin"],
                    "service-account": ["p_service"],
                }
            },
        }
    }
    reg = build_from_yaml(yaml_data, deployment_seed="seed")

    chosen = reg.pick(
        bucket="admin-default", hassh="a" * 32, src_ip="1.2.3.4"
    )
    assert chosen.profile_id == "p_admin"

    chosen = reg.pick(
        bucket="service-account", hassh="a" * 32, src_ip="1.2.3.4"
    )
    assert chosen.profile_id == "p_service"


def test_pick_deterministic() -> None:
    """Same (seed, bucket, hassh, src_ip) → same profile across runs."""
    yaml_data = {
        "policies": {
            "p2_fingerprint_consistency": {
                "personas": {
                    "a": _profile_fields(hostname="a"),
                    "b": _profile_fields(hostname="b"),
                    "c": _profile_fields(hostname="c"),
                }
            },
            "p1_credential_router": {
                "bucket_personas": {
                    "anomalous": ["a", "b", "c"],
                }
            },
        }
    }
    reg = build_from_yaml(yaml_data, deployment_seed="seed-1")
    picks = [
        reg.pick(bucket="anomalous", hassh="h" * 32, src_ip="9.9.9.9").profile_id
        for _ in range(5)
    ]
    assert len(set(picks)) == 1

    reg2 = build_from_yaml(yaml_data, deployment_seed="seed-2")
    other = reg2.pick(bucket="anomalous", hassh="h" * 32, src_ip="9.9.9.9").profile_id
    # Different seed → potentially different pick; assert determinism within seed.
    other2 = reg2.pick(bucket="anomalous", hassh="h" * 32, src_ip="9.9.9.9").profile_id
    assert other == other2


def test_unknown_bucket_falls_back_to_default() -> None:
    yaml_data = {
        "policies": {
            "p2_fingerprint_consistency": {
                "default_profile_id": "fallback",
                "personas": {
                    "fallback": _profile_fields(hostname="fb"),
                    "alt": _profile_fields(hostname="alt"),
                },
            },
            "p1_credential_router": {"bucket_personas": {"known": ["alt"]}},
        }
    }
    reg = build_from_yaml(yaml_data, deployment_seed="s")
    assert (
        reg.pick(bucket="never-heard-of", hassh=None, src_ip="x").profile_id
        == "fallback"
    )


def test_pick_with_null_bucket_uses_default() -> None:
    reg = build_from_yaml({}, deployment_seed="s")
    assert (
        reg.pick(bucket=None, hassh=None, src_ip="x").profile_id
        == reg.default.profile_id
    )


def test_invalid_default_profile_id_falls_back() -> None:
    """If default_profile_id points at an unknown profile, registry picks
    the first profile id alphabetically."""
    yaml_data = {
        "policies": {
            "p2_fingerprint_consistency": {
                "default_profile_id": "nonexistent",
                "personas": {
                    "zz": _profile_fields(hostname="zz"),
                    "aa": _profile_fields(hostname="aa"),
                },
            }
        }
    }
    reg = build_from_yaml(yaml_data, deployment_seed="s")
    assert reg.default.profile_id == "aa"


def test_registry_requires_at_least_one_profile() -> None:
    """Direct PersonaRegistry constructor sanity check."""
    import pytest

    with pytest.raises(ValueError):
        PersonaRegistry(
            profiles={},
            bucket_mapping={},
            default_profile_id="x",
            deployment_seed="s",
        )
