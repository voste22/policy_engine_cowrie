# SPDX-License-Identifier: BSD-3-Clause
# SPDX-FileCopyrightText: 2026 Steve Osoro
"""
Persona registry.

A HostProfile describes a coherent simulated host: hostname, kernel
strings, architecture, CPU model, RAM size, distro. P1 picks a profile
per (credential bucket, HASSH, src_ip); P2 enforces the pinned profile
across host-fingerprinting commands.

Phase 2 ships ONE default profile (`debian-12-amd64-xeon`) that matches
the upstream Cowrie honeyfs and cowrie.cfg.dist. Operators add more by
defining additional `policies.p2_fingerprint_consistency.personas`
entries in policy_engine.yaml.

The bucket-to-persona mapping is in
`policies.p1_credential_router.bucket_personas`. Buckets with no mapping
fall back to the default profile.

Picking is deterministic: a given (deployment_seed, bucket, hassh,
src_ip) tuple always picks the same profile. This satisfies CLAUDE.md
§15.5 (reproducibility).
"""

from __future__ import annotations

import hashlib
import logging
from typing import Any

from policy_engine.persona import HostProfile


# Default profile matching upstream Cowrie's honeyfs and cowrie.cfg.dist
# defaults. Use only if YAML provides no persona definitions.
DEFAULT_PROFILE = HostProfile(
    profile_id="debian-12-amd64-xeon",
    hostname="svr04",
    kernel_name="Linux",
    kernel_version="6.1.0-21-amd64",
    kernel_build=(
        "#1 SMP PREEMPT_DYNAMIC Debian 6.1.90-1 (2024-05-03)"
    ),
    arch="linux-x64-lsb",
    machine="x86_64",
    cpu_model="Intel(R) Xeon(R) CPU E5-2680 v4 @ 2.40GHz",
    cpu_cores=4,
    mem_total_kb=4_054_744,
    distro_id="debian",
    distro_version="12",
)


class PersonaRegistry:
    """Loads HostProfile instances from YAML, picks one per session."""

    def __init__(
        self,
        profiles: dict[str, HostProfile],
        bucket_mapping: dict[str, list[str]],
        default_profile_id: str,
        deployment_seed: str,
    ) -> None:
        if not profiles:
            raise ValueError("PersonaRegistry needs at least one profile")
        if default_profile_id not in profiles:
            raise ValueError(
                f"default_profile_id {default_profile_id!r} is not in profiles"
            )
        self._profiles = profiles
        self._bucket_mapping = bucket_mapping
        self._default_profile_id = default_profile_id
        self._deployment_seed = deployment_seed

    @property
    def default(self) -> HostProfile:
        return self._profiles[self._default_profile_id]

    def all(self) -> dict[str, HostProfile]:
        return dict(self._profiles)

    def get(self, profile_id: str) -> HostProfile | None:
        return self._profiles.get(profile_id)

    def pick(
        self,
        bucket: str | None,
        hassh: str | None,
        src_ip: str,
    ) -> HostProfile:
        """Return a HostProfile for this session.

        Deterministic on (deployment_seed, bucket, hassh, src_ip). If
        bucket has no mapping or maps to no known profiles, falls back
        to default.
        """
        candidate_ids = self._candidates_for_bucket(bucket)
        if not candidate_ids:
            return self.default
        if len(candidate_ids) == 1:
            return self._profiles[candidate_ids[0]]
        # Deterministic hash → index into candidate list.
        key = "|".join(
            [
                self._deployment_seed,
                bucket or "",
                hassh or "",
                src_ip or "",
            ]
        )
        digest = hashlib.sha256(key.encode("utf-8")).digest()
        index = int.from_bytes(digest[:8], "big") % len(candidate_ids)
        return self._profiles[candidate_ids[index]]

    def _candidates_for_bucket(self, bucket: str | None) -> list[str]:
        """Return profile ids configured for `bucket`, filtered to known
        profiles. Empty if bucket has no mapping."""
        if not bucket:
            return []
        ids = self._bucket_mapping.get(bucket, [])
        return [pid for pid in ids if pid in self._profiles]


def build_from_yaml(
    yaml_data: dict[str, Any],
    deployment_seed: str,
) -> PersonaRegistry:
    """Build a PersonaRegistry from the policy_engine.yaml top-level dict.

    Reads two sections:
    - `policies.p2_fingerprint_consistency.personas` — dict of {id: persona_fields}
    - `policies.p1_credential_router.bucket_personas` — dict of {bucket: [id, ...]}

    Falls back gracefully on missing or malformed sections; always
    returns a usable registry containing at least the default profile.
    """
    logger = logging.getLogger(__name__)

    p2 = yaml_data.get("policies", {}).get("p2_fingerprint_consistency", {}) or {}
    personas_raw = p2.get("personas", {}) or {}

    profiles: dict[str, HostProfile] = {}
    default_id_from_yaml = p2.get("default_profile_id")

    for profile_id, fields in personas_raw.items():
        try:
            profiles[profile_id] = _profile_from_fields(profile_id, fields)
        except Exception as exc:
            logger.warning(
                "policy_engine: skipping malformed persona %r: %s", profile_id, exc
            )

    if not profiles:
        # Always ship at least one persona.
        profiles[DEFAULT_PROFILE.profile_id] = DEFAULT_PROFILE
        default_id = DEFAULT_PROFILE.profile_id
    else:
        if default_id_from_yaml and default_id_from_yaml in profiles:
            default_id = default_id_from_yaml
        else:
            # Pick the first profile deterministically by id.
            default_id = sorted(profiles.keys())[0]

    p1 = yaml_data.get("policies", {}).get("p1_credential_router", {}) or {}
    bucket_mapping_raw = p1.get("bucket_personas", {}) or {}
    bucket_mapping: dict[str, list[str]] = {}
    for bucket, persona_ids in bucket_mapping_raw.items():
        if isinstance(persona_ids, str):
            bucket_mapping[bucket] = [persona_ids]
        elif isinstance(persona_ids, list):
            bucket_mapping[bucket] = [str(p) for p in persona_ids]
        else:
            logger.warning(
                "policy_engine: skipping malformed bucket_personas[%s]: %r",
                bucket,
                persona_ids,
            )

    return PersonaRegistry(
        profiles=profiles,
        bucket_mapping=bucket_mapping,
        default_profile_id=default_id,
        deployment_seed=deployment_seed,
    )


def _profile_from_fields(profile_id: str, fields: dict[str, Any]) -> HostProfile:
    """Validate and construct a HostProfile from a YAML dict."""
    required = [
        "hostname",
        "kernel_name",
        "kernel_version",
        "kernel_build",
        "arch",
        "machine",
        "cpu_model",
        "cpu_cores",
        "mem_total_kb",
        "distro_id",
        "distro_version",
    ]
    missing = [k for k in required if k not in fields]
    if missing:
        raise ValueError(f"missing required fields: {missing}")
    return HostProfile(
        profile_id=profile_id,
        hostname=str(fields["hostname"]),
        kernel_name=str(fields["kernel_name"]),
        kernel_version=str(fields["kernel_version"]),
        kernel_build=str(fields["kernel_build"]),
        arch=str(fields["arch"]),
        machine=str(fields["machine"]),
        cpu_model=str(fields["cpu_model"]),
        cpu_cores=int(fields["cpu_cores"]),
        mem_total_kb=int(fields["mem_total_kb"]),
        distro_id=str(fields["distro_id"]),
        distro_version=str(fields["distro_version"]),
    )


__all__ = ["PersonaRegistry", "build_from_yaml", "DEFAULT_PROFILE"]
