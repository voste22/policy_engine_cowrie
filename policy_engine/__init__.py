# SPDX-License-Identifier: BSD-3-Clause
# SPDX-FileCopyrightText: 2026 Steve Osoro
"""
policy_engine — research policy layer for the Cowrie SSH honeypot.

Bootstrap order:

1. Cowrie's twistd plugin imports cowrie_plugin.py and constructs
   CowrieServiceMaker.
2. Before CowrieServiceMaker.makeService returns the topService, the
   service maker calls policy_engine.bootstrap(cowrie_config), which:
   a. reads the [policy_engine] section + the YAML side-file,
   b. opens the SQLite store,
   c. instantiates the eight policy stubs,
   d. wires the engine into module-level state for get_engine().
3. From this point, the patched Cowrie sites call policy_engine.hooks.*
   which delegate to the engine.

Bootstrap is idempotent and exception-safe. On failure, get_engine()
returns None and every hook becomes a no-op; Cowrie continues at
baseline.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from policy_engine.engine import Engine


__version__ = "0.1.0"


_engine: Engine | None = None
_bootstrap_attempted: bool = False


def get_engine() -> Engine | None:
    """Return the live engine if bootstrap has succeeded, else None.

    Called from policy_engine.hooks on every patched-site invocation.
    Hot path; must not raise.
    """
    return _engine


def bootstrap(cowrie_config: Any) -> Engine | None:
    """Initialise the engine from a CowrieConfig-like object.

    Returns the Engine on success, None on disabled-or-error.
    Safe to call once. Subsequent calls return the cached engine.

    Exceptions during bootstrap are caught and logged; the function
    returns None and Cowrie continues at baseline.
    """
    global _engine, _bootstrap_attempted
    if _bootstrap_attempted:
        return _engine
    _bootstrap_attempted = True

    try:
        from policy_engine.engine import Engine
        from policy_engine.loader import ConfigError, load_from_cowrie_config
        from policy_engine.logger import configure_fallback_paths
        from policy_engine.persona_registry import build_from_yaml
        from policy_engine.policies.base import BasePolicy
        from policy_engine.policies.p1_credential_router import P1CredentialRouter
        from policy_engine.policies.p2_fingerprint_consistency import (
            P2FingerprintConsistency,
        )
        from policy_engine.policies.p3_rate_throttling import P3RateThrottling
        from policy_engine.policies.p4_key_injection import P4KeyInjection
        from policy_engine.policies.p5_malware_capture import P5MalwareCapture
        from policy_engine.policies.p6_tunnel_logging import P6TunnelLogging
        from policy_engine.policies.p7_depth_scoring import P7DepthScoring
        from policy_engine.policies.p8_repeat_attacker import P8RepeatAttacker
        from policy_engine.storage import PolicyStorage

        try:
            config = load_from_cowrie_config(cowrie_config)
        except ConfigError as exc:
            _log_bootstrap_error("config", exc)
            return None

        if not config.enabled:
            _engine = None
            return None

        # Configure logger fallbacks so unit tests / pre-Twisted code can
        # still write JSONL even when twisted.python.log isn't ready.
        configure_fallback_paths(config.decision_log, config.error_log)

        # Open storage. Failure here is not fatal to Cowrie.
        storage = PolicyStorage(config.sqlite_path)
        try:
            storage.open()
        except Exception as exc:
            _log_bootstrap_error("storage_open", exc)
            return None

        # Persona registry pulls profiles from the YAML side-file. Always
        # succeeds (falls back to the built-in DEFAULT_PROFILE).
        persona_registry = build_from_yaml(
            config.yaml, deployment_seed=config.deployment_seed
        )

        policy_classes: list[type[BasePolicy]] = [
            P1CredentialRouter,
            P2FingerprintConsistency,
            P3RateThrottling,
            P4KeyInjection,
            P5MalwareCapture,
            P6TunnelLogging,
            P7DepthScoring,
            P8RepeatAttacker,
        ]
        policies: list[BasePolicy] = []
        for cls in policy_classes:
            try:
                toggle = config.policies[cls.name]
            except KeyError:
                continue
            try:
                # Phase 2+ policies accept persona_registry and storage.
                # Phase 1 stubs accept only engine_config; BasePolicy has
                # defaults so passing extras is a TypeError (Phase 1 stubs
                # don't override __init__).
                policies.append(
                    cls(
                        toggle=toggle,
                        engine_config=config,
                        persona_registry=persona_registry,
                        storage=storage,
                    )
                )
            except TypeError:
                try:
                    policies.append(cls(toggle=toggle, engine_config=config))
                except Exception as exc:
                    _log_bootstrap_error(f"instantiate.{cls.name}", exc)
            except Exception as exc:
                _log_bootstrap_error(f"instantiate.{cls.name}", exc)

        _engine = Engine(
            config=config,
            storage=storage,
            policies=policies,
            persona_registry=persona_registry,
        )
        return _engine

    except Exception as exc:
        _log_bootstrap_error("bootstrap", exc)
        _engine = None
        return None


def shutdown() -> None:
    """Tear down the engine. Used by tests and by Cowrie shutdown hooks."""
    global _engine, _bootstrap_attempted
    if _engine is not None:
        try:
            _engine.storage.close()
        except Exception:
            pass
    _engine = None
    _bootstrap_attempted = False


def _log_bootstrap_error(stage: str, exc: BaseException) -> None:
    try:
        from policy_engine.logger import log_error

        log_error(None, "bootstrap", stage, exc, fallback="engine_disabled")
    except Exception:
        try:
            from twisted.python import log as twisted_log

            twisted_log.err(f"policy_engine bootstrap failed at {stage}: {exc!r}")
        except Exception:
            pass


__all__ = ["bootstrap", "get_engine", "shutdown", "__version__"]
