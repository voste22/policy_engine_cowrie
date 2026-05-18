# SPDX-License-Identifier: BSD-3-Clause
# SPDX-FileCopyrightText: 2026 Steve Osoro
"""
Thin bridge called from patched Cowrie source sites (patch 02).

Each Cowrie patch site looks like:

    try:
        from policy_engine.hooks import on_<name>
        on_<name>(self, ...)
    except Exception:
        pass

The Cowrie patches contain *no policy logic* of their own — they only
forward to this module. All decisions and side-effects happen inside
Engine, which is itself wrapped in exception barriers. If the
policy_engine package is missing entirely (ImportError) the patched
site's `except Exception: pass` keeps Cowrie running.

The functions here are the named-hook surface. They never raise.
"""

from __future__ import annotations

from typing import Any

# We import lazily inside each function so that policy_engine.__init__
# can still import this module even before the engine has been bootstrapped.


def _get_engine() -> Any | None:
    try:
        from policy_engine import get_engine

        return get_engine()
    except Exception:
        return None


def on_connect(transport: Any) -> None:
    """SSH transport accepted a new connection. Called from
    HoneyPotSSHTransport.connectionMade after transportId is set."""
    engine = _get_engine()
    if engine is None:
        return
    try:
        engine.on_connect(transport)
    except Exception:
        # Engine has its own barrier; this catch is belt-and-braces.
        pass


def on_kex(transport: Any, hassh: str, hassh_algorithms: str) -> None:
    """SSH KEXINIT just produced a HASSH. Called from
    HoneyPotSSHTransport.ssh_KEXINIT (patch 01 stores them on the
    transport; this hook records them on the policy context)."""
    engine = _get_engine()
    if engine is None:
        return
    try:
        engine.on_kex(transport, hassh, hassh_algorithms)
    except Exception:
        pass


def on_auth(
    transport: Any,
    username: str | bytes,
    success: bool,
    src_ip: str,
) -> None:
    """Auth attempt finished. Called from
    HoneypotPasswordChecker.checkUserPass on both success and failure
    paths."""
    engine = _get_engine()
    if engine is None:
        return
    if isinstance(username, bytes):
        try:
            username = username.decode("utf-8", errors="replace")
        except Exception:
            username = "<undecodable>"
    try:
        engine.on_auth(transport, username, bool(success), src_ip)
    except Exception:
        pass


def on_command(protocol: Any, line: str) -> None:
    """Shell received a command line. Called from
    HoneyPotShell.lineReceived. `protocol` is the HoneyPotBaseProtocol
    instance owning the shell."""
    engine = _get_engine()
    if engine is None:
        return
    try:
        engine.on_command(protocol, line)
    except Exception:
        pass


def on_tunnel_request(
    avatar: Any,
    dst_ip: str,
    dst_port: int,
    src_ip: str,
    src_port: int,
) -> None:
    """direct-tcpip channel requested. Called from
    cowrieOpenConnectForwardingClient."""
    engine = _get_engine()
    if engine is None:
        return
    try:
        engine.on_tunnel_request(avatar, dst_ip, dst_port, src_ip, src_port)
    except Exception:
        pass


def on_session_close(transport: Any) -> None:
    """SSH transport closing. Called from
    HoneyPotSSHTransport.connectionLost."""
    engine = _get_engine()
    if engine is None:
        return
    try:
        engine.on_session_close(transport)
    except Exception:
        pass


def on_realm_request_avatar(server: Any, src_ip: Any) -> None:
    """Realm is about to build the avatar for an authenticated session.

    Called from HoneyPotRealm.requestAvatar (patch 03). `server` is the
    freshly-constructed CowrieServer; `src_ip` is the `mind` parameter
    which userauth.py passes as the source IP string.

    The engine applies the pinned persona (hostname, arch) on `server`
    so that all downstream commands and prompts see the chosen identity.
    """
    engine = _get_engine()
    if engine is None:
        return
    # Tolerate src_ip being a non-string mind argument (defensive).
    if not isinstance(src_ip, str):
        src_ip = getattr(src_ip, "host", None) or str(src_ip or "")
    try:
        engine.on_realm_request_avatar(server, src_ip or None)
    except Exception:
        pass


def on_file_download(event: dict[str, Any]) -> None:
    """Called by cowrie.output.policy_engine_observer for every
    cowrie.session.file_download (and .failed) event. P5 records the
    capture artifact; other policies can subscribe to file_download
    in the future."""
    engine = _get_engine()
    if engine is None:
        return
    try:
        engine.on_file_download(event)
    except Exception:
        pass


def get_persona_for_protocol(protocol: Any) -> Any | None:
    """Look up the active HostProfile from inside a patched Cowrie
    command. Returns None if the engine is absent, disabled, or has no
    pinned persona for the session.

    Used by patched uname.py / free.py to read coherent persona values
    instead of the upstream-Cowrie config defaults.
    """
    engine = _get_engine()
    if engine is None:
        return None
    try:
        return engine.get_persona_for_protocol(protocol)
    except Exception:
        return None


__all__ = [
    "on_connect",
    "on_kex",
    "on_auth",
    "on_command",
    "on_tunnel_request",
    "on_session_close",
    "on_realm_request_avatar",
    "on_file_download",
    "get_persona_for_protocol",
]
