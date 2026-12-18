"""SDK settings from MEMVOY_* environment variables, overridden by `memvoy.configure()` (design 9.1).

If the endpoint, token or hash key is missing or malformed, the SDK logs one warning and becomes a
pass-through; nothing here raises into the caller.

Agent file (`_agentfile`, identity step 1): when neither MEMVOY_TOKEN nor configure(token=) is set and
an agent file is found, the file is one unit: endpoint, token, hash key, TLS CA and agent name all come
from it, and env or configure() values for those are ignored (one warning naming the settings), so a
token and a hash key from different places are never mixed. The agent name is pinned: every event
carries it, whatever memvoy.agent(), a store call or OTel say. A file that exists but is refused
(permissions, owner, format) disables the SDK; it never falls back to the environment. Tuning settings
still come from env/configure(). The file is read when the settings are loaded: a new token needs a
restart. A malformed tuning value (sizes, timeouts) falls back
to its default with a warning. Log lines name settings and reason codes only, never values (design 9.7).
"""

from __future__ import annotations

import logging
import os
import re
import threading
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import NoReturn
from urllib.parse import urlsplit

from . import _agentfile, _text
from ._errors import InvalidHashKeyError
from ._keys import Hasher, HashKey, parse_hash_key
from ._storeref import StoreRefOverride, parse_override

logger = logging.getLogger(__name__)

AUTO_HOOKS = frozenset({"mem0", "agentcore", "otel"})
MAX_BATCH_EVENTS = 500  # schemas/v1/batch.json maxItems
_AGENT_NAME = re.compile(r"[A-Za-z0-9_.:-]{1,128}")  # schemas/v1/defs.json agent_name
_TOKEN = re.compile(r"[\x21-\x7e]{1,4096}")  # one printable ASCII word, safe in an HTTP header
_LOOPBACK = frozenset({"localhost", "127.0.0.1", "::1"})
_TRUE = frozenset({"1", "true", "yes", "on"})
_FALSE = frozenset({"0", "false", "no", "off", ""})

# Tuning knobs: name -> (env var, default, minimum, maximum)
_INTS: dict[str, tuple[str, int, int, int]] = {
    "queue_events": ("MEMVOY_QUEUE_EVENTS", 10_000, 1, 10_000_000),
    "batch_events": ("MEMVOY_BATCH_EVENTS", 100, 1, MAX_BATCH_EVENTS),
    "flush_ms": ("MEMVOY_FLUSH_MS", 200, 1, 60_000),
    "spill_max_mb": ("MEMVOY_SPILL_MAX_MB", 100, 1, 1_024),
    "shutdown_ms": ("MEMVOY_SHUTDOWN_MS", 500, 0, 60_000),
}


class _NoSerialize:
    """Sentinel field: makes dataclasses.asdict/astuple (which deep-copy every field) raise."""

    __slots__ = ()

    def __deepcopy__(self, memo: object) -> NoReturn:
        raise TypeError("memvoy Settings hold secrets and cannot be copied or serialized")

    def __reduce__(self) -> NoReturn:
        raise TypeError("memvoy Settings hold secrets and cannot be copied or serialized")


@dataclass(frozen=True, slots=True)
class Settings:
    """Resolved settings. `enabled` is False when the SDK must stay a pure pass-through.

    Holds the ingest token and hash key, so every generic serialization path raises TypeError:
    pickle, copy, deepcopy, dataclasses.asdict/astuple and vars() (slots: no __dict__).
    """

    enabled: bool
    disabled_reason: str | None  # constant code, e.g. "missing_endpoint"; None when enabled
    endpoint: str | None
    token: str | None = field(repr=False)
    hash_key: HashKey | None = field(repr=False)
    old_hash_keys: tuple[HashKey, ...] = field(repr=False)
    hasher: Hasher | None = field(repr=False)
    agent: str | None
    auto: frozenset[str]
    source_metadata_key: str | None
    queue_events: int
    batch_events: int
    flush_ms: int
    spill_dir: str
    spill_max_mb: int
    shutdown_ms: int
    handle_sigterm: bool
    tls_ca: str | None
    tls_ca_pem: str | None = field(repr=False)  # the agent file's CA (PEM text), else None
    agent_pinned: bool  # the agent name comes from an agent file: every event carries it
    access_enforce: bool  # blocking required (agent file "access_enforce" or MEMVOY_ACCESS_ENFORCE)
    store_ref: StoreRefOverride | None  # MEMVOY_STORE_REF, set when agent and connector hosts differ
    _guard: _NoSerialize = field(default_factory=_NoSerialize, init=False, repr=False, compare=False)

    def __reduce__(self) -> NoReturn:
        raise TypeError("memvoy Settings hold secrets and cannot be copied or serialized")

    def __getstate__(self) -> NoReturn:
        raise TypeError("memvoy Settings hold secrets and cannot be copied or serialized")

    def __copy__(self) -> NoReturn:
        raise TypeError("memvoy Settings hold secrets and cannot be copied or serialized")

    def __deepcopy__(self, memo: object) -> NoReturn:
        raise TypeError("memvoy Settings hold secrets and cannot be copied or serialized")


def _default_spill_dir(env: Mapping[str, str]) -> str:
    cache = env.get("XDG_CACHE_HOME") or os.path.join(os.path.expanduser("~"), ".cache")
    return os.path.join(cache, "memvoy", "spill")


def _valid_endpoint(url: str) -> bool:
    try:
        parts = urlsplit(url)
        host = parts.hostname
        parts.port  # noqa: B018 - raises ValueError on a bad port
    except ValueError:
        return False
    if not host or parts.username or parts.password or parts.query or parts.fragment:
        return False
    # TLS everywhere (design 17.3); plain http only to this machine, for local tests.
    return parts.scheme == "https" or (parts.scheme == "http" and host in _LOOPBACK)


def _parse_bool(raw: str) -> bool | None:
    v = raw.strip().lower()
    return True if v in _TRUE else False if v in _FALSE else None


def _parse_int(raw: object, lo: int, hi: int) -> int | None:
    if isinstance(raw, bool):
        return None
    if isinstance(raw, int):
        n = raw
    elif isinstance(raw, str) and re.fullmatch(r"[0-9]{1,9}", raw.strip()):
        n = int(raw.strip())
    else:
        return None
    return n if lo <= n <= hi else None


def _parse_auto(raw: object) -> frozenset[str] | None:
    if isinstance(raw, str):
        items = [x.strip() for x in raw.split(",") if x.strip()]
    elif isinstance(raw, (list, tuple, set, frozenset)) and all(isinstance(x, str) for x in raw):
        items = list(raw)
    else:
        return None
    return frozenset(items) if set(items) <= AUTO_HOOKS else None


def resolve(env: Mapping[str, str], overrides: Mapping[str, object]) -> Settings:
    """Combine env and overrides (overrides win) into Settings. Logs at most one disabling warning
    plus one warning per malformed tuning value. Never raises for bad values."""

    def get(name: str, var: str) -> object:
        if name in overrides and overrides[name] is not None:
            return overrides[name]
        return env.get(var)

    def str_or_none(name: str, var: str) -> str | None:
        v = get(name, var)
        return v if isinstance(v, str) and v != "" else None

    def flag(name: str, var: str) -> bool:
        v = get(name, var)
        if v is None:
            return False
        parsed = v if isinstance(v, bool) else _parse_bool(v) if isinstance(v, str) else None
        if parsed is None:
            logger.warning("memvoy: ignoring malformed setting %s", var)
            return False
        return parsed

    ints: dict[str, int] = {}
    for name, (var, default, lo, hi) in _INTS.items():
        raw = get(name, var)
        value = default if raw is None or raw == "" else _parse_int(raw, lo, hi)
        if value is None:
            logger.warning("memvoy: ignoring malformed setting %s", var)
            value = default
        ints[name] = value

    auto_raw = get("auto", "MEMVOY_AUTO")
    auto = frozenset({"mem0"}) if auto_raw is None else _parse_auto(auto_raw)
    if auto is None:
        logger.warning("memvoy: ignoring malformed setting %s", "MEMVOY_AUTO")
        auto = frozenset({"mem0"})

    store_ref_raw = str_or_none("store_ref", "MEMVOY_STORE_REF")
    store_ref = parse_override(store_ref_raw) if store_ref_raw is not None else None
    if store_ref_raw is not None and store_ref is None:
        logger.warning("memvoy: ignoring malformed setting %s", "MEMVOY_STORE_REF")

    endpoint = str_or_none("endpoint", "MEMVOY_ENDPOINT")
    token = str_or_none("token", "MEMVOY_TOKEN")
    key_raw = str_or_none("hmac_key", "MEMVOY_HMAC_KEY")
    old_raw = get("hmac_keys_old", "MEMVOY_HMAC_KEYS_OLD")
    agent = str_or_none("agent", "MEMVOY_AGENT")
    tls_ca = str_or_none("tls_ca", "MEMVOY_TLS_CA")
    disabled = flag("disabled", "MEMVOY_DISABLED")

    access_raw = str_or_none("access_enforce", "MEMVOY_ACCESS_ENFORCE")
    access_enforce = access_raw == "required"
    if access_raw is not None and not access_enforce:
        logger.warning("memvoy: ignoring malformed setting %s", "MEMVOY_ACCESS_ENFORCE")

    reason: str | None = None
    tls_ca_pem: str | None = None
    pinned = False
    if token is not None and not disabled and _has_agent_file(env):
        # Env wins (decided), but an operator who enrolled and left an old token exported must know.
        logger.warning(
            "memvoy: MEMVOY_TOKEN or configure(token=) is set; ignoring the agent file "
            "(its pinned agent name and access_enforce)"
        )
    if token is None and not disabled:
        agent_file, file_reason = _agent_file(env)
        if file_reason is not None:
            reason = file_reason
        elif agent_file is not None:
            ignored = [v for n, v in _FILE_SETTINGS if get(n, v) not in (None, "")]
            if agent is not None and agent != agent_file.agent:
                ignored.append("MEMVOY_AGENT")
            if ignored:
                logger.warning("memvoy: agent file in use; ignoring %s", ", ".join(sorted(set(ignored))))
            endpoint, token, key_raw = agent_file.endpoint, agent_file.token, agent_file.hmac_key
            old_raw, tls_ca, tls_ca_pem = None, None, agent_file.tls_ca
            agent, pinned = agent_file.agent, True
            access_enforce = access_enforce or agent_file.access_enforce
            logger.info("memvoy: using the agent file of agent %s", agent)
    hash_key: HashKey | None = None
    old_keys: tuple[HashKey, ...] = ()
    if disabled:
        reason = "disabled"
    elif reason is not None:
        pass  # an agent file that exists but is refused
    elif endpoint is None:
        reason = "missing_endpoint"
    elif not _valid_endpoint(endpoint):
        reason = "malformed_endpoint"
    elif token is None:
        reason = "missing_token"
    elif not _TOKEN.fullmatch(token):
        reason = "malformed_token"
    elif key_raw is None:
        reason = "missing_hmac_key"
    elif agent is not None and not _AGENT_NAME.fullmatch(agent):
        reason = "malformed_agent"
    elif not _text.UNICODE_OK:
        reason = "unicode_version_mismatch"  # fingerprints would not match other SDKs
    else:
        try:
            hash_key = parse_hash_key(key_raw)
            if old_raw not in (None, ""):
                if not isinstance(old_raw, str):
                    raise InvalidHashKeyError("malformed mvk1 key")
                old_keys = tuple(parse_hash_key(k) for k in old_raw.split(","))
        except InvalidHashKeyError:
            hash_key, old_keys = None, ()
            reason = "malformed_hmac_key"

    if reason == "disabled":
        logger.info("memvoy: disabled by MEMVOY_DISABLED; hooks are pass-through")
    elif reason is not None:
        logger.warning("memvoy: SDK disabled (%s); hooks are pass-through", reason)

    enabled = reason is None
    return Settings(
        enabled=enabled,
        disabled_reason=reason,
        endpoint=endpoint if enabled else None,
        token=token if enabled else None,
        hash_key=hash_key,
        old_hash_keys=old_keys,
        hasher=Hasher(hash_key) if enabled and hash_key is not None else None,
        agent=agent if agent is not None and _AGENT_NAME.fullmatch(agent) else None,
        auto=auto,
        source_metadata_key=str_or_none("source_metadata_key", "MEMVOY_SOURCE_METADATA_KEY"),
        spill_dir=str_or_none("spill_dir", "MEMVOY_SPILL_DIR") or _default_spill_dir(env),
        handle_sigterm=flag("handle_sigterm", "MEMVOY_HANDLE_SIGTERM"),
        tls_ca=tls_ca,
        tls_ca_pem=tls_ca_pem if enabled else None,
        agent_pinned=pinned and enabled,
        access_enforce=access_enforce,
        store_ref=store_ref,
        **ints,
    )


# Settings an agent file supplies: (configure() name, env var). Set anyway, they are ignored.
_FILE_SETTINGS = (
    ("endpoint", "MEMVOY_ENDPOINT"),
    ("hmac_key", "MEMVOY_HMAC_KEY"),
    ("hmac_keys_old", "MEMVOY_HMAC_KEYS_OLD"),
    ("tls_ca", "MEMVOY_TLS_CA"),
)


def _has_agent_file(env: Mapping[str, str]) -> bool:
    try:
        return _agentfile.find(env) is not None
    except _agentfile.AgentFileError:
        return True  # several files: there is one to ignore


def _agent_file(env: Mapping[str, str]) -> tuple[_agentfile.AgentFile | None, str | None]:
    """(agent file, None), (None, None) when there is none, or (None, reason code) when one is refused."""
    try:
        found = _agentfile.find(env)
        if found is None:
            return None, None
        path, in_dir = found
        return _agentfile.load(path, pinned_name=in_dir), None
    except _agentfile.AgentFileError as exc:
        return None, str(exc)


_lock = threading.Lock()
_overrides: dict[str, object] = {}
_current: Settings | None = None


def load() -> Settings:
    """Read the environment (plus any configure() overrides) and make it current."""
    global _current
    with _lock:
        _current = resolve(os.environ, _overrides)
        return _current


def current() -> Settings:
    """The current settings; a plain global read after the first call (no lock on the hot path)."""
    s = _current
    return s if s is not None else load()


def configure(overrides: Mapping[str, object]) -> Settings:
    """Merge overrides (None values mean "not given") and re-resolve."""
    global _current
    with _lock:
        _overrides.update({k: v for k, v in overrides.items() if v is not None})
        _current = resolve(os.environ, _overrides)
        return _current


def reset_for_tests() -> None:
    global _current
    with _lock:
        _overrides.clear()
        _current = None
