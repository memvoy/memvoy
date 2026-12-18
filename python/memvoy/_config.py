"""SDK settings from MEMVOY_* environment variables, overridden by `memvoy.configure()` (design 9.1).

If the endpoint, token or hash key is missing or malformed, the SDK logs one warning and becomes a
pass-through; nothing here raises into the caller.

Agent file (`_agentfile`, identity step 1): when neither MEMVOY_TOKEN nor configure(token=) is set and
an agent file is found, the file is one unit: endpoint, token, hash key, TLS CA and agent name all come
from it, and env or configure() values for those are ignored (one warning naming the settings), so a
token and a hash key from different places are never mixed. The agent name is pinned: every event
carries it, whatever memvoy.agent(), a store call or OTel say. Several agent files (`Routing`): one
Settings per file, each a unit like the only one; an event goes to the file of its resolved agent name.
A file that exists but is refused (permissions, owner, format) disables the SDK, also when other files
are fine; it never falls back to the environment. Tuning settings
still come from env/configure(). The file is read when the settings are loaded: a new token needs a
restart. A malformed tuning value (sizes, timeouts) falls back
to its default with a warning. Log lines name settings and reason codes only, never values (design 9.7).
"""

from __future__ import annotations

import dataclasses
import logging
import os
import re
import threading
from collections.abc import Mapping
from dataclasses import dataclass, field
from types import MappingProxyType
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
    routing: Routing | None = field(default=None, repr=False, compare=False)  # several agent files
    _guard: _NoSerialize = field(default_factory=_NoSerialize, init=False, repr=False, compare=False)

    def __reduce__(self) -> NoReturn:
        raise TypeError("memvoy Settings hold secrets and cannot be copied or serialized")

    def __getstate__(self) -> NoReturn:
        raise TypeError("memvoy Settings hold secrets and cannot be copied or serialized")

    def __copy__(self) -> NoReturn:
        raise TypeError("memvoy Settings hold secrets and cannot be copied or serialized")

    def __deepcopy__(self, memo: object) -> NoReturn:
        raise TypeError("memvoy Settings hold secrets and cannot be copied or serialized")


@dataclass(frozen=True, slots=True)
class Routing:
    """Several agent files (DECISIONS 2026-12-16 Identity Q3): each event goes to the producer of the
    file named after its agent (design 9.2 resolution, with `name` as the MEMVOY_AGENT source); a name
    with no file goes to `default` and carries the default's name (as with one file); with no default
    it is not captured, but reported as a dropped seq (a gap) of the first file's producer. The top-level
    Settings are the default's (or disabled, "agent_file_no_default")."""

    name: str | None  # configure(agent=) or MEMVOY_AGENT: the name of an event no other source names
    agents: Mapping[str, Settings]  # agent name -> that file's settings (enabled, name pinned)
    default: Settings | None  # MEMVOY_AGENT's file
    # `agents` is in file name order: with no default, the first one's producer reports unrouted events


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

    if token is not None and not disabled and _has_agent_file(env):
        # Env wins (decided), but an operator who enrolled and left an old token exported must know.
        logger.warning(
            "memvoy: MEMVOY_TOKEN or configure(token=) is set; ignoring the agent file "
            "(its pinned agent name and access_enforce)"
        )
    common: dict[str, object] = {
        "auto": auto,
        "source_metadata_key": str_or_none("source_metadata_key", "MEMVOY_SOURCE_METADATA_KEY"),
        "spill_dir": str_or_none("spill_dir", "MEMVOY_SPILL_DIR") or _default_spill_dir(env),
        "handle_sigterm": flag("handle_sigterm", "MEMVOY_HANDLE_SIGTERM"),
        "store_ref": store_ref,
        **ints,
    }
    if disabled:
        return _disabled(common, "disabled", access_enforce)
    try:
        found = _agentfile.find(env) if token is None else None
        files = [_agentfile.load(path, pinned_name=found.in_dir) for path in found.paths] if found else []
    except _agentfile.AgentFileError as exc:  # a file that exists but is refused: never the environment
        return _disabled(common, str(exc), access_enforce)
    if found is None or not files:
        return _settings(
            common, endpoint, token, key_raw, old_raw, agent, tls_ca, None, False, access_enforce
        )
    ignored = [v for n, v in _FILE_SETTINGS if get(n, v) not in (None, "")]
    if agent is not None and len(files) == 1 and agent != files[0].agent:
        ignored.append("MEMVOY_AGENT")
    if ignored:
        logger.warning("memvoy: agent file in use; ignoring %s", ", ".join(sorted(set(ignored))))
    by_name: dict[str, Settings] = {}
    fallback: Settings | None = None
    for path, f in zip(found.paths, files, strict=True):
        s = _settings(
            common, f.endpoint, f.token, f.hmac_key, None, f.agent, None, f.tls_ca, True,
            access_enforce or f.access_enforce,
        )  # fmt: skip
        if not s.enabled:  # every file is strict (P6): one refused, none is used
            return s
        by_name[f.agent] = s
        if path == found.default:
            fallback = s
    if len(files) == 1:
        logger.info("memvoy: using the agent file of agent %s", files[0].agent)
        return by_name[files[0].agent]
    routing = Routing(
        name=agent if agent is not None and _AGENT_NAME.fullmatch(agent) else None,
        agents=MappingProxyType(by_name),
        default=fallback,
    )
    logger.info(
        "memvoy: using %d agent files (%s); default agent %s",
        len(files),
        ", ".join(by_name),
        fallback.agent if fallback is not None else "none",
    )
    if fallback is not None:
        return dataclasses.replace(fallback, routing=routing)
    return _disabled(common, "agent_file_no_default", access_enforce, routing)


def _settings(
    common: Mapping[str, object],
    endpoint: str | None,
    token: str | None,
    key_raw: str | None,
    old_raw: object,
    agent: str | None,
    tls_ca: str | None,
    tls_ca_pem: str | None,
    pinned: bool,
    access_enforce: bool,
) -> Settings:
    """Check one identity (endpoint, token, hash keys, agent name) and build its Settings."""
    reason: str | None = None
    hash_key: HashKey | None = None
    old_keys: tuple[HashKey, ...] = ()
    if endpoint is None:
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
            reason = "malformed_hmac_key"
    if reason is not None or hash_key is None:
        return _disabled(common, reason or "malformed_hmac_key", access_enforce, agent=agent, tls_ca=tls_ca)
    return Settings(
        enabled=True,
        disabled_reason=None,
        endpoint=endpoint,
        token=token,
        hash_key=hash_key,
        old_hash_keys=old_keys,
        hasher=Hasher(hash_key),
        agent=agent,
        tls_ca=tls_ca,
        tls_ca_pem=tls_ca_pem,
        agent_pinned=pinned,
        access_enforce=access_enforce,
        **common,  # type: ignore[arg-type]
    )


def _disabled(
    common: Mapping[str, object],
    reason: str,
    access_enforce: bool,
    routing: Routing | None = None,
    *,
    agent: str | None = None,
    tls_ca: str | None = None,
) -> Settings:
    """Pass-through settings, with one log line. With `routing` (several agent files and no default)
    only events of agents that have a file are captured, each with its file's settings."""
    if reason == "disabled":
        logger.info("memvoy: disabled by MEMVOY_DISABLED; hooks are pass-through")
    elif routing is None:
        logger.warning("memvoy: SDK disabled (%s); hooks are pass-through", reason)
    else:
        logger.warning(  # agent file names, never a user id
            "memvoy: several agent files and no MEMVOY_AGENT: events of agents without a file are "
            "reported as dropped, not captured; set MEMVOY_AGENT to one of: %s",
            ", ".join(routing.agents),
        )
    return Settings(
        enabled=False,
        disabled_reason=reason,
        endpoint=None,
        token=None,
        hash_key=None,
        old_hash_keys=(),
        hasher=None,
        agent=agent if agent is not None and _AGENT_NAME.fullmatch(agent) else None,
        tls_ca=tls_ca,
        tls_ca_pem=None,
        agent_pinned=False,
        access_enforce=access_enforce,
        routing=routing,
        **common,  # type: ignore[arg-type]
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
        return True  # unlistable or too many: there is one to ignore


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


def loaded() -> Settings | None:
    """The current settings if loaded, without loading them."""
    return _current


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
