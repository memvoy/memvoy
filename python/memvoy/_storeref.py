"""`store.ref`: the natural key of a memory store, shared by the SDK and the connectors (design 5.5,
DECISIONS 2026-12-15). Exact rules and golden vectors: testdata/vectors/README.md, store_ref/.

    store.ref = <provider> ":" <host keyed hash of the endpoint> ":" <native keyed hash of the collection>

The endpoint is one of `<host>:<port>/<dbname>`, `<host>:<port>`, `path:<abs>`, `default` or
`unparsed`. Parsing is a strict, documented subset of libpq and URL syntax. It never raises and never
echoes its input: anything outside the subset gives `unparsed` and one fixed warning per process.

The agent and a connector can reach one database under different hostnames (localhost vs a compose
service name) and so compute different refs. Set MEMVOY_STORE_REF (and the connector's equivalent)
when that happens: either one computed ref for every store, or `collection=ref` pairs separated by
commas.
"""

from __future__ import annotations

import contextlib
import logging
import ntpath
import os
import posixpath
import re
from collections.abc import Mapping

from ._errors import HashInputError
from ._keys import Hasher

logger = logging.getLogger(__name__)

REF_TOKEN = re.compile(r"[\x21-\x7e]{1,256}")  # defs.json ref_token
_PROVIDER = re.compile(r"[a-z0-9_]{1,32}")
_HASH = r"k[1-9][0-9]{0,3}:[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]"  # 32 bytes, canonical base64url
REF_SHAPE = re.compile(rf"[a-z0-9_]{{1,32}}:{_HASH}:{_HASH}")
_PAIR_KEY = re.compile(r"[\x21-\x7e]{1,128}")
_DIGITS = re.compile(r"[0-9]+")
_HEX2 = re.compile(r"[0-9A-Fa-f]{2}")
_IPV6 = re.compile(r"[0-9A-Fa-f:.]+")
_SCHEME = re.compile(r"[A-Za-z][A-Za-z0-9+.-]*")
_DRIVE = re.compile(r"[A-Za-z]:[\\/]")
_UPPER_ASCII = {c: c + 32 for c in range(ord("A"), ord("Z") + 1)}
_LIBPQ_SPACE = " \t\n\v\f\r"  # C isspace()
_PG_URI_PREFIXES = ("postgresql://", "postgres://")

_TEXT_FIELDS = ("connection_string", "url", "host", "port", "dbname", "user", "path", "machine")
_GIT_INSTALL_FIELDS = ("path", "machine")  # read only by _git_install_endpoint
PG_DEFAULT_PORT = "5432"
QDRANT_DEFAULT_PORT = "6333"
DEFAULT_COLLECTION = "mem0"
GIT_COLLECTION = "files"
_GIT_DEFAULT_PORTS = {
    "https": "443",
    "http": "80",
    "ssh": "22",
    "git+ssh": "22",
    "ssh+git": "22",
    "git": "9418",
}
DEFAULT = "default"
UNPARSED = "unparsed"
MEM0_PLATFORM = "mem0_platform"  # hosted Mem0 (Mem0 Platform, `MemoryClient`)
MEM0_PLATFORM_HOST = "https://api.mem0.ai"  # MemoryClient's default base URL
CLAUDE_MEMORY = "claude_memory"  # a Claude Code auto-memory directory (memvoy-hook, ask e8578aae)
CLAUDE_MEMORY_COLLECTION = "memory"  # not git's "files": a files= override names the repository only
_HTTP_DEFAULT_PORTS = {"https": "443", "http": "80"}


class _Unparsed(Exception):
    """Internal: the input is outside the documented subset. Carries no message."""


class StoreRefOverride:
    """Parsed MEMVOY_STORE_REF: one ref for all stores, or refs by collection name."""

    def __init__(self, single: str | None = None, by_collection: Mapping[str, str] | None = None) -> None:
        self.single = single
        self.by_collection = dict(by_collection or {})

    def get(self, collection: str) -> str | None:
        return self.by_collection.get(collection, self.single)


def parse_override(text: str) -> StoreRefOverride | None:
    """`ref` or `collection=ref[,collection=ref...]`, where every ref has the computed shape.

    One trailing newline is dropped; any other whitespace makes the text invalid. None when invalid
    (the caller warns or raises with a fixed message)."""
    if not isinstance(text, str):
        return None
    if text.endswith("\n"):
        text = text[:-1]
    if REF_SHAPE.fullmatch(text):
        return StoreRefOverride(single=text)
    pairs: dict[str, str] = {}
    for item in text.split(","):
        name, sep, ref = item.partition("=")
        if not sep or not _PAIR_KEY.fullmatch(name) or not REF_SHAPE.fullmatch(ref) or name in pairs:
            return None
        pairs[name] = ref
    return StoreRefOverride(by_collection=pairs)


# --- config access -------------------------------------------------------------------------------

_BAD = object()  # a config attribute that raised when read


def _field(config: object, name: str) -> object:
    try:
        if isinstance(config, Mapping):
            return config.get(name)
        return getattr(config, name, None)
    except Exception:  # noqa: BLE001 - a config object's property must not break the store call
        return _BAD


def _opt_str(value: object) -> str | None:
    """None for an absent or empty value, the string itself, or _Unparsed for anything else."""
    if value is None or value == "":
        return None
    if isinstance(value, str):
        return value
    raise _Unparsed


# --- shared pieces -------------------------------------------------------------------------------


def _port(value: object) -> str | None:
    """Canonical decimal port 1-65535 from an int or an ASCII digit string; None when absent."""
    if value is None or value == "":
        return None
    if isinstance(value, int) and not isinstance(value, bool):
        digits = str(value) if value > 0 else ""
    elif isinstance(value, str) and _DIGITS.fullmatch(value):
        digits = value.lstrip("0")
    else:
        raise _Unparsed
    if not digits or len(digits) > 5 or int(digits) > 65535:
        raise _Unparsed
    return digits


def _host(host: str) -> str:
    """Host as it appears in the endpoint: a Unix socket directory (leading "/") is kept exact;
    otherwise one trailing dot is dropped and ASCII A-Z lowercased, and an IPv6 literal bracketed."""
    if "," in host:  # libpq multi-host
        raise _Unparsed
    if host.startswith("/"):
        return host
    host = (host[:-1] if host.endswith(".") else host).translate(_UPPER_ASCII)
    if not host:
        raise _Unparsed
    return f"[{host}]" if ":" in host else host


def _check_utf8(text: str) -> None:
    try:
        text.encode("utf-8")
    except UnicodeEncodeError:  # lone surrogate
        raise _Unparsed from None


def _pct_decode(text: str) -> str:
    """Strict percent-decoding: every % starts a two-hex-digit escape and the bytes are UTF-8."""
    if "%" not in text:
        _check_utf8(text)
        return text
    out = bytearray()
    i = 0
    while i < len(text):
        if text[i] == "%":
            if not _HEX2.fullmatch(text[i + 1 : i + 3]):
                raise _Unparsed
            out.append(int(text[i + 1 : i + 3], 16))
            i += 3
        else:
            out += text[i].encode("utf-8")  # a lone surrogate raises UnicodeEncodeError -> unparsed
            i += 1
    try:
        return out.decode("utf-8")
    except UnicodeDecodeError:
        raise _Unparsed from None


def _authority(rest: str) -> tuple[str | None, str | None, str | None, str]:
    """Split `[userinfo@]host[:port]<tail>`: authority ends at the first / ? #, userinfo at its last @.
    Returns (user or None, host or None, port text or None, tail); the user (before the first : of
    the userinfo) is strictly percent-decoded, the password never read; the caller checks the port. An @ in
    the tail means an unencoded / ? or # inside a password, so the whole string is unparsed."""
    found = [i for i in (rest.find(c) for c in "/?#") if i >= 0]
    end = min(found, default=len(rest))
    auth, tail = rest[:end], rest[end:]
    if "@" in tail:
        raise _Unparsed
    userinfo, at, hostport = auth.rpartition("@")
    user = _pct_decode(userinfo.partition(":")[0]) if at else None
    if hostport.startswith("["):
        close = hostport.find("]")
        host, after = hostport[1:close], hostport[close + 1 :]
        if close < 0 or not _IPV6.fullmatch(host) or (after and not after.startswith(":")):
            raise _Unparsed
        port = after[1:] if after else None
    else:
        host, colon, port_text = hostport.partition(":")
        if ":" in port_text:
            raise _Unparsed
        host = _pct_decode(host)
        port = port_text if colon else None
    return user or None, host or None, port, tail


# --- pgvector ------------------------------------------------------------------------------------


def _pg_uri(dsn: str) -> dict[str, str]:
    if "#" in dsn:
        raise _Unparsed
    rest = dsn.split("://", 1)[1]
    user, host, port, tail = _authority(rest)
    out: dict[str, str] = {}
    if user is not None:
        out["user"] = user
    if host is not None:
        out["host"] = host
    if port is not None:
        out["port"] = port
    path, _, query = tail.partition("?")
    if path.startswith("/") and len(path) > 1:
        out["dbname"] = _pct_decode(path[1:])
    if query:
        for param in query.split("&"):
            key, eq, value = param.partition("=")
            if not eq:
                raise _Unparsed
            key, value = _pct_decode(key), _pct_decode(value)
            if key in ("host", "port", "dbname", "user"):
                out[key] = value
    return out


def _pg_keyword_value(dsn: str) -> dict[str, str]:
    """libpq keyword/value syntax: `key = value` separated by whitespace; a value is either single
    quoted (backslash escapes any character) or runs to the next whitespace (backslash escapes too)."""
    out: dict[str, str] = {}
    i, n = 0, len(dsn)
    while True:
        while i < n and dsn[i] in _LIBPQ_SPACE:
            i += 1
        if i == n:
            return out
        start = i
        while i < n and dsn[i] != "=" and dsn[i] not in _LIBPQ_SPACE:
            i += 1
        key = dsn[start:i]
        while i < n and dsn[i] in _LIBPQ_SPACE:
            i += 1
        if not key or i == n or dsn[i] != "=":
            raise _Unparsed
        i += 1
        while i < n and dsn[i] in _LIBPQ_SPACE:
            i += 1
        value: list[str] = []
        if i < n and dsn[i] == "'":
            i += 1
            while True:
                if i == n:
                    raise _Unparsed  # unterminated quote
                if dsn[i] == "'":
                    i += 1
                    break
                if dsn[i] == "\\":
                    i += 1
                    if i == n:
                        raise _Unparsed
                value.append(dsn[i])
                i += 1
        else:
            while i < n and dsn[i] not in _LIBPQ_SPACE:
                if dsn[i] == "\\":
                    i += 1
                    if i == n:
                        raise _Unparsed
                value.append(dsn[i])
                i += 1
        out[key] = "".join(value)


def _pg_endpoint(config: object) -> str:
    dsn = _opt_str(_field(config, "connection_string"))
    if dsn is not None:
        is_uri = dsn.startswith(_PG_URI_PREFIXES)
        kv = _pg_uri(dsn) if is_uri else _pg_keyword_value(dsn)
        host = kv.get("host") or (None if is_uri else kv.get("hostaddr")) or None
        port, dbname, user = kv.get("port"), kv.get("dbname") or None, kv.get("user") or None
        if dbname is not None and ("=" in dbname or dbname.startswith(_PG_URI_PREFIXES)):
            raise _Unparsed  # libpq would expand it as a second connection string
    else:
        if _field(config, "connection_pool") is not None:
            return DEFAULT  # a pool object hides its address: set MEMVOY_STORE_REF
        host = _opt_str(_field(config, "host"))
        port = _field(config, "port")  # type: ignore[assignment]
        dbname = _opt_str(_field(config, "dbname"))
        user = _opt_str(_field(config, "user"))
    port_text = _port(port) or PG_DEFAULT_PORT
    return f"{_host(host or 'localhost')}:{port_text}/{dbname or user or 'postgres'}"


# --- qdrant --------------------------------------------------------------------------------------


def _qdrant_endpoint(config: object) -> str:
    if _field(config, "client") is not None:
        return DEFAULT  # a client object hides its address (and Mem0 still defaults path): set an override
    url = _opt_str(_field(config, "url"))
    if url is not None:
        scheme, sep, rest = url.partition("://")
        if not sep:
            rest = url  # scheme-less: host:port
        elif not _SCHEME.fullmatch(scheme):
            raise _Unparsed
        _, host, port, _ = _authority(rest)
        if host is None:
            raise _Unparsed
        return f"{_host(host)}:{_port(port) or QDRANT_DEFAULT_PORT}"
    host = _opt_str(_field(config, "host"))
    if host is not None:
        return f"{_host(host)}:{_port(_field(config, 'port')) or QDRANT_DEFAULT_PORT}"
    path = _opt_str(_field(config, "path"))
    if path is not None:
        return "path:" + os.path.abspath(path)
    return DEFAULT


# --- mem0_platform -------------------------------------------------------------------------------


def _project_id(config: object) -> str | None:
    value = _field(config, "project_id")
    return value if isinstance(value, str) and value else None


def _mem0_platform_endpoint(config: object) -> str:
    """`<host>:<port>` of the client's base URL (`host`, default https://api.mem0.ai). The scheme is
    `https` (443) or `http` (80), any case; without `://` the text is an authority alone (port 443).
    The path, query and userinfo are dropped. Without a project id (absent, empty or not a string) the
    endpoint is `unparsed` (fail closed): a guessed default would merge every such project into one store."""
    if _project_id(config) is None:
        raise _Unparsed
    url = _opt_str(_field(config, "host")) or MEM0_PLATFORM_HOST
    scheme, sep, rest = url.partition("://")
    if sep:
        default_port = _HTTP_DEFAULT_PORTS.get(scheme.translate(_UPPER_ASCII))
        if default_port is None:
            raise _Unparsed
    else:
        rest, default_port = url, _HTTP_DEFAULT_PORTS["https"]
    _, host, port, _ = _authority(rest)
    if host is None:
        raise _Unparsed
    return f"{_host(host)}:{_port(port) or default_port}"


# --- Claude Code auto memory ----------------------------------------------------------------------


_MACHINE = re.compile(r"[0-9a-f]{32}")  # the hook's install id (_auto_hook.machine_id)
_UNC = re.compile(r"[\\/]{2}[^\\/]")


def _local_path(path: str) -> str:
    """The directory, normalized the same way on every platform. A POSIX path (starts with "/") by
    posixpath.normpath, which keeps a leading "//" and collapses "///" to "/". A Windows drive path or
    UNC path (backslashes, as os.path.realpath gives them there; a leading \\\\?\\ dropped) by
    ntpath.normpath, the drive letter lowercased. Anything else is unparsed."""
    if path.startswith("/"):
        return posixpath.normpath(path)
    if path.startswith("\\\\?\\UNC\\"):
        path = "\\\\" + path[8:]
    elif path.startswith("\\\\?\\") and _DRIVE.match(path, 4):
        path = path[4:]
    if _DRIVE.match(path):
        return path[0].lower() + ntpath.normpath(path)[1:]
    if _UNC.match(path) and path[2] not in "?.":  # \\?\ or \\.\ forms not handled above
        return ntpath.normpath(path)
    raise _Unparsed


def _claude_memory_endpoint(config: object) -> str:
    """`<machine>:path:<dir>`: the hook's install id on this machine (32 lowercase hex, random, kept in
    the spill directory, so a hostname change never starts a new store and two machines never share
    one) and the directory's absolute path (`_local_path`). Never holds a store's text."""
    machine, path = _field(config, "machine"), _field(config, "path")
    if not isinstance(machine, str) or not _MACHINE.fullmatch(machine) or not isinstance(path, str):
        raise _Unparsed
    return f"{machine}:path:{_local_path(path)}"


# --- git ----------------------------------------------------------------------------------------


def _git_path(path: str) -> str:
    """`owner/repo` from a URL or scp path: empty segments dropped, one `.git` suffix dropped."""
    parts = [seg for seg in path.split("/") if seg]
    if parts and parts[-1].endswith(".git"):
        parts[-1] = parts[-1][:-4]
    if not parts or any(seg in ("", ".", "..") for seg in parts):
        raise _Unparsed
    return "/".join(parts)


def _git_install_endpoint(config: object) -> str:
    """`<machine>:path:<common git dir>`: memvoy-hook's install id (`machine`) and the repository's
    common git dir (`path`), so worktrees of one repository share a store and no two repositories do.
    The endpoint of a repository with no origin, or an origin outside the documented forms."""
    machine, path = _field(config, "machine"), _field(config, "path")
    if not isinstance(machine, str) or not _MACHINE.fullmatch(machine) or not isinstance(path, str):
        raise _Unparsed
    _check_utf8(path)
    return f"{machine}:path:{_local_path(path)}"


def _git_endpoint(config: object) -> str:
    """`<host>[:port]/<path>` for a remote, `path:<abs>` for a local repo; no URL, or one outside these
    forms, is unparsed here (`endpoint` then tries `_git_install_endpoint`, never `default`).
    The user and password are dropped (the password is never read), as is a scheme's default port. A
    local path (`/...`, `file:///...`, a Windows drive or UNC path, `file:///C:/...`) is normalized by
    `_local_path`, the same on every platform."""
    url = _opt_str(_field(config, "url"))
    if url is None:
        raise _Unparsed
    scheme, sep, rest = url.partition("://")
    if sep:
        scheme = scheme.translate(_UPPER_ASCII)
        if scheme == "file":
            if not rest.startswith("/"):
                raise _Unparsed  # file://host/... names another machine
            decoded = _pct_decode(rest)
            if _DRIVE.match(decoded, 1):  # file:///C:/repo
                decoded = decoded[1:]
            return "path:" + _local_path(decoded)
        default_port = _GIT_DEFAULT_PORTS.get(scheme)
        if default_port is None:
            raise _Unparsed
        _, host, port, tail = _authority(rest)
        if host is None:
            raise _Unparsed
        port_text = _port(port) or default_port
        hostport = _host(host) if port_text == default_port else f"{_host(host)}:{port_text}"
        found = [i for i in (tail.find("?"), tail.find("#")) if i >= 0]
        return f"{hostport}/{_git_path(tail[: min(found, default=len(tail))])}"
    if url.startswith("/") or _DRIVE.match(url) or url.startswith("\\\\"):
        return "path:" + _local_path(url)  # a Windows drive path (C:\repo) is local, not scp host "c"
    hostpart, colon, path = url.partition(":")
    if not colon or "/" in hostpart or hostpart.startswith("["):
        raise _Unparsed  # a relative path, or an scp form this subset does not cover
    host = hostpart.rpartition("@")[2]
    if not host or "@" in path:  # `user:password@host:path` is not scp syntax
        raise _Unparsed
    return f"{_host(host)}/{_git_path(path)}"


# --- public --------------------------------------------------------------------------------------

_warned = False


def _warn_unparsed() -> None:
    global _warned
    if not _warned:
        _warned = True
        logger.warning("memvoy: store address not recognised, store ref uses 'unparsed' (reported once)")


def provider_name(provider: object) -> str:
    prov = provider.lower() if isinstance(provider, str) else ""
    return prov if _PROVIDER.fullmatch(prov) else "other"


def endpoint(provider: str, config: object) -> str:
    """The plain endpoint string that is hashed; never sent, logged or raised."""
    try:
        if provider in ("pgvector", "qdrant", "git", MEM0_PLATFORM, CLAUDE_MEMORY):
            # Any value that is not valid Unicode, read or not. Not git's install fields: only its
            # fallback reads them (and checks them), so a parsed origin wins whatever they hold.
            skip = _GIT_INSTALL_FIELDS if provider == "git" else ()
            for name in _TEXT_FIELDS:
                if name in skip:
                    continue
                value = _field(config, name)
                if isinstance(value, str):
                    _check_utf8(value)
        if provider == "pgvector":
            text = _pg_endpoint(config)
        elif provider == "qdrant":
            text = _qdrant_endpoint(config)
        elif provider == "git":
            text = _git_endpoint(config)
        elif provider == MEM0_PLATFORM:
            text = _mem0_platform_endpoint(config)
        elif provider == CLAUDE_MEMORY:
            text = _claude_memory_endpoint(config)
        else:
            return DEFAULT
        _check_utf8(text)
        return text
    except Exception:  # noqa: BLE001 - _Unparsed, or anything unexpected: never raise, never echo
        if provider == "git":  # no origin, or one outside the forms: this install's own store
            with contextlib.suppress(Exception):
                return _git_install_endpoint(config)
        _warn_unparsed()
        return UNPARSED


def collection_name(config: object, provider: str = "") -> str:
    """`collection_name`; for hosted Mem0 the project id (`project_id`), which names the store, and
    `unparsed` without one (never the default collection: see `_mem0_platform_endpoint`)."""
    if provider == MEM0_PLATFORM:
        return _project_id(config) or UNPARSED
    if provider == CLAUDE_MEMORY:  # always: the directory is the store
        return CLAUDE_MEMORY_COLLECTION
    name = _field(config, "collection_name")
    if isinstance(name, str) and name:
        return name
    return GIT_COLLECTION if provider == "git" else DEFAULT_COLLECTION


def collection_hash(hasher: Hasher, name: str) -> str:
    """The collection part of every computed ref: always the native keyed hash, never the plain name."""
    try:
        return hasher.native(name)
    except HashInputError:  # lone surrogate
        return hasher.native(UNPARSED)


def store_ref(provider: str, config: object, hasher: Hasher, override: StoreRefOverride | None = None) -> str:
    """The store ref for a Mem0 `vector_store` (provider name and its config object or dict), for
    a git repository (provider "git", config {"url": <origin remote URL or None>}), for a hosted
    Mem0 project (provider "mem0_platform", config a `MemoryClient` or {"host", "project_id"}), or for
    a Claude Code auto-memory directory (provider "claude_memory", config {"machine", "path"})."""
    prov = provider_name(provider)
    name = collection_name(config, prov)
    if override is not None:
        forced = override.get(name)
        if forced is not None:
            return forced
    return f"{prov}:{hasher.host_exact(endpoint(prov, config))}:{collection_hash(hasher, name)}"


SIDE_KINDS = frozenset({"mem0_entities", "mem0_history", "mem0_messages"})  # defs.json store_kind


def side_ref(kind: str, main_ref: str) -> str:
    """A side copy's ref (memvoy#108): the main store's ref with the side kind in place of the
    provider, `<side kind>:<main host_hash>:<main collection_hash>`. Overrides have the computed
    shape too, so every main ref has one. ValueError (fixed message) for anything else."""
    if kind not in SIDE_KINDS or not isinstance(main_ref, str) or not REF_SHAPE.fullmatch(main_ref):
        raise ValueError("not a side kind and a computed store ref")
    return kind + main_ref[main_ref.index(":") :]
