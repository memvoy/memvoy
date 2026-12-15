"""`store.ref`: the natural key of a memory store, shared by the SDK and the connectors (design 5.5,
DECISIONS 2026-12-15). Exact rules and golden vectors: testdata/vectors/README.md, store_ref/.

    store.ref = <provider> ":" <host-purpose keyed hash of the endpoint> ":" <collection>

The agent and a connector can reach one database under different hostnames (localhost vs a compose
service name) and so compute different refs. Set MEMVOY_STORE_REF (and the connector's equivalent)
when that happens: either one ref for every store, or `collection=ref` pairs separated by commas.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from urllib.parse import unquote, urlsplit

from ._keys import Hasher

REF_TOKEN = re.compile(r"[\x21-\x7e]{1,256}")  # defs.json ref_token
_PROVIDER = re.compile(r"[a-z0-9_]{1,32}")
_COLLECTION = re.compile(r"[\x21-\x7e]{1,128}")
PG_DEFAULT_PORT = 5432
QDRANT_DEFAULT_PORT = 6333


class StoreRefOverride:
    """Parsed MEMVOY_STORE_REF: one ref for all stores, or refs by collection name."""

    def __init__(self, single: str | None = None, by_collection: Mapping[str, str] | None = None) -> None:
        self.single = single
        self.by_collection = dict(by_collection or {})

    def get(self, collection: str) -> str | None:
        return self.by_collection.get(collection, self.single)


def parse_override(text: str) -> StoreRefOverride | None:
    """`ref` or `collection=ref[,collection=ref...]`; None when malformed (the caller warns)."""
    text = text.strip()
    if not text:
        return StoreRefOverride()
    if "=" not in text:
        return StoreRefOverride(single=text) if REF_TOKEN.fullmatch(text) and "," not in text else None
    pairs: dict[str, str] = {}
    for item in text.split(","):
        name, sep, ref = item.strip().partition("=")
        bad_ref = not REF_TOKEN.fullmatch(ref) or "=" in ref
        if not sep or not _COLLECTION.fullmatch(name) or bad_ref or name in pairs:
            return None
        pairs[name] = ref
    return StoreRefOverride(by_collection=pairs)


def _field(config: object, name: str) -> object:
    if isinstance(config, Mapping):
        return config.get(name)
    return getattr(config, name, None)


def _host_port(host: str, port: object) -> str:
    host = host.lower()
    if ":" in host:  # IPv6 literal
        host = f"[{host}]"
    return f"{host}:{port}"


def _pg_endpoint(config: object) -> str:
    dsn = _field(config, "connection_string")
    if isinstance(dsn, str) and dsn:
        if "://" in dsn:
            parts = urlsplit(dsn)
            host = unquote(parts.hostname or "localhost")
            port = parts.port or PG_DEFAULT_PORT
            dbname = unquote(parts.path.lstrip("/")) or "postgres"
        else:  # libpq key=value form
            kv = {k: v for k, _, v in (item.partition("=") for item in dsn.split())}
            host = kv.get("host") or "localhost"
            port = int(kv.get("port") or PG_DEFAULT_PORT)
            dbname = kv.get("dbname") or "postgres"
        return f"{_host_port(host, port)}/{dbname}"
    if _field(config, "connection_pool") is not None:
        return "default"  # a pool object hides its address: set MEMVOY_STORE_REF
    f_host, f_port, f_db = _field(config, "host"), _field(config, "port"), _field(config, "dbname")
    host = f_host if isinstance(f_host, str) and f_host else "localhost"
    port = f_port if isinstance(f_port, int) and not isinstance(f_port, bool) else PG_DEFAULT_PORT
    dbname = f_db if isinstance(f_db, str) and f_db else "postgres"
    return f"{_host_port(host, port)}/{dbname}"


def _qdrant_endpoint(config: object) -> str:
    url = _field(config, "url")
    if isinstance(url, str) and url:
        parts = urlsplit(url)
        return _host_port(parts.hostname or "localhost", parts.port or QDRANT_DEFAULT_PORT)
    host = _field(config, "host")
    if isinstance(host, str) and host:
        q_port = _field(config, "port")
        return _host_port(
            host, q_port if isinstance(q_port, int) and not isinstance(q_port, bool) else QDRANT_DEFAULT_PORT
        )
    path = _field(config, "path")
    return f"path:{path}" if isinstance(path, str) and path else "default"


def endpoint(provider: str, config: object) -> str:
    """The plain endpoint string that is hashed; never sent."""
    if provider == "pgvector":
        return _pg_endpoint(config)
    if provider == "qdrant":
        return _qdrant_endpoint(config)
    return "default"


def store_ref(provider: str, config: object, hasher: Hasher, override: StoreRefOverride | None = None) -> str:
    """The store ref for a Mem0 `vector_store` (provider name and its config object or dict)."""
    raw_collection = _field(config, "collection_name")
    collection_name = raw_collection if isinstance(raw_collection, str) and raw_collection else "mem0"
    if override is not None:
        forced = override.get(collection_name)
        if forced is not None:
            return forced
    prov = provider.lower() if isinstance(provider, str) else ""
    prov = prov if _PROVIDER.fullmatch(prov) else "other"
    collection = collection_name if _COLLECTION.fullmatch(collection_name) else hasher.native(collection_name)
    return f"{prov}:{hasher.host(endpoint(prov, config))}:{collection}"
