"""Observation builders and the connector emitter (design 5.10, 10.1).

`Builder` turns what a connector read into wire events: it hashes text in memory with the same keyed
hashes as the SDK (`content_hash`, `fps`, native `{v, h}` pairs), so connector and SDK observations of
one memory join, and the text goes nowhere else. `Emitter` is the SDK producer (queue, sender, spill,
orphan upload) run as one connector instance: its own ingest token, producer id and seq, with
`producer.kind` "connector".
"""

from __future__ import annotations

import re
from collections.abc import Callable, Mapping
from datetime import datetime, timezone

from memvoy import _config, _events, _producer
from memvoy._keys import Hasher
from memvoy._version import __version__

from .contract import History, Observation, ObservationMode, Precision, Record, ScopeInfo

CONNECTORS_SDK = f"memvoy-connectors/{__version__}"
STORE_KINDS = frozenset({"mem0", "agentcore", "git", "langgraph", "graphiti"})  # defs.json store_kind
PERSONAL_AUTHORS = frozenset({"git", "mem0"})  # store_author is a keyed hash only (version.observed.json)
CONNECTOR_GAPS = frozenset({"stream_retention", "poll_window", "checkpoint_lost"})  # design 10.6
OBSERVATIONS = frozenset({"poll", "snapshot", "stream", "reconcile"})
PRECISIONS = frozenset({"exact", "coarse"})
HISTORIES = frozenset({"full", "partial", "none"})
REF_TOKEN = re.compile(r"[\x21-\x7e]{1,256}")  # defs.json ref_token
MAX_SCOPE_KEYS = 16  # defs.json scope maxProperties
_FRACTION = re.compile(r"\.([0-9]{1,6})(?=[+-]|$)")


def utc_ts(value: object) -> str | None:
    """A store timestamp as the wire `timestamp` (UTC, microseconds, Z), or None if it is not one.
    Mem0 writes local-offset ISO strings; a value without an offset is taken as UTC."""
    if isinstance(value, datetime):
        parsed = value
    elif isinstance(value, str) and 0 < len(value) <= 64:
        text = value[:-1] + "+00:00" if value.endswith(("Z", "z")) else value
        # Python 3.10 parses only 3 or 6 fraction digits.
        text = _FRACTION.sub(lambda m: "." + m.group(1).ljust(6, "0"), text, count=1)
        try:
            parsed = datetime.fromisoformat(text)
        except ValueError:
            return None
    else:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    try:
        return parsed.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    except (OverflowError, ValueError):
        return None


def _when(value: object) -> str:
    ts = utc_ts(value)
    if ts is None:
        raise ValueError("not a timestamp")
    return ts


def _check(value: str, allowed: frozenset[str], what: str) -> str:
    if value not in allowed:
        raise ValueError(f"unknown {what}")
    return value


class Builder:
    """Builds the five observation kinds for one store. Pure: no I/O, no emission.

    Raises ValueError for input that cannot be put on the wire (a native id that is empty or longer
    than 1,024 characters, an unknown enum value); the message never contains the value."""

    def __init__(
        self, hasher: Hasher, store_kind: str, store_ref: str, *, clock: Callable[[], str] | None = None
    ):
        if store_kind not in STORE_KINDS:
            raise ValueError("unknown store kind")
        if not REF_TOKEN.fullmatch(store_ref):
            raise ValueError("store ref is not a ref token")
        self.hasher = hasher
        self.store: dict[str, str] = {"kind": store_kind, "ref": store_ref}
        self._clock = clock or _events.now_ts

    def native(self, value: str) -> dict[str, str]:
        pair = _events.native(self.hasher, value)
        if pair is None or not isinstance(value, str):
            raise ValueError("native value must be a string of 1 to 1024 characters")
        return pair

    def scope(self, values: Mapping[str, str]) -> dict[str, dict[str, str]]:
        """Scope values as {v, h} pairs; keys that are not schema key names and empty or oversized
        values are left out (a scope is context, not identity)."""
        valid = {k: v for k, v in values.items() if isinstance(k, str) and _events.KEY_NAME.fullmatch(k)}
        return dict(list(_events.scope(self.hasher, dict(valid)).items())[:MAX_SCOPE_KEYS])

    def author(self, value: str | None) -> str | dict[str, str] | None:
        """`store_author`: a keyed hash for personal authors (git email, Mem0 attributed_to), a {v, h}
        pair otherwise (AgentCore strategy ids). The only place that picks the hash purpose."""
        if not isinstance(value, str) or not value:
            return None
        if self.store["kind"] in PERSONAL_AUTHORS:
            return self.hasher.native(value)
        return _events.native(self.hasher, value)

    def _event(self, kind: str) -> dict[str, object]:
        return {"kind": kind, "ts": self._clock(), "store": dict(self.store)}

    def version_observed(
        self,
        record: Record,
        *,
        observation: ObservationMode,
        precision: Precision,
        history: History,
        run: Mapping[str, str] | None = None,
    ) -> Observation:
        """`record.text` is hashed here (content hash and sentence fingerprints) and not kept."""
        native_id = self.native(record.native_id)
        event = self._event("version.observed")
        if run is not None:
            event["run"] = dict(run)
        scope = self.scope(record.scope)
        if scope:
            event["scope"] = scope
        event["native_id"] = native_id
        event["content_hash"] = self.hasher.content(record.text)
        fps = self.hasher.fingerprints(record.text)
        if fps:
            event["fps"] = fps
        ref = record.native_version_ref
        event["native_version_ref"] = ref if isinstance(ref, str) and REF_TOKEN.fullmatch(ref) else None
        event["store_ts"] = utc_ts(record.store_ts)
        event["store_author"] = self.author(record.store_author)
        event["observation"] = _check(observation, OBSERVATIONS, "observation")
        event["precision"] = _check(precision, PRECISIONS, "precision")
        event["history"] = _check(history, HISTORIES, "history")
        return Observation("version.observed", event, native_id["h"], native_id["v"])

    def record_absent(
        self,
        native_id: str,
        *,
        observation: ObservationMode,
        scope: Mapping[str, str] | None = None,
        store_ts: object = None,
    ) -> Observation:
        pair = self.native(native_id)
        event = self._event("record.absent")
        scoped = self.scope(scope or {})
        if scoped:
            event["scope"] = scoped
        event["native_id"] = pair
        event["observation"] = _check(observation, OBSERVATIONS, "observation")
        event["store_ts"] = utc_ts(store_ts)
        return Observation("record.absent", event, pair["h"], pair["v"])

    def store_observed(
        self, scope: ScopeInfo | None = None, *, manifest: Mapping[str, object] | None = None
    ) -> Observation:
        event = self._event("store.observed")
        if scope is not None:
            scoped = self.scope(scope.native)
            if scoped:
                event["scope"] = scoped
            if scope.est_count is not None and scope.est_count >= 0:
                event["est_count"] = scope.est_count
        if manifest is not None:
            event["manifest"] = dict(manifest)
        return Observation("store.observed", event)

    def reconcile_done(
        self,
        *,
        started_at: str | datetime,
        ended_at: str | datetime,
        seen: int,
        absent: int,
        scope: Mapping[str, str] | None = None,
        error: BaseException | None = None,
    ) -> Observation:
        event = self._event("reconcile.done")
        scoped = self.scope(scope or {})
        if scoped:
            event["scope"] = scoped
        event.update(
            {"started_at": _when(started_at), "ended_at": _when(ended_at), "seen": seen, "absent": absent}
        )
        event["status"] = "ok" if error is None else "error"
        if error is not None:
            event["error_class"] = _events.error_class(error)
        return Observation("reconcile.done", event)

    def gap(
        self,
        reason: str,
        *,
        count_exact: int | None = None,
        count_max: int | None = None,
        time_from: str | datetime | None = None,
        time_to: str | datetime | None = None,
    ) -> Observation:
        """A connector's own known loss (design 10.6). Times are ISO strings or datetimes (naive = UTC)."""
        event: dict[str, object] = {"kind": "gap", "ts": self._clock(), "source": "connector"}
        event["reason"] = _check(reason, CONNECTOR_GAPS, "gap reason")
        if count_exact is not None:
            event["count_exact"] = count_exact
        if count_max is not None:
            event["count_max"] = count_max
        if time_from is not None:
            event["time_from"] = _when(time_from)
        if time_to is not None:
            event["time_to"] = _when(time_to)
        return Observation("gap", event)


class Emitter:
    """One connector instance's producer: the SDK queue, sender, spill and orphan upload, with
    `producer.kind` "connector" and no process-wide state (several emitters share one process).

    Spill files go to `spill_dir`; a restarted instance with the same token uploads what a dead one
    left there. Raises ValueError (with a constant reason code) when the settings are unusable."""

    def __init__(
        self,
        *,
        endpoint: str,
        token: str,
        hmac_key: str,
        spill_dir: str,
        tls_ca: str | None = None,
        transport: _producer.HttpTransport | None = None,
    ) -> None:
        overrides: dict[str, object] = {
            "endpoint": endpoint,
            "token": token,
            "hmac_key": hmac_key,
            "spill_dir": spill_dir,
            "tls_ca": tls_ca,
        }
        settings = _config.resolve({}, overrides)
        if not settings.enabled or settings.hasher is None:
            raise ValueError(f"emitter settings unusable ({settings.disabled_reason})")
        self.hasher: Hasher = settings.hasher
        self._producer = _producer.Producer(
            settings, transport=transport, kind="connector", sdk=CONNECTORS_SDK
        )
        self._producer.start()

    def __repr__(self) -> str:
        return f"<Emitter producer={self._producer.id}>"

    @property
    def producer_id(self) -> str:
        return self._producer.id

    def capture(self, item: Observation | dict[str, object]) -> None:
        """Queue one built observation (it gets the next seq). Never blocks on the network."""
        event = item.event if isinstance(item, Observation) else item
        self._producer.capture(dict(event))

    def flush(self, timeout: float = 0.5) -> bool:
        """True when everything captured so far is accepted by the collector."""
        return self._producer.flush(timeout)

    def shutdown(self, timeout: float | None = None) -> None:
        self._producer.shutdown(timeout)

    def status(self) -> dict[str, object]:
        return self._producer.status()
