"""Observation builders and the connector emitter (design 5.10, 10.1).

`Builder` turns what a connector read into wire events: it hashes text in memory with the same keyed
hashes as the SDK (`content_hash`, `fps`, native `{v, h}` pairs), so connector and SDK observations of
one memory join, and the text goes nowhere else. `Emitter` is the SDK producer (queue, sender, spill,
orphan upload) run as one connector instance: its own ingest token, producer id and seq, with
`producer.kind` "connector".
"""

from __future__ import annotations

import re
from collections.abc import Callable, Mapping, Sequence
from datetime import datetime, timezone
from typing import cast

from memvoy import _config, _events, _keys, _producer
from memvoy._keys import Hasher
from memvoy._version import __version__

from .contract import PAUSE, UNKNOWN, History, Observation, ObservationMode, Precision, Record, ScopeInfo

CONNECTORS_SDK = f"memvoy-connectors/{__version__}"
STORE_KINDS = frozenset(
    {
        "mem0",
        "agentcore",
        "git",
        "langgraph",
        "graphiti",
        "mem0_entities",
        "mem0_history",
        "mem0_messages",
        "claude_memory",
    }
)  # defs.json store_kind
SIDE_STORE_KINDS = frozenset({"mem0_entities", "mem0_history", "mem0_messages"})  # need store.side_of
PERSONAL_AUTHORS = frozenset({"git", "mem0"})  # store_author is a keyed hash only (version.observed.json)
CONNECTOR_GAPS = frozenset({"stream_retention", "poll_window", "checkpoint_lost", "history_rewritten"})
OBSERVATIONS = frozenset({"poll", "snapshot", "stream", "reconcile"})
PRECISIONS = frozenset({"exact", "coarse"})
HISTORIES = frozenset({"full", "partial", "none"})
REF_TOKEN = re.compile(r"[\x21-\x7e]{1,256}")  # defs.json ref_token
MAX_SCOPE_KEYS = 16  # defs.json scope maxProperties
RUN_LINKS = frozenset({"explicit", "otel", "framework", "unattributed"})  # defs.json run.link_source
MAX_UINT53 = 2**53 - 1
MAX_DERIVED_FROM = 1000  # version.observed.json derived_from maxItems
# One accepted form on every Python version (3.11+ fromisoformat accepts more than 3.10's).
_ISO = re.compile(
    r"([0-9]{4}-[0-9]{2}-[0-9]{2})[Tt ]([0-9]{2}:[0-9]{2}:[0-9]{2})"
    r"(?:\.([0-9]{1,6}))?([Zz]|[+-][0-9]{2}:[0-9]{2})?"
)


def utc_ts(value: object) -> str | None:
    """A store timestamp as the wire `timestamp` (UTC, microseconds, Z), or None if it is not one.
    Mem0 writes local-offset ISO strings; a value without an offset is taken as UTC."""
    if isinstance(value, datetime):
        parsed = value
    elif isinstance(value, str) and 0 < len(value) <= 64:
        m = _ISO.fullmatch(value)
        if m is None:
            return None
        date, clock, fraction, offset = m.groups()
        offset = "+00:00" if offset in ("Z", "z") else offset or ""
        try:
            parsed = datetime.fromisoformat(f"{date}T{clock}.{(fraction or '').ljust(6, '0')}{offset}")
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


def _uint(value: object, what: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= MAX_UINT53:
        raise ValueError(f"{what} must be a non-negative integer")
    return value


def _run(run: Mapping[str, str]) -> dict[str, str]:
    ref, link = run.get("ref"), run.get("link_source")
    if set(run) != {"ref", "link_source"} or not isinstance(ref, str) or not REF_TOKEN.fullmatch(ref):
        raise ValueError("run must be {ref, link_source} with a ref token")
    return {"ref": ref, "link_source": _check(str(link), RUN_LINKS, "run link source")}


def _check(value: str, allowed: frozenset[str], what: str) -> str:
    if value not in allowed:
        raise ValueError(f"unknown {what}")
    return value


class Builder:
    """Builds the five observation kinds for one store. Pure: no I/O, no emission.

    Raises ValueError for input that cannot be put on the wire (a native id that is empty or longer
    than 1,024 characters, an unknown enum value); the message never contains the value."""

    def __init__(
        self,
        hasher: Hasher,
        store_kind: str,
        store_ref: str,
        *,
        side_of: str | None = None,
        clock: Callable[[], str] | None = None,
    ):
        if store_kind not in STORE_KINDS:
            raise ValueError("unknown store kind")
        if not REF_TOKEN.fullmatch(store_ref):
            raise ValueError("store ref is not a ref token")
        # A side copy (Mem0's entity index, history, messages) names its main store; no other store does.
        if (store_kind in SIDE_STORE_KINDS) != (side_of is not None):
            raise ValueError("side_of is required for a side copy store and only for one")
        if side_of is not None and not REF_TOKEN.fullmatch(side_of):
            raise ValueError("side_of is not a ref token")
        self.hasher = hasher
        self.store: dict[str, str] = {"kind": store_kind, "ref": store_ref}
        if side_of is not None:
            self.store["side_of"] = side_of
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
        """`store_author`: a keyed hash for personal authors (git email, case-folded first; Mem0
        attributed_to, exact), a {v, h} pair otherwise (AgentCore strategy ids). The only place that
        picks the hash purpose."""
        if not isinstance(value, str) or not value:
            return None
        if self.store["kind"] == "git":
            return self.hasher.native(_keys.normalize_email(value))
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
        supersedes: str | None = None,
        derived_from: Sequence[str] | None = None,
    ) -> Observation:
        """`record.text` is hashed here (content hash and sentence fingerprints) and not kept.
        `supersedes` is the native id this version replaces under its new id (a renamed git heading).
        `derived_from` (side copies only) lists the main store's native ids this row came from: values
        that are not native ids are left out, repeats once, and past MAX_DERIVED_FROM the list is cut
        and marked `derived_from_truncated`. Empty after that: left out."""
        native_id = self.native(record.native_id)
        replaced = self.native(supersedes) if supersedes is not None else None
        derived: list[dict[str, str]] = []
        truncated = False
        if derived_from is not None:
            if "side_of" not in self.store:
                raise ValueError("derived_from is for side copy stores only")
            for value in dict.fromkeys(v for v in derived_from if isinstance(v, str)):
                pair = _events.native(self.hasher, value)
                if pair is None:
                    continue
                if len(derived) == MAX_DERIVED_FROM:
                    truncated = True
                    break
                derived.append(pair)
        event = self._event("version.observed")
        if run is not None:
            event["run"] = _run(run)
        scope = self.scope(record.scope)
        if scope:
            event["scope"] = scope
        event["native_id"] = native_id
        if replaced is not None:
            event["supersedes"] = replaced
        if derived:
            event["derived_from"] = derived
            if truncated:
                event["derived_from_truncated"] = True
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
        if record.expires_at is None:
            event["expires_at"] = None
        elif record.expires_at is not UNKNOWN:
            expiry = utc_ts(record.expires_at)
            if expiry is not None:  # an unreadable expiry is not "no expiry": left out (unknown)
                event["expires_at"] = expiry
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
            est = scope.est_count
            if isinstance(est, int) and not isinstance(est, bool) and 0 <= est <= MAX_UINT53:
                event["est_count"] = est  # an estimate: left out rather than refused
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
            {
                "started_at": _when(started_at),
                "ended_at": _when(ended_at),
                "seen": _uint(seen, "seen"),
                "absent": _uint(absent, "absent"),
            }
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
        """A connector's own known loss (design 10.6). Times are ISO strings or datetimes (naive = UTC).
        `producer_ulid` is added by `Emitter.capture`: the collector accepts a connector gap only when it
        names the sending producer, which a connector never sees."""
        event: dict[str, object] = {"kind": "gap", "ts": self._clock(), "source": "connector"}
        event["reason"] = _check(reason, CONNECTOR_GAPS, "gap reason")
        if count_exact is not None:
            event["count_exact"] = _uint(count_exact, "count_exact")
        if count_max is not None:
            event["count_max"] = _uint(count_max, "count_max")
        if time_from is not None:
            event["time_from"] = _when(time_from)
        if time_to is not None:
            event["time_to"] = _when(time_to)
        return Observation("gap", event)


class Emitter:
    """One connector instance's producer: the SDK queue, sender, spill and orphan upload, with
    `producer.kind` "connector" and no process-wide state (several emitters share one process).

    Spill files go to `spill_dir`; a restarted instance with the same token uploads what a dead one
    left there. Raises ValueError (with a constant reason code) when the settings are unusable.

    Unlike the SDK hot path, `capture` waits for room when the queue is full (up to `capture_wait_s`),
    and `flush` reports drops, so the host never commits a cursor past an event that was lost."""

    def __init__(
        self,
        *,
        endpoint: str,
        token: str,
        hmac_key: str,
        spill_dir: str,
        tls_ca: str | None = None,
        transport: _producer.HttpTransport | None = None,
        capture_wait_s: float = 60.0,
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
        self._capture_wait_s = capture_wait_s
        self._dropped_mark = 0

    def __repr__(self) -> str:
        return f"<Emitter producer={self._producer.id}>"

    @property
    def producer_id(self) -> str:
        return self._producer.id

    def capture(self, item: Observation | dict[str, object]) -> None:
        """Queue one built observation (it gets the next seq). Waits while the queue is full; after
        `capture_wait_s` the event is dropped and the next `flush` returns False."""
        if cast(object, item) is PAUSE:  # a reconcile pause point: the host skips it
            raise TypeError("PAUSE is a reconcile pause point, not an event")
        event = dict(item.event if isinstance(item, Observation) else item)
        if event.get("kind") == "gap":
            event["producer_ulid"] = self._producer.id
        self._producer.wait_for_room(self._capture_wait_s)
        self._producer.capture(event)

    def flush(self, timeout: float = 0.5) -> bool:
        """True when everything captured so far is accepted by the collector and no event captured
        since the previous flush was dropped (queue or spill full, or a batch the collector refused).
        On False the host must not commit its cursor: it re-reads from the last committed one."""
        accepted = self._producer.flush(timeout)
        dropped = self._producer.dropped_total
        if dropped != self._dropped_mark:
            self._dropped_mark = dropped
            return False
        return accepted

    def shutdown(self, timeout: float | None = None) -> None:
        self._producer.shutdown(timeout)

    def status(self) -> dict[str, object]:
        return self._producer.status()
