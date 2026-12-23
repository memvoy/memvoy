"""Mem0 OSS 2.x drop-in classes (design 9.3): `from memvoy.mem0 import Memory, AsyncMemory`.

Both subclass Mem0's own classes, so `Memory.from_config(...)` and `isinstance(m, mem0.Memory)` keep
working. Every override calls the store first, untouched, then records a metadata-only event on a
best-effort basis and returns the store's own result object. Reads and Mem0's own search inside add
are guarded (F2): results with an enforce verdict are left out. A store exception is recorded by class
name and re-raised unchanged. Reads that fail are not recorded (memory.read has no error status).
`history()` is not captured (administrative read).

get_all records at most 1,000 results; the count of the rest is not sent (schema v1 has no field for
it; a schema v2 candidate).
"""

from __future__ import annotations

import contextlib
import contextvars
import importlib.metadata
from typing import Any

import mem0  # type: ignore[import-untyped]  # Mem0 ships no type information

from .. import _access, _config, _context, _detect, _events, _producer, _storeref
from .._config import Settings
from .._errors import AddGuardError, HashInputError
from .._keys import Hasher
from .._ulid import new_ulid

MAX_RESULTS = 1000  # schemas/v1/events/memory.read.json results maxItems: one page of a read
MAX_READ_PAGES = 100  # a read past 100,000 results: the rest is counted (total_results), its pages missing
MAX_INPUTS = 1000
ROLES = frozenset({"user", "assistant", "system", "tool"})
EVENTS = frozenset({"ADD", "UPDATE", "DELETE", "NONE"})
SCOPE_KEYS = ("user_id", "agent_id", "run_id")
SCORE_DETAILS = {"semantic_score": "vector", "bm25_score": "bm25"}  # Mem0 2.x explain keys -> schema

try:
    MEM0_VERSION = importlib.metadata.version("mem0ai")
except importlib.metadata.PackageNotFoundError:  # pragma: no cover - vendored or renamed install
    MEM0_VERSION = "unknown"

__all__ = ["AsyncMemory", "Memory"]


# ---- shared capture helpers --------------------------------------------------------------------


def _store(memory: Any, settings: Settings, hasher: Hasher) -> dict[str, str]:
    cached = getattr(memory, "_memvoy_store", None)
    if isinstance(cached, dict):
        return cached
    vs = memory.config.vector_store
    ref = _storeref.store_ref(vs.provider, vs.config, hasher, settings.store_ref)
    store = {"kind": "mem0", "ref": ref}
    memory._memvoy_store = store
    return store


def _model(memory: Any, hasher: Hasher, prompt: object) -> dict[str, str]:
    config = memory.config
    out: dict[str, str] = {}

    def provider_model(part: Any) -> str | None:
        model = (getattr(part, "config", None) or {}).get("model") if part is not None else None
        provider = getattr(part, "provider", None)
        return _events.label(f"{provider}/{model}" if model else provider)

    llm = provider_model(getattr(config, "llm", None))
    embedder = provider_model(getattr(config, "embedder", None))
    custom = prompt if isinstance(prompt, str) and prompt else getattr(memory, "custom_instructions", None)
    if isinstance(custom, str) and custom:
        prompt_version = _events.label("custom:" + hasher.content(custom))
    else:
        prompt_version = _events.label(f"mem0-{MEM0_VERSION}:default")
    for key, value in (
        ("llm", llm),
        ("prompt_version", prompt_version),
        ("embedder", embedder),
        ("store_lib_version", _events.label(f"mem0ai {MEM0_VERSION}")),
    ):
        if value is not None:
            out[key] = value
    return out


def _entity(value: object) -> str | None:
    """An entity id (user_id, agent_id, run_id) as Mem0 uses it: any non-None value as str(), stripped
    (mem0 `_validate_and_trim_entity_id`; callers pass integer ids). The guard compares these."""
    return None if value is None else str(value).strip()


def _inputs(text: _events.TextJobs, messages: object) -> list[dict[str, object]]:
    if isinstance(messages, str):
        messages = [{"role": "user", "content": messages}]
    elif isinstance(messages, dict):
        messages = [messages]
    if not isinstance(messages, list):
        return []
    out: list[dict[str, object]] = []
    for msg in messages[:MAX_INPUTS]:
        if not isinstance(msg, dict):
            continue
        role, content = msg.get("role"), msg.get("content")
        if role not in ROLES or not isinstance(content, str):
            continue  # vision parts and unknown roles carry no text we can hash exactly
        item: dict[str, object] = {"role": role}
        text.add(content, item, "hash")
        item["len"] = len(content)
        out.append(item)
    return out


def _active(scope_values: dict[str, object]) -> tuple[Settings, Hasher] | None:
    """The settings and hasher of the call's agent (its file's, with several agent files): resolved once
    per call, before any hashing."""
    agent_id = scope_values.get("agent_id")
    return _events.active(agent_id if isinstance(agent_id, str) else None)


def _sources(settings: Settings, hasher: Hasher, metadata: object) -> list[dict[str, object]]:
    sources = _context.resolve_sources(hasher)
    key = settings.source_metadata_key
    if key and isinstance(metadata, dict):
        pair = _events.native(hasher, metadata.get(key))
        if pair is not None and _events.KEY_NAME.fullmatch(key):
            sources.append({"kind": key, "ref": pair})
    return sources[-64:]


def _write(
    memory: Any,
    op: str,
    *,
    scope_values: dict[str, object],
    outputs: list[dict[str, object]] | None = None,
    inputs_from: object = None,
    metadata: object = None,
    prompt: object = None,
    exc: BaseException | None = None,
    text: _events.TextJobs | None = None,
    current: tuple[Settings, Hasher] | None = None,
) -> None:
    scope_values = {k: _entity(v) for k, v in scope_values.items()}
    current = current or _active(scope_values)
    if current is None:
        return
    settings, hasher = current
    text = text if text is not None else _events.TextJobs(hasher)
    event: dict[str, object] = {
        "kind": "memory.write",
        "op_id": new_ulid(),
        "store": _store(memory, settings, hasher),
        "op": op,
        "scope": _events.scope(hasher, scope_values),
    }
    if inputs_from is not None:
        event["inputs"] = _inputs(text, inputs_from)
        sources = _sources(settings, hasher, metadata)
        if sources:
            event["sources"] = sources
        event["model"] = _model(memory, hasher, prompt)
    if outputs:
        event["outputs"] = outputs
        _own_writes(settings, outputs)
    keys = _events.key_names(metadata)
    if keys:
        event["meta_keys"] = keys
    if exc is None:
        event["status"] = "ok"
    else:
        event["status"], event["error_class"] = "error", _events.error_class(exc)
    run_id = scope_values.get("run_id")
    agent_id = scope_values.get("agent_id")
    _events.emit(
        settings,
        event,
        call_agent=agent_id if isinstance(agent_id, str) else None,
        framework_ref=run_id,
        framework="mem0" if run_id is not None else "none",
        text=text,
    )


def _own_writes(settings: Settings, outputs: list[dict[str, object]]) -> None:
    """Memories this agent just wrote (ADD, UPDATE) are its own to read until the server lists their
    writer (category rules, `_access.OwnWrites`)."""
    producer = _producer.get(settings)
    access = producer.access if producer is not None else None
    if access is None:
        return
    for output in outputs:
        native_id = output.get("native_id")
        if output.get("event") in ("ADD", "UPDATE") and isinstance(native_id, dict):
            h = native_id.get("h")
            if isinstance(h, str):
                access.own.add(h)


def _write_outputs(hasher: Hasher, text: _events.TextJobs, result: object) -> list[dict[str, object]]:
    items = result.get("results") if isinstance(result, dict) else None
    out: list[dict[str, object]] = []
    for item in (items if isinstance(items, list) else [])[:MAX_RESULTS]:
        if not isinstance(item, dict):
            continue
        native_id = _events.native(hasher, item.get("id"))
        event = item.get("event")
        if native_id is None or event not in EVENTS:
            continue
        output: dict[str, object] = {"native_id": native_id, "event": event}
        # The stored text as Mem0 returns it (it rewrites what it was given): what a read can return.
        text.add(item.get("memory"), output, labels=event != "DELETE")
        out.append(output)
    return out


def _score(value: object) -> float | int | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    return value if abs(value) <= 2**53 - 1 else None


def _read(
    memory: Any,
    op: str,
    *,
    scope_values: dict[str, object],
    results: object,
    query: object = None,
    filters: object = None,
    top_k: object = None,
    reranked: bool | None = None,
    read_user: object = None,
    reader: str = "agent",
) -> set[int] | frozenset[int] | None:
    """Record the read and guard it (F2, `_access`): returns the indexes of `results` the agent must not
    get (an enforce verdict), or None when capture is off. `read_user`: the read's user_id filter."""
    scope_values = {k: _entity(v) for k, v in scope_values.items()}
    current = _active(scope_values)
    if current is None:
        # Unrouted (several agent files, no default, this agent has none): no key to check with, so
        # while any rule enforces or blocking is required, the read returns nothing (fail closed).
        return ALL if _events.capturing() and _enforcing() else None
    settings, hasher = current
    event: dict[str, object] = {
        "kind": "memory.read",
        "op_id": new_ulid(),
        "store": _store(memory, settings, hasher),
        "op": op,
        "scope": _events.scope(hasher, scope_values),
        "reader": reader,
    }
    if isinstance(query, str):
        event["query_hash"] = hasher.query(query)
    if isinstance(filters, dict) and filters:
        with contextlib.suppress(HashInputError):  # a filter value that is not JSON: no filters_hash
            event["filters_hash"] = hasher.filters(filters)
    if isinstance(top_k, int) and not isinstance(top_k, bool) and 0 <= top_k <= 2**53 - 1:
        event["top_k"] = top_k
    if reranked is not None:
        event["reranked"] = reranked
    items = results if isinstance(results, list) else []
    recorded: list[tuple[dict[str, object], object]] = []  # (result entry, its text)
    entries: dict[int, dict[str, object]] = {}  # item index -> its recorded entry
    seen: list[_access.Result] = []  # every result, as the guard sees it
    texts: list[object] = []  # every result's text as the store returned it (category rules)
    past = 0  # results past the last page that can be sent: counted, not recorded
    for i, item in enumerate(items):
        native_id = _events.native(hasher, item.get("id")) if isinstance(item, dict) else None
        user = _entity(item.get("user_id")) if isinstance(item, dict) else None
        seen.append(_access.Result(native_id["h"] if native_id else None, user))
        texts.append(item.get("memory") if isinstance(item, dict) else None)
        if native_id is None:
            continue
        if len(recorded) == MAX_RESULTS * MAX_READ_PAGES:
            past += 1
            continue
        assert isinstance(item, dict)
        entry: dict[str, object] = {"native_id": native_id, "rank": i + 1}
        entries[i] = entry
        score = _score(item.get("score"))
        if score is not None:
            entry["score"] = score
        details: dict[str, object] = {}
        raw = item.get("score_details")
        for src, dst in SCORE_DETAILS.items():
            value = _score(raw.get(src)) if isinstance(raw, dict) else None
            if value is not None:
                details[dst] = value
        rerank = _score(item.get("rerank_score"))
        if rerank is not None:
            details["rerank"] = rerank
        if details:
            entry["score_details"] = details
        recorded.append((entry, item.get("memory")))
    drop, late = _guard(settings, hasher, read_user, seen, entries, texts)
    # Results past MAX_READ_PAGES pages count in total_results but are not sent: their pages are missing,
    # a gap in that read, never a smaller read (specs/m02-ledger-formats.md §10).
    total = len(recorded) + past
    pages = max(1, -(-total // MAX_RESULTS))
    agent_id = scope_values.get("agent_id")
    for index in range(min(pages, MAX_READ_PAGES)):
        page = recorded[index * MAX_RESULTS : (index + 1) * MAX_RESULTS]
        text = _events.TextJobs(hasher)  # content hashes on the sender thread (design 9.9)
        for entry, memory in page:
            text.add(memory, entry, fps=False)  # no text: no content_hash (v2; v1 leaves the result out)
        if late is not None:
            on_page = {id(entry) for entry, _ in page}
            text.late.append(late.job([t for t in late.items if id(t[0]) in on_page]))
        body = dict(event, results=[entry for entry, _ in page], total_results=total)
        if pages > 1:
            body["page"] = {"index": index, "count": pages}
        _events.emit(
            settings,
            body,
            call_agent=agent_id if isinstance(agent_id, str) else None,
            framework_ref=scope_values.get("run_id"),
            framework="mem0" if scope_values.get("run_id") is not None else "none",
            text=text,
        )
    return drop


def _scan(text: str, categories: tuple[str, ...], pace: Any = None) -> tuple[dict[str, str], bool]:
    """The read-time scan of one result (its first 64 KB): (found, complete). A detector error is an
    incomplete scan (fail closed: scan_incomplete for credential, payment_card and gov_id)."""
    try:
        if pace is None:
            found = _detect.detect(text, categories, _access.READ_SCAN_MAX_CHARS)
        else:
            found = _detect.detect_windows(text, categories, _access.READ_SCAN_MAX_CHARS, pace)
    except Exception:  # noqa: BLE001 - a detector bug must not open the guard
        return {}, False
    return found, len(text) <= _access.READ_SCAN_MAX_CHARS


class _Late:
    """Detect-only category checks of a read's recorded results, run on the sender thread (decided: Maruf,
    ask ed6bf242 A): they never drop a result, so the caller's thread does not wait for them. Each
    verdict joins the one already on the result by the usual order."""

    def __init__(self, index: _access.Index, own: _access.OwnWrites, categories: tuple[str, ...]) -> None:
        self.index, self.own, self.categories = index, own, categories
        self.items: list[tuple[dict[str, object], str | None, str]] = []  # (entry, native hash, text)

    def job(self, items: list[tuple[dict[str, object], str | None, str]]) -> Any:
        def run() -> None:
            for entry, native_hash, text in items:
                found, complete = _scan(text, self.categories, _events._pace)
                verdicts = self.index.category_verdicts(
                    native_hash, self.categories, found, complete, self.own.__contains__
                )
                recorded = entry.get("blocked")
                if isinstance(recorded, dict):
                    verdicts.append(_access.Verdict(recorded["rule_id"], recorded["mode"], recorded["cause"]))
                if verdicts:
                    entry["blocked"] = min(verdicts, key=_access.order).wire()

        return run


def _guard(
    settings: Settings,
    hasher: Hasher,
    read_user: object,
    seen: list[_access.Result],
    entries: dict[int, dict[str, object]],
    texts: list[object],
) -> tuple[set[int], _Late | None]:
    """The F2 guard (`_access`) on this read: each verdict goes on its recorded result (`blocked`); the
    indexes of results with an enforce verdict are returned, for the hook to leave out, with the
    detect-only category checks left for the sender thread. Category rules that can block scan here,
    on the caller's thread, before the agent gets the results."""
    producer = _producer.get(settings)
    access = producer.access if producer is not None else None
    if access is None:
        return set(), None
    index, own = access.index, access.own
    blocking, deferred = index.scanned(True), index.scanned(False)
    late = _Late(index, own, deferred) if deferred else None
    user = _entity(read_user)
    drop: set[int] = set()
    for i, verdict in enumerate(index.check(user, seen, hasher.native)):
        text = texts[i]
        if blocking and isinstance(text, str):
            found, complete = _scan(text, blocking)
            found_verdicts = index.category_verdicts(
                seen[i].native_hash, blocking, found, complete, own.__contains__
            )
            if verdict is not None:
                found_verdicts.append(verdict)
            verdict = min(found_verdicts, key=_access.order) if found_verdicts else None
        if late is not None and i in entries and isinstance(text, str):
            late.items.append((entries[i], seen[i].native_hash, text))
        if verdict is None:
            continue
        if i in entries:
            entries[i]["blocked"] = verdict.wire()
        if verdict.mode == "enforce":
            drop.add(i)
    return drop, late


ALL = frozenset({-1})  # every result: the guard failed while a rule enforces (fail closed)


def _enforcing() -> bool:
    """Whether a read the guard cannot check must drop every result: blocking is required (any agent
    file, or the environment), or some producer's rules enforce."""
    settings = _config.current()
    if settings.access_enforce:
        return True
    routing = settings.routing
    if routing is not None and any(s.access_enforce for s in routing.agents.values()):
        return True
    return any(p.access is not None and p.access.index.enforcing for p in _producer.producers())


def _guarded(fn: Any, *args: Any) -> set[int] | frozenset[int] | None:
    ok, drop = _events.attempt(fn, *args)
    if ok:
        return drop  # type: ignore[no-any-return]
    return ALL if _enforcing() else None


def _drop(result: Any, drop: set[int] | frozenset[int] | None, single: bool = False) -> Any:
    """`result` without the results at `drop` (the guard's enforce verdicts)."""
    if not drop:
        return result
    if single:
        return None  # get(): as for a memory that is not there
    items = _results(result)
    if not isinstance(items, list):
        return result
    kept = [] if drop is ALL else [item for i, item in enumerate(items) if i not in drop]
    if isinstance(result, dict):
        result["results"] = kept
        if drop is ALL and "relations" in result:  # graph relations are not checked: none when failing closed
            result["relations"] = []
        return result
    return kept


def _filter_scope(filters: object) -> dict[str, object]:
    if not isinstance(filters, dict):
        return {}
    return {k: filters[k] for k in SCOPE_KEYS if k in filters}


def _item_scope(item: object) -> dict[str, object]:
    return {k: item[k] for k in SCOPE_KEYS if k in item} if isinstance(item, dict) else {}


def _strip_details(result: object) -> None:
    items = result.get("results") if isinstance(result, dict) else None
    for item in items if isinstance(items, list) else []:
        if isinstance(item, dict):
            item.pop("score_details", None)


def _results(result: object) -> object:
    if isinstance(result, list):  # Mem0 before {"results": ...}
        return result
    return result.get("results") if isinstance(result, dict) else None


# ---- Mem0's own search inside add (F2) -----------------------------------------------------------
#
# Mem0 2.0-2.2.1 `_add_to_vector_store` (infer=True) runs `self.vector_store.search(query=, vectors=,
# top_k=10, filters=<add's user/agent/run>)` and puts each result's `payload["data"]` in the extraction
# prompt. That is a read by the memory manager: the guard checks it like any read and leaves out the
# results with an enforce verdict before the LLM sees them. Mem0 also takes its exact-duplicate hashes
# from these results, so a new memory with a blocked memory's text is stored again, in the add's scope.
# tests/test_sdk_access.py runs Mem0's real add and fails if this flow changes.

_ADDING: contextvars.ContextVar[Any] = contextvars.ContextVar("memvoy_mem0_add", default=None)
SEARCH_ARGS = ("query", "vectors", "top_k", "filters")  # VectorStoreBase.search


def _add_search(
    m: Any, args: tuple[Any, ...], kwargs: dict[str, Any], items: list[Any]
) -> set[int] | frozenset[int] | None:
    named = dict(zip(SEARCH_ARGS, args, strict=False), **kwargs)
    filters = named.get("filters")
    rows: list[dict[str, object]] = []
    for item in items:  # OutputData(id, score, payload)
        payload = getattr(item, "payload", None)
        payload = payload if isinstance(payload, dict) else {}
        rows.append({"id": getattr(item, "id", None), "user_id": payload.get("user_id"),
                     "memory": payload.get("data"), "score": getattr(item, "score", None)})  # fmt: skip
    return _read(
        m,
        "search",
        scope_values=_filter_scope(filters),
        results=rows,
        query=named.get("query"),
        filters=filters,
        top_k=named.get("top_k"),
        read_user=_filter_scope(filters).get("user_id"),
        reader="memory_manager",
    )


def _guard_store(store: Any) -> None:
    """Wrap `store.search` on the instance (its class stays: Mem0 checks `type(vector_store)`). The wrapper
    guards only a search made inside this SDK's add on the Memory that owns `store` (`_ADDING`)."""
    search = store.search
    if getattr(search, "_memvoy_add_guard", False):
        return

    def guarded(*args: Any, **kwargs: Any) -> Any:
        results = search(*args, **kwargs)
        m = _ADDING.get()
        if m is None or getattr(m, "vector_store", None) is not store:
            return results
        ok, items = _events.attempt(list, results)
        drop = _guarded(_add_search, m, args, kwargs, items) if ok else (ALL if _enforcing() else None)
        if not drop:
            return results
        return [] if drop is ALL else [item for i, item in enumerate(items) if i not in drop]

    guarded._memvoy_add_guard = True  # type: ignore[attr-defined]
    store.search = guarded


def _adding(m: Any) -> contextvars.Token[Any] | None:
    """Before add: guard the Memory's vector store search for this call. While capture is off, add goes
    to Mem0 untouched. If the store cannot be wrapped while blocking enforces, the add is refused before
    Mem0 runs (fail closed: its prompt would show memories the guard cannot check)."""
    if not _events.capturing():
        return None
    ok, _ = _events.attempt(_guard_store, getattr(m, "vector_store", None))
    if not ok and _enforcing():
        raise AddGuardError(
            "memvoy: Mem0's vector store cannot be guarded; add refused while blocking enforces"
        )
    return _ADDING.set(m)


# ---- capture per method (shared by sync and async) ---------------------------------------------


def _after_add(
    m: Any, messages: object, kw: dict[str, Any], result: object, exc: BaseException | None
) -> None:
    scope_values: dict[str, object] = {k: _entity(kw[k]) for k in SCOPE_KEYS if kw.get(k) is not None}
    current = _active(scope_values)
    if current is None:
        return
    text = _events.TextJobs(current[1])
    outputs = _write_outputs(current[1], text, result) if exc is None else []
    _write(
        m,
        "add",
        scope_values=scope_values,
        outputs=outputs,
        inputs_from=messages,
        metadata=kw.get("metadata"),
        prompt=kw.get("prompt"),
        exc=exc,
        text=text,
        current=current,
    )


def _after_search(
    m: Any, query: object, kw: dict[str, Any], result: object
) -> set[int] | frozenset[int] | None:
    filters = kw.get("filters")
    return _read(
        m,
        "search",
        scope_values=_filter_scope(filters),
        results=_results(result),
        query=query,
        filters=filters,
        top_k=kw.get("top_k", 20),
        # Mem0 reranks only with a configured reranker (and silently falls back if it raises).
        reranked=bool(kw.get("rerank", False)) and getattr(m, "reranker", None) is not None,
        read_user=_filter_scope(filters).get("user_id"),
    )


def _after_get(m: Any, result: object) -> set[int] | frozenset[int] | None:
    # Not scoped to a user (the owner rule does not apply); the other rules do.
    return _read(
        m, "get", scope_values=_item_scope(result), results=[result] if isinstance(result, dict) else []
    )


def _after_get_all(m: Any, kw: dict[str, Any], result: object) -> set[int] | frozenset[int] | None:
    filters = kw.get("filters")
    return _read(
        m,
        "get_all",
        scope_values=_filter_scope(filters),
        results=_results(result),
        filters=filters,
        top_k=kw.get("top_k", 20),
        read_user=_filter_scope(filters).get("user_id"),
    )


def _after_update(m: Any, memory_id: object, kw: dict[str, Any], exc: BaseException | None) -> None:
    current = _events.active()  # no agent argument: the agent comes from the context (design 9.2)
    if current is None:
        return
    text = _events.TextJobs(current[1])
    # On error Mem0 may have rejected the id: it is caller input, not a store id, so it stays off the wire.
    pair = _events.native(current[1], memory_id) if exc is None else None
    output: dict[str, object] = {"native_id": pair, "event": "UPDATE"} if pair is not None else {}
    if output:
        text.add(kw.get("text") if kw.get("text") is not None else kw.get("data"), output, labels=True)
    outputs = [output] if output else []
    _write(
        m, "update", scope_values={}, outputs=outputs, metadata=kw.get("metadata"), exc=exc, text=text,
        current=current,
    )  # fmt: skip


def _after_delete(m: Any, memory_id: object, exc: BaseException | None) -> None:
    current = _events.active()
    if current is None:
        return
    pair = _events.native(current[1], memory_id) if exc is None else None  # as in _after_update
    outputs: list[dict[str, object]] = [{"native_id": pair, "event": "DELETE"}] if pair is not None else []
    _write(m, "delete", scope_values={}, outputs=outputs, exc=exc, current=current)


def _search_kwargs(kwargs: dict[str, Any]) -> tuple[dict[str, Any], bool]:
    """Force explain=True so scores are captured (C19), only while capture is on; report whether the
    caller asked for it. Disabled, the call goes to Mem0 untouched."""
    asked = bool(kwargs.get("explain", False))
    if not _events.capturing():
        return kwargs, True
    return {**kwargs, "explain": True}, asked


def _scope_args(args: tuple[Any, ...], kwargs: dict[str, Any]) -> dict[str, object]:
    names = ("user_id", "agent_id", "run_id")
    values = dict(zip(names, args, strict=False))
    values.update({k: kwargs[k] for k in names if k in kwargs})
    return {k: v for k, v in values.items() if v is not None}


class Memory(mem0.Memory):  # type: ignore[misc]  # Mem0 ships no type information
    """`mem0.Memory` that records metadata-only memory events (design 9.3)."""

    def add(self, messages: Any, *args: Any, **kwargs: Any) -> Any:
        token = _adding(self)
        try:
            result = super().add(messages, *args, **kwargs)
        except Exception as exc:
            _events.safe(_after_add, self, messages, kwargs, None, exc)
            raise
        finally:
            if token is not None:
                _ADDING.reset(token)
        _events.safe(_after_add, self, messages, kwargs, result, None)
        return result

    def search(self, query: Any, *args: Any, **kwargs: Any) -> Any:
        call, asked = _search_kwargs(kwargs)
        result = super().search(query, *args, **call)
        result = _drop(result, _guarded(_after_search, self, query, kwargs, result))
        if not asked:
            _strip_details(result)
        return result

    def get(self, memory_id: Any, *args: Any, **kwargs: Any) -> Any:
        result = super().get(memory_id, *args, **kwargs)
        result = _drop(result, _guarded(_after_get, self, result), single=True)
        return result

    def get_all(self, *args: Any, **kwargs: Any) -> Any:
        result = super().get_all(*args, **kwargs)
        result = _drop(result, _guarded(_after_get_all, self, kwargs, result))
        return result

    def update(self, memory_id: Any, *args: Any, **kwargs: Any) -> Any:
        named = dict(zip(("text", "metadata"), args, strict=False), **kwargs)
        try:
            result = super().update(memory_id, *args, **kwargs)
        except Exception as exc:
            _events.safe(_after_update, self, memory_id, named, exc)
            raise
        _events.safe(_after_update, self, memory_id, named, None)
        return result

    def delete(self, memory_id: Any, *args: Any, **kwargs: Any) -> Any:
        try:
            result = super().delete(memory_id, *args, **kwargs)
        except Exception as exc:
            _events.safe(_after_delete, self, memory_id, exc)
            raise
        _events.safe(_after_delete, self, memory_id, None)
        return result

    def delete_all(self, *args: Any, **kwargs: Any) -> Any:
        scope_values = _scope_args(args, kwargs)
        try:
            result = super().delete_all(*args, **kwargs)
        except Exception as exc:
            _events.safe(_write, self, "delete_all", scope_values=scope_values, exc=exc)
            raise
        _events.safe(_write, self, "delete_all", scope_values=scope_values)
        return result

    def reset(self, *args: Any, **kwargs: Any) -> Any:
        try:
            result = super().reset(*args, **kwargs)
        except Exception as exc:
            _events.safe(_write, self, "reset", scope_values={}, exc=exc)
            raise
        _events.safe(_write, self, "reset", scope_values={})
        return result


class AsyncMemory(mem0.AsyncMemory):  # type: ignore[misc]  # Mem0 ships no type information
    """`mem0.AsyncMemory` with the same capture; capture runs synchronously after the await."""

    async def add(self, messages: Any, *args: Any, **kwargs: Any) -> Any:
        token = _adding(self)
        try:
            result = await super().add(messages, *args, **kwargs)
        except Exception as exc:
            _events.safe(_after_add, self, messages, kwargs, None, exc)
            raise
        finally:
            if token is not None:
                _ADDING.reset(token)
        _events.safe(_after_add, self, messages, kwargs, result, None)
        return result

    async def search(self, query: Any, *args: Any, **kwargs: Any) -> Any:
        call, asked = _search_kwargs(kwargs)
        result = await super().search(query, *args, **call)
        result = _drop(result, _guarded(_after_search, self, query, kwargs, result))
        if not asked:
            _strip_details(result)
        return result

    async def get(self, memory_id: Any, *args: Any, **kwargs: Any) -> Any:
        result = await super().get(memory_id, *args, **kwargs)
        result = _drop(result, _guarded(_after_get, self, result), single=True)
        return result

    async def get_all(self, *args: Any, **kwargs: Any) -> Any:
        result = await super().get_all(*args, **kwargs)
        result = _drop(result, _guarded(_after_get_all, self, kwargs, result))
        return result

    async def update(self, memory_id: Any, *args: Any, **kwargs: Any) -> Any:
        named = dict(zip(("text", "metadata"), args, strict=False), **kwargs)
        try:
            result = await super().update(memory_id, *args, **kwargs)
        except Exception as exc:
            _events.safe(_after_update, self, memory_id, named, exc)
            raise
        _events.safe(_after_update, self, memory_id, named, None)
        return result

    async def delete(self, memory_id: Any, *args: Any, **kwargs: Any) -> Any:
        try:
            result = await super().delete(memory_id, *args, **kwargs)
        except Exception as exc:
            _events.safe(_after_delete, self, memory_id, exc)
            raise
        _events.safe(_after_delete, self, memory_id, None)
        return result

    async def delete_all(self, *args: Any, **kwargs: Any) -> Any:
        scope_values = _scope_args(args, kwargs)
        try:
            result = await super().delete_all(*args, **kwargs)
        except Exception as exc:
            _events.safe(_write, self, "delete_all", scope_values=scope_values, exc=exc)
            raise
        _events.safe(_write, self, "delete_all", scope_values=scope_values)
        return result

    async def reset(self, *args: Any, **kwargs: Any) -> Any:
        try:
            result = await super().reset(*args, **kwargs)
        except Exception as exc:
            _events.safe(_write, self, "reset", scope_values={}, exc=exc)
            raise
        _events.safe(_write, self, "reset", scope_values={})
        return result
