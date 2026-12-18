"""Agent identity, run linkage and source pointers for each captured event (design 9.2, 9.5, PC-16).

All state lives in contextvars, so it follows threads that copy their context (`wrap_executor`) and
asyncio tasks. Nothing here raises into the caller: an invalid name or ref logs one warning and is
ignored. Values are validated against the v1 schema patterns before they can reach an event.
"""

from __future__ import annotations

import asyncio
import contextvars
import functools
import inspect
import logging
import re
import sys
import time
from collections.abc import Callable
from concurrent.futures import Executor, Future
from dataclasses import dataclass
from typing import Any, TypeVar

from ._keys import Hasher
from ._ulid import new_ulid

logger = logging.getLogger(__name__)

AGENT_NAME = re.compile(r"[A-Za-z0-9_.:-]{1,128}")  # defs.json agent_name
REF_TOKEN = re.compile(r"[\x21-\x7e]{1,256}")  # defs.json ref_token
# Framework ids are kept as run refs only when opaque-shaped (DECISIONS 2026-12-15): UUID, ULID or 16-64
# hex. Anything else (an email, a name, a user-chosen thread id, an all-digit number such as a card or
# account number) is replaced by its native keyed hash.
OPAQUE_ID = re.compile(
    r"[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}"  # UUID
    r"|(?=[0-9]*[A-Za-z])[0-7][0-9A-HJKMNP-TV-Za-hjkmnp-tv-z]{25}"  # ULID, not all digits
    r"|(?=[0-9]*[A-Fa-f])[0-9A-Fa-f]{16,64}"  # hex id with at least one letter: never a card/account number
)
KEY_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_.-]{0,63}")  # defs.json key_name
MAX_SOURCE_LEN = 1024  # defs.json native.v maxLength
MAX_SOURCES = 64  # memory.write sources maxItems
UNATTRIBUTED_BUCKET_S = 300  # PC-16: one unattributed run per producer, agent and 5 minutes

F = TypeVar("F", bound=Callable[..., Any])


@dataclass(frozen=True)
class Source:
    kind: str
    ref: str
    resolver: str | None = None


@dataclass
class Run:
    """An explicit run (`memvoy.run`). `status`/`error_class` are set when the block exits."""

    ref: str
    name: str | None = None
    parent_ref: str | None = None
    status: str | None = None  # ok | error | cancelled
    error_class: str | None = None


_agent: contextvars.ContextVar[str | None] = contextvars.ContextVar("memvoy_agent", default=None)
_run: contextvars.ContextVar[Run | None] = contextvars.ContextVar("memvoy_run", default=None)
_sources: contextvars.ContextVar[tuple[Source, ...]] = contextvars.ContextVar("memvoy_sources", default=())

# Open scopes of the current context, innermost last: (scope id, variable, previous value, value).
# Kept in a context variable rather than on the scope object, so one scope object (e.g. a module-level
# `AGENT = memvoy.agent("support")`) can be entered by many threads and asyncio tasks at once.
_Entry = tuple[int, contextvars.ContextVar[Any], Any, Any]
_open: contextvars.ContextVar[tuple[_Entry, ...]] = contextvars.ContextVar("memvoy_open_scopes", default=())

# Called with the Run when an explicit run block exits (event builders subscribe; #28).
run_end_listeners: list[Callable[[Run], None]] = []

_warned: set[str] = set()


def _warn_once(what: str) -> None:
    """One warning per kind of problem per process, so a bad call in a hot path cannot flood logs."""
    if what not in _warned:
        _warned.add(what)
        logger.warning("memvoy: ignoring invalid %s (reported once)", what)


def _warn_invalid(what: str) -> None:
    _warn_once(what)


class _Scope:
    """Sets one context variable for a `with` block or, used as a decorator, for each call.

    As a decorator it supports plain and async functions only: generator and async-generator functions
    get no context while they are iterated."""

    def __init__(self, var: contextvars.ContextVar[Any], value: Callable[[], Any] | None) -> None:
        self._var = var
        self._value = value  # None: invalid input, the scope is a no-op

    def _enter(self) -> Any:
        if self._value is None:
            return None
        value = self._value()
        _open.set((*_open.get(), (id(self), self._var, self._var.get(), value)))
        self._var.set(value)
        return value

    def _exit(self, exc: BaseException | None) -> Any:
        """Close this scope's innermost entry in the current context and return its value. Never raises.

        Entries form a chain (each remembers the value before it), so an out-of-order exit unlinks
        itself and the innermost remaining scope stays in force; no token reset can raise."""
        if self._value is None:
            return None
        stack = _open.get()
        for i in range(len(stack) - 1, -1, -1):
            if stack[i][0] == id(self):
                break
        else:
            _warn_once("scope exit without enter")
            return None
        entry = stack[i]
        rest = list(stack[:i] + stack[i + 1 :])
        later = [j for j in range(i, len(rest)) if rest[j][1] is self._var]
        if later:
            # Exited before an inner scope of the same variable: that scope now restores what this one
            # would have restored, and stays in force.
            _warn_once("scope exit order")
            sid, var, _, value = rest[later[0]]
            rest[later[0]] = (sid, var, entry[2], value)
        else:
            self._var.set(entry[2])
        _open.set(tuple(rest))
        return entry[3]

    def __enter__(self) -> Any:
        return self._enter()

    def __exit__(self, exc_type: object, exc: BaseException | None, tb: object) -> None:
        self._exit(exc)

    def __call__(self, fn: F) -> F:
        if inspect.iscoroutinefunction(fn):

            @functools.wraps(fn)
            async def awrapper(*args: Any, **kwargs: Any) -> Any:
                self._enter()
                try:
                    result = await fn(*args, **kwargs)
                except BaseException as exc:
                    self._exit(exc)
                    raise
                self._exit(None)
                return result

            return awrapper  # type: ignore[return-value]

        @functools.wraps(fn)
        def wrapper(*args: Any, **kwargs: Any) -> Any:
            self._enter()
            try:
                result = fn(*args, **kwargs)
            except BaseException as exc:
                self._exit(exc)
                raise
            self._exit(None)
            return result

        return wrapper  # type: ignore[return-value]


class _RunScope(_Scope):
    def _exit(self, exc: BaseException | None) -> Any:
        run = super()._exit(exc)
        if not isinstance(run, Run):
            return run
        if exc is None:
            run.status = "ok"
        elif isinstance(exc, asyncio.CancelledError):
            run.status = "cancelled"
        else:
            run.status, run.error_class = "error", type(exc).__name__[:128]
        for listener in list(run_end_listeners):
            try:
                listener(run)
            except Exception as err:  # noqa: BLE001 - SDK boundary: a listener must not break the run
                logger.warning("memvoy: run end listener failed (%s)", type(err).__name__)
        return run


def agent(name: str) -> _Scope:
    """`with memvoy.agent("support"):` or `@memvoy.agent("support")` (design 9.2, highest priority)."""
    if not isinstance(name, str) or not AGENT_NAME.fullmatch(name):
        _warn_invalid("agent name")
        return _Scope(_agent, None)
    return _Scope(_agent, lambda: name)


def run(ref: str | None = None, name: str | None = None) -> _Scope:
    """`with memvoy.run(ref=None, name=None) as r:` explicit run; a new ULID when no ref is given.

    `name` is kept on the Run object for the caller; schema v1 has no field for it, so it is not sent.
    A run started inside another explicit run records that run as its parent (sub-agents)."""
    if ref is not None and (not isinstance(ref, str) or not REF_TOKEN.fullmatch(ref)):
        _warn_invalid("run ref")
        ref = None

    def make() -> Run:
        outer = _run.get()
        return Run(
            ref=ref or new_ulid(),
            name=name if isinstance(name, str) else None,
            parent_ref=outer.ref if outer else None,
        )

    return _RunScope(_run, make)


def source(ref: str, *, kind: str, resolver: str | None = None) -> _Scope:
    """`with memvoy.source("acme-tickets:T-881", kind="ticket"):` pointer attached to writes inside."""
    valid = (
        isinstance(ref, str)
        and 0 < len(ref) <= MAX_SOURCE_LEN
        and isinstance(kind, str)
        and KEY_NAME.fullmatch(kind) is not None
        and (resolver is None or (isinstance(resolver, str) and KEY_NAME.fullmatch(resolver) is not None))
    )
    if not valid:
        _warn_invalid("source pointer")
        return _Scope(_sources, None)
    src = Source(kind, ref, resolver)
    return _Scope(_sources, lambda: (*_sources.get(), src)[-MAX_SOURCES:])


# ---- resolution (called by event builders) -------------------------------------------------------


def _otel_trace_id() -> str | None:
    trace = sys.modules.get("opentelemetry.trace")  # never import OTel ourselves (hot path)
    if trace is None:
        return None
    ctx = trace.get_current_span().get_span_context()
    return format(ctx.trace_id, "032x") if ctx.is_valid else None


def _otel_service_name() -> str | None:
    trace = sys.modules.get("opentelemetry.trace")
    if trace is None:
        return None
    resource = getattr(trace.get_tracer_provider(), "resource", None)
    name = getattr(resource, "attributes", {}).get("service.name")
    if not isinstance(name, str) or name.startswith("unknown_service"):
        return None
    return name


def _langgraph_ref() -> str | None:
    config_mod = sys.modules.get("langchain_core.runnables.config")
    var = getattr(config_mod, "var_child_runnable_config", None)
    config = var.get(None) if var is not None else None
    if not isinstance(config, dict):
        return None
    run_id = config.get("run_id")
    if run_id is not None:
        return str(run_id)
    configurable = config.get("configurable")
    thread_id = configurable.get("thread_id") if isinstance(configurable, dict) else None
    return str(thread_id) if thread_id is not None else None


def resolve_agent(call_agent: str | None, default: str | None, pinned: bool = False) -> tuple[str, str]:
    """(agent name, agent_source), first match wins (design 9.2): memvoy.agent() ("context") > the store
    call's agent argument ("store_arg") > OTel service.name ("otel") > MEMVOY_AGENT ("env") > "unknown".
    The source is the wire enum of `agent_source` (design 5.1, 5.2).

    `pinned` (an agent file, identity step 1): always the file's name, with source "env" like the
    producer's, so events carry no agent_source of their own. A source that names another agent is
    ignored and logged once, by the source only: the other name can be a user id or an email. Mem0's
    agent_id still travels as scope.agent_id, so nothing is lost."""
    if pinned and default is not None:
        other = _agent_source_naming(call_agent)
        if other is not None and other[0] != default:
            _note_ignored(other[1])
        return default, "env"
    explicit = _agent.get()
    if explicit is not None:
        return explicit, "context"
    if isinstance(call_agent, str) and AGENT_NAME.fullmatch(call_agent):
        return call_agent, "store_arg"
    service = _otel_service_name()
    if service is not None and AGENT_NAME.fullmatch(service):
        return service, "otel"
    if default is not None:
        return default, "env"
    return "unknown", "unknown"


def _agent_source_naming(call_agent: str | None) -> tuple[str, str] | None:
    explicit = _agent.get()
    if explicit is not None:
        return explicit, "context"
    if isinstance(call_agent, str) and AGENT_NAME.fullmatch(call_agent):
        return call_agent, "store_arg"
    service = _otel_service_name()
    if service is not None and AGENT_NAME.fullmatch(service):
        return service, "otel"
    return None


_ignored_sources: set[str] = set()


def _note_ignored(source: str) -> None:
    if source not in _ignored_sources:
        _ignored_sources.add(source)
        logger.warning(
            "memvoy: agent name from %s differs from the agent file's; the agent file's name is used "
            "(reported once)",
            source,
        )


def producer_agent(default: str | None) -> tuple[str, str]:
    """(producer.agent, producer.agent_source): MEMVOY_AGENT when set, else "unknown"."""
    return (default, "env") if default is not None else ("unknown", "unknown")


def framework_run_ref(hasher: Hasher, framework_id: str) -> str:
    """A framework id as a run ref: kept when opaque-shaped, else its native keyed hash."""
    return framework_id if OPAQUE_ID.fullmatch(framework_id) else hasher.native(framework_id)


def resolve_run(
    *,
    producer_id: str,
    agent_name: str,
    hasher: Hasher,
    framework_ref: object = None,
    now: Callable[[], float] = time.time,
) -> dict[str, str]:
    """The event's `run` object, first match wins (design 9.5): explicit > OTel trace id > framework
    (LangGraph config, then the store call's own id) > unattributed per producer, agent and 5 minutes.

    A framework id is kept only when opaque-shaped (UUID, ULID, 16-64 hex); any other id, which may be
    an email or a name, is replaced by its native keyed hash, so it never travels as a run ref."""
    explicit = _run.get()
    if explicit is not None:
        return {"ref": explicit.ref, "link_source": "explicit"}
    trace_id = _otel_trace_id()
    if trace_id is not None:
        return {"ref": trace_id, "link_source": "otel"}
    fw = _langgraph_ref()
    if fw is None and framework_ref is not None:
        fw = str(framework_ref)
    if fw:
        return {"ref": framework_run_ref(hasher, fw), "link_source": "framework"}
    bucket = time.strftime(
        "%Y%m%dT%H%MZ", time.gmtime(int(now()) // UNATTRIBUTED_BUCKET_S * UNATTRIBUTED_BUCKET_S)
    )
    return {"ref": f"unattributed:{producer_id}:{agent_name}:{bucket}", "link_source": "unattributed"}


def current_run() -> Run | None:
    return _run.get()


def resolve_sources(hasher: Hasher) -> list[dict[str, object]]:
    """Source pointers in scope, innermost last, as wire objects with {v, h} refs (design 5.5)."""
    out: list[dict[str, object]] = []
    for src in _sources.get():
        item: dict[str, object] = {"kind": src.kind, "ref": {"v": src.ref, "h": hasher.native(src.ref)}}
        if src.resolver is not None:
            item["resolver"] = src.resolver
        out.append(item)
    return out


# ---- thread pools ----------------------------------------------------------------------------------


class _ContextExecutor(Executor):
    """Runs every submitted callable in a copy of the submitter's context (design 9.5)."""

    def __init__(self, pool: Executor) -> None:
        self._pool = pool

    def submit(self, fn: Callable[..., Any], /, *args: Any, **kwargs: Any) -> Future[Any]:
        ctx = contextvars.copy_context()
        return self._pool.submit(ctx.run, fn, *args, **kwargs)

    def shutdown(self, wait: bool = True, *, cancel_futures: bool = False) -> None:
        self._pool.shutdown(wait=wait, cancel_futures=cancel_futures)

    def __getattr__(self, name: str) -> Any:
        return getattr(self._pool, name)


def wrap_executor(pool: Executor) -> Executor:
    """A view of `pool` whose tasks see the submitter's memvoy.agent/run/source context."""
    return _ContextExecutor(pool)
