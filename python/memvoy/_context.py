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
# hex. Anything else (an email, a name, a user-chosen thread id) is replaced by its native keyed hash.
OPAQUE_ID = re.compile(
    r"[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}"  # UUID
    r"|[0-7][0-9A-HJKMNP-TV-Za-hjkmnp-tv-z]{25}"  # ULID
    r"|[0-9A-Fa-f]{16,64}"  # hex id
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

# Called with the Run when an explicit run block exits (event builders subscribe; #28).
run_end_listeners: list[Callable[[Run], None]] = []


def _warn_invalid(what: str) -> None:
    logger.warning("memvoy: ignoring invalid %s", what)


class _Scope:
    """Sets one context variable for a `with` block or, used as a decorator, for each call."""

    def __init__(self, var: contextvars.ContextVar[Any], value: Callable[[], Any] | None) -> None:
        self._var = var
        self._value = value  # None: invalid input, the scope is a no-op
        self._tokens: list[contextvars.Token[Any]] = []

    def _enter(self) -> Any:
        if self._value is None:
            return None
        value = self._value()
        self._tokens.append(self._var.set(value))
        return value

    def _exit(self, exc: BaseException | None) -> None:
        if self._tokens:
            self._var.reset(self._tokens.pop())

    def __enter__(self) -> Any:
        return self._enter()

    def __exit__(self, exc_type: object, exc: BaseException | None, tb: object) -> None:
        self._exit(exc)

    def _fresh(self) -> _Scope:
        return type(self)(self._var, self._value)  # one scope per call: safe across threads and tasks

    def __call__(self, fn: F) -> F:
        if inspect.iscoroutinefunction(fn):

            @functools.wraps(fn)
            async def awrapper(*args: Any, **kwargs: Any) -> Any:
                scope = self._fresh()
                scope._enter()
                try:
                    result = await fn(*args, **kwargs)
                except BaseException as exc:
                    scope._exit(exc)
                    raise
                scope._exit(None)
                return result

            return awrapper  # type: ignore[return-value]

        @functools.wraps(fn)
        def wrapper(*args: Any, **kwargs: Any) -> Any:
            scope = self._fresh()
            scope._enter()
            try:
                result = fn(*args, **kwargs)
            except BaseException as exc:
                scope._exit(exc)
                raise
            scope._exit(None)
            return result

        return wrapper  # type: ignore[return-value]


class _RunScope(_Scope):
    def _exit(self, exc: BaseException | None) -> None:
        run = _run.get()
        super()._exit(exc)
        if run is None or self._value is None:
            return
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


def resolve_agent(call_agent: str | None, default: str | None) -> tuple[str, str]:
    """(agent name, identity source), first match wins (design 9.2): memvoy.agent() > the store call's
    agent argument > OTel service.name > MEMVOY_AGENT > "unknown"."""
    explicit = _agent.get()
    if explicit is not None:
        return explicit, "context"
    if isinstance(call_agent, str) and AGENT_NAME.fullmatch(call_agent):
        return call_agent, "call"
    service = _otel_service_name()
    if service is not None and AGENT_NAME.fullmatch(service):
        return service, "otel"
    if default is not None:
        return default, "config"
    return "unknown", "unknown"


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
        return {"ref": fw if OPAQUE_ID.fullmatch(fw) else hasher.native(fw), "link_source": "framework"}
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
