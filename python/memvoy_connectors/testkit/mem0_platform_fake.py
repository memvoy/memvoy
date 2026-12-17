"""A fake Mem0 Platform API (api.mem0.ai) for tests: the read routes of `mem0_platform_api`, served over
loopback HTTP from an in-memory project.

Response shapes follow the Mem0 docs (v3 list, v1 get/history/entities/ping, checked 2026-12-17) and
will be re-recorded from the live API once a test key exists. Details the docs leave open are knobs
(`shuffle`: no stable order between pages), so tests cover the unfavourable case. `fail_next()` scripts
429/5xx/404 answers. `requests` logs (method, path) for read-only assertions.

Test writes (`add`, `update`, `delete`) act on the project directly, as an app using Mem0 would.
"""

from __future__ import annotations

import json
import random
import re
import threading
import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import parse_qs, urlsplit

SCOPE_FIELDS = {"user_id": "user_id", "agent_id": "agent_id", "app_id": "app_id", "run_id": "session_id"}
TIME_FIELDS = ("created_at", "updated_at")
NOT_FOUND = {"error": "Memory not found!"}
_OPS = {"gt", "gte", "lt", "lte"}


def _iso(t: datetime) -> str:
    return t.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


class FakePlatform:
    def __init__(
        self,
        api_key: str = "m0-test-key",
        org_id: str = "org_fake1",
        project_id: str = "proj_fake1",
        *,
        shuffle: bool = False,
        realtime: bool = True,
        seed: int = 7,
    ) -> None:
        self.api_key, self.org_id, self.project_id = api_key, org_id, project_id
        self.shuffle, self.realtime = shuffle, realtime
        self.memories: dict[str, dict[str, Any]] = {}
        self.histories: dict[str, list[dict[str, Any]]] = {}
        self.requests: list[tuple[str, str]] = []
        self.now = datetime.now(timezone.utc) - timedelta(days=1)
        self.unlisted: set[str] = set()  # ids the list leaves out though GET has them (a listing glitch)
        self._faults: list[tuple[int, Any, str | None]] = []
        self._rng = random.Random(seed)
        self._lock = threading.Lock()
        self._server: ThreadingHTTPServer | None = None

    # --- project mutations (an app writing to Mem0) ----------------------------------------------

    def tick(self, seconds: float = 1.0) -> str:
        """The next stamp: `seconds` after the last one; with `realtime`, the real time if that is later
        (so a connector polling up to its own clock sees the write)."""
        self.now += timedelta(seconds=seconds)
        if self.realtime:
            self.now = max(self.now, datetime.now(timezone.utc))
        return _iso(self.now)

    def add(self, text: str, *, step: float = 1e-3, **scope: str) -> str:
        """Add a memory with scope keys user_id, agent_id, app_id, run_id (stored as session_id)."""
        mid = str(uuid.UUID(int=self._rng.getrandbits(128), version=4))
        ts = self.tick(step)
        rec: dict[str, Any] = {
            "id": mid,
            "memory": text,
            "metadata": None,
            "categories": None,
            "structured_attributes": None,
            "replaced_by": None,
            "synthesized": False,
            "expiration_date": None,
            "lifecycle_state": "active",
            "created_at": ts,
            "updated_at": ts,
        }
        for key, wire in SCOPE_FIELDS.items():
            rec[wire] = scope.pop(key, None)
        if scope:
            raise TypeError("unknown scope key")
        with self._lock:
            self.memories[mid] = rec
            self.histories[mid] = [self._history(rec, "ADD", None)]
        return mid

    def update(self, mid: str, text: str) -> None:
        with self._lock:
            rec = self.memories[mid]
            old = rec["memory"]
            rec["memory"], rec["updated_at"] = text, self.tick(1e-3)
            self.histories[mid].append(self._history(rec, "UPDATE", old))

    def delete(self, mid: str) -> None:
        with self._lock:
            rec = self.memories.pop(mid)
            self.histories[mid].append(self._history(rec, "DELETE", rec["memory"]))

    def set_expiry(self, mid: str, date: str | None) -> None:
        """Mem0 `expiration_date` (YYYY-MM-DD). An expired memory is left out of the list (Mem0's
        `show_expired` defaults to false) but GET still returns it."""
        with self._lock:
            self.memories[mid]["expiration_date"] = date

    def fail_next(
        self, status: int, body: Any = None, *, retry_after: str | None = None, times: int = 1
    ) -> None:
        with self._lock:
            self._faults.extend(
                [(status, body if body is not None else {"error": "fault"}, retry_after)] * times
            )

    def _history(self, rec: dict[str, Any], event: str, old: str | None) -> dict[str, Any]:
        h = {k: rec.get(k) for k in ("user_id", "agent_id", "app_id", "session_id", "categories", "metadata")}
        h.update(
            id=str(uuid.UUID(int=self._rng.getrandbits(128), version=4)),
            memory_id=rec["id"],
            input=[{"role": "user", "content": rec["memory"]}],
            old_memory=old,
            new_memory=rec["memory"],
            event=event,
            created_at=_iso(self.now),
            updated_at=_iso(self.now),
        )
        return h

    # --- server ----------------------------------------------------------------------------------

    @property
    def url(self) -> str:
        assert self._server is not None
        return f"http://127.0.0.1:{self._server.server_address[1]}"

    @contextmanager
    def serve(self) -> Iterator[FakePlatform]:
        fake = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args: object) -> None:  # no request logging (bodies hold text)
                pass

            def do_GET(self) -> None:
                fake._handle(self, "GET")

            def do_POST(self) -> None:
                fake._handle(self, "POST")

            def do_PUT(self) -> None:
                fake._handle(self, "PUT")

            def do_DELETE(self) -> None:
                fake._handle(self, "DELETE")

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        thread = threading.Thread(target=self._server.serve_forever, args=(0.05,), daemon=True)
        thread.start()
        try:
            yield self
        finally:
            self._server.shutdown()
            self._server.server_close()
            thread.join()

    def _handle(self, h: BaseHTTPRequestHandler, method: str) -> None:
        parts = urlsplit(h.path)
        length = int(h.headers.get("Content-Length") or 0)
        raw = h.rfile.read(length) if length else b""
        with self._lock:
            self.requests.append((method, parts.path))
            if self._faults:
                status, body, retry_after = self._faults.pop(0)
                return _reply(h, status, body, retry_after)
            if h.headers.get("Authorization") != "Token " + self.api_key:
                return _reply(h, 401, {"detail": "Invalid API key"})
            status, body = self._route(method, parts.path, parse_qs(parts.query), raw)
        _reply(h, status, body)

    def _route(self, method: str, path: str, query: dict[str, list[str]], raw: bytes) -> tuple[int, Any]:
        if method == "GET" and path == "/v1/ping/":
            return 200, {
                "status": "ok",
                "org_id": self.org_id,
                "project_id": self.project_id,
                "user_email": "owner@example.invalid",
            }
        if method == "POST" and path == "/v3/memories/":
            return self._list(query, raw)
        m = re.fullmatch(r"/v1/memories/([^/]+)/(history/)?", path)
        if method == "GET" and m:
            if m.group(2):
                return 200, list(self.histories.get(m.group(1), []))
            rec = self.memories.get(m.group(1))
            return (200, dict(rec)) if rec else (404, NOT_FOUND)
        if method == "GET" and path == "/v1/entities/":
            return 200, self._entities(int(query.get("page", ["1"])[0]))
        return 405, {"error": "write route called on the fake"}

    def _list(self, query: dict[str, list[str]], raw: bytes) -> tuple[int, Any]:
        try:
            filters = json.loads(raw or b"{}").get("filters")
            page = int(query.get("page", ["1"])[0])
            size = int(query.get("page_size", ["100"])[0])
            if (
                not isinstance(filters, dict)
                or not _positive_entity(filters)
                or page < 1
                or not 1 <= size <= 200
            ):
                raise ValueError
            today = datetime.now(timezone.utc).strftime("%Y-%m-%d")
            rows = [
                r
                for r in self.memories.values()
                if _match(filters, r)
                and not (r["expiration_date"] and r["expiration_date"] < today)
                and r["id"] not in self.unlisted
            ]
        except (ValueError, TypeError, AttributeError):
            return 400, {"error": "invalid filters"}
        if self.shuffle:
            self._rng.shuffle(rows)
        chunk = rows[(page - 1) * size : page * size]
        more = page * size < len(rows)
        return 200, {
            "count": len(rows),
            "next": f"?page={page + 1}" if more else None,
            "previous": f"?page={page - 1}" if page > 1 else None,
            "results": [dict(r) for r in chunk],
        }

    def _entities(self, page: int, size: int = 50) -> dict[str, Any]:
        seen: dict[tuple[str, str], None] = {}
        for rec in self.memories.values():
            for key, wire in SCOPE_FIELDS.items():
                if rec.get(wire):
                    seen[(key[:-3], rec[wire])] = None
        everything = [
            {
                "id": f"e{i}",
                "name": name,
                "type": kind,
                "created_at": _iso(self.now),
                "updated_at": _iso(self.now),
                "owner": "owner",
                "metadata": None,
            }
            for i, (kind, name) in enumerate(seen)
        ]
        more = page * size < len(everything)
        return {
            "count": len(everything),
            "next": f"?page={page + 1}" if more else None,
            "previous": None,
            "results": everything[(page - 1) * size : page * size],
        }


def _positive_entity(f: dict[str, Any]) -> bool:
    for key, value in f.items():
        if key in ("AND", "OR") and any(_positive_entity(x) for x in value):
            return True
        if key in SCOPE_FIELDS:
            return True
    return False


def _match(f: dict[str, Any], rec: dict[str, Any]) -> bool:
    for key, cond in f.items():
        if key == "AND":
            ok = all(_match(x, rec) for x in cond)
        elif key == "OR":
            ok = any(_match(x, rec) for x in cond)
        elif key == "NOT":
            ok = not any(_match(x, rec) for x in cond)
        elif key in SCOPE_FIELDS:
            value = rec.get(SCOPE_FIELDS[key])
            ok = value is not None if cond == "*" else value == cond
        elif key in TIME_FIELDS and isinstance(cond, dict) and set(cond) <= _OPS:
            ok = all(_cmp(op, _parse(rec[key]), _parse(v)) for op, v in cond.items())
        else:
            raise ValueError
        if not ok:
            return False
    return True


def _parse(text: str) -> datetime:
    t = datetime.fromisoformat(text.replace("Z", "+00:00"))
    return t if t.tzinfo else t.replace(tzinfo=timezone.utc)


def _cmp(op: str, a: datetime, b: datetime) -> bool:
    return {"gt": a > b, "gte": a >= b, "lt": a < b, "lte": a <= b}[op]


def _reply(h: BaseHTTPRequestHandler, status: int, body: Any, retry_after: str | None = None) -> None:
    data = json.dumps(body).encode()
    h.send_response(status)
    h.send_header("Content-Type", "application/json")
    h.send_header("Content-Length", str(len(data)))
    if retry_after is not None:
        h.send_header("Retry-After", retry_after)
    h.end_headers()
    h.wfile.write(data)
