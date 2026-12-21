"""Read-only HTTP client for hosted Mem0 (Mem0 Platform, api.mem0.ai), used by the mem0_platform connector.

Only the read routes below can be called: anything else raises `WriteRefused` before any I/O, so the
connector stays read-only even with a key that could write (Mem0 has no read-only API keys). The list
route is a POST, but a read:

    GET  /v1/ping/                        org_id and project_id of the key
    POST /v3/memories/                    list with filters, pages of up to 200
    GET  /v1/memories/<id>/               one memory
    GET  /v1/memories/<id>/history/       its ADD/UPDATE/DELETE history
    GET  /v1/entities/                    users, agents, apps and runs

Requests are paced by a request bucket (`requests_per_s`, default 1). The host's row throttle does not
fit an API whose cost is per request. A 429, a 5xx or a network error is retried with back-off (honouring
`Retry-After`) while the retries fit in `retry_budget_s`, which stays under the host's 30 s call
timeout; then `RateLimited` or `Unavailable` is raised. Errors carry no message and are not chained, so
nothing from the API (memory text included) can reach a log; the host reports them by class name.

`get_memory()` returns None only on a positive "not found" (404 with Mem0's "Memory not found" error).
Any other answer raises, so a wrong key, a wrong project or an outage never reads as a delete.
"""

from __future__ import annotations

import ipaddress
import json
import re
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from email.utils import parsedate_to_datetime
from typing import Any

from memvoy._version import __version__

DEFAULT_BASE_URL = "https://api.mem0.ai"
MAX_PAGE_SIZE = 200
MAX_BODY = 32 * 1024 * 1024  # 200 memories with large metadata stay far below this
USER_AGENT = f"memvoy-connectors/{__version__}"

_ID = r"[A-Za-z0-9_-]{1,128}"
_READ_ROUTES = (
    ("GET", re.compile(r"/v1/ping/")),
    ("POST", re.compile(r"/v3/memories/")),
    ("GET", re.compile(rf"/v1/memories/{_ID}/")),
    ("GET", re.compile(rf"/v1/memories/{_ID}/history/")),
    ("GET", re.compile(r"/v1/entities/")),
)
_NOT_FOUND = re.compile(r"memory not found", re.IGNORECASE)


class PlatformError(Exception):
    """Base class. Never carries a message: report by class name."""

    def __init__(self, status: int | None = None) -> None:
        super().__init__()
        self.status = status


class WriteRefused(PlatformError):
    """A route outside the read allowlist was requested; nothing was sent."""


class InsecureEndpoint(PlatformError):
    """The base URL is plain http to a host that is not loopback: the key would travel in clear."""


class AuthFailed(PlatformError):
    """401/403: the key is wrong, revoked, or has no access to the project."""


class RateLimited(PlatformError):
    """429 still returned when the retry budget ran out."""


class Unavailable(PlatformError):
    """5xx, timeout or network error still failing when the retry budget ran out."""


class UnexpectedResponse(PlatformError):
    """Any other status, a body that is not the expected JSON, or a body over MAX_BODY."""


class ProjectMismatch(PlatformError):
    """The key belongs to another project than the configured one."""


@dataclass(frozen=True)
class Page:
    count: int  # total matching memories, as the API reports it
    results: list[dict[str, Any]] = field(repr=False)
    has_next: bool


@dataclass
class _Bucket:
    rate: float
    clock: Callable[[], float]
    sleep: Callable[[float], None]
    _next: float = 0.0
    _lock: threading.Lock = field(default_factory=threading.Lock)

    def take(self) -> None:
        if self.rate <= 0:
            return
        with self._lock:
            now = self.clock()
            at = max(now, self._next)
            self._next = at + 1.0 / self.rate
        if at > now:
            self.sleep(at - now)


def _check_base_url(base_url: str) -> str:
    parts = urllib.parse.urlsplit(base_url)
    if parts.scheme not in ("https", "http") or not parts.hostname:
        raise UnexpectedResponse
    if parts.scheme == "http":
        host = parts.hostname
        try:
            loopback = host == "localhost" or ipaddress.ip_address(host).is_loopback
        except ValueError:
            loopback = False
        if not loopback:
            raise InsecureEndpoint
    return base_url.rstrip("/")


class PlatformClient:
    def __init__(
        self,
        api_key: str,
        base_url: str = DEFAULT_BASE_URL,
        *,
        requests_per_s: float = 1.0,
        timeout_s: float = 10.0,
        retry_budget_s: float = 15.0,
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        self._key = api_key
        self._base = _check_base_url(base_url)
        self._timeout = timeout_s
        self._retry_budget = retry_budget_s
        self._clock = clock
        self._sleep = sleep
        self._bucket = _Bucket(requests_per_s, clock, sleep)
        self.requests = 0  # requests sent, retries included (status and pacing)
        self.rate_limited = 0  # 429 answers received

    def __repr__(self) -> str:
        return "PlatformClient()"  # never the key

    # --- routes ----------------------------------------------------------------------------------

    def ping(self) -> dict[str, Any]:
        """{"org_id", "project_id", ...} of the key."""
        return self._object(self._request("GET", "/v1/ping/"))

    def confirm_project(self, project_id: str | None) -> tuple[str, str]:
        """(org_id, project_id) of the key; ProjectMismatch if `project_id` is given and differs."""
        data = self.ping()
        org, project = data.get("org_id"), data.get("project_id")
        if not isinstance(org, str) or not isinstance(project, str) or not org or not project:
            raise UnexpectedResponse
        if project_id is not None and project_id != project:
            raise ProjectMismatch
        return org, project

    def list_memories(self, filters: Mapping[str, Any], page: int, page_size: int = MAX_PAGE_SIZE) -> Page:
        if page < 1 or not 1 <= page_size <= MAX_PAGE_SIZE:
            raise ValueError("page")
        query = urllib.parse.urlencode({"page": page, "page_size": page_size})
        body = self._object(self._request("POST", "/v3/memories/", query, {"filters": filters}))
        results, count = body.get("results"), body.get("count")
        if not isinstance(results, list) or not all(isinstance(r, dict) for r in results):
            raise UnexpectedResponse
        if not isinstance(count, int) or isinstance(count, bool):
            raise UnexpectedResponse
        return Page(count, results, body.get("next") is not None)

    def get_memory(self, memory_id: str) -> dict[str, Any] | None:
        status, body = self._request("GET", f"/v1/memories/{_path_id(memory_id)}/", allow_404=True)
        if status == 404:
            if _is_not_found(body):
                return None
            raise UnexpectedResponse(404)
        return self._object((status, body))

    def history(self, memory_id: str, missing_ok: bool = False) -> list[dict[str, Any]]:
        """The memory's history rows. With missing_ok, a positive "not found" (404 with Mem0's error) is
        no rows: hosted history after a delete is unverified (plan-export contract, open point 2)."""
        status, body = self._request(
            "GET", f"/v1/memories/{_path_id(memory_id)}/history/", allow_404=missing_ok
        )
        if status == 404:
            if _is_not_found(body):
                return []
            raise UnexpectedResponse(404)
        rows = self._array((status, body))
        if not all(isinstance(r, dict) for r in rows):
            raise UnexpectedResponse
        return rows

    def entities(self, page: int = 1) -> Page:
        """One page of users, agents, apps and runs (`type`, `name`)."""
        query = urllib.parse.urlencode({"page": page})
        body = self._object(self._request("GET", "/v1/entities/", query))
        results = body.get("results")
        if not isinstance(results, list) or not all(isinstance(r, dict) for r in results):
            raise UnexpectedResponse
        count = body.get("count")
        count = count if isinstance(count, int) and not isinstance(count, bool) else len(results)
        return Page(count, results, body.get("next") is not None)

    # --- transport -------------------------------------------------------------------------------

    def _request(
        self,
        method: str,
        path: str,
        query: str = "",
        payload: object = None,
        *,
        allow_404: bool = False,
    ) -> tuple[int, bytes]:
        if not any(m == method and rx.fullmatch(path) for m, rx in _READ_ROUTES):
            raise WriteRefused
        url = self._base + path + ("?" + query if query else "")
        data = None if payload is None else json.dumps(payload).encode("utf-8")
        deadline = self._clock() + self._retry_budget
        attempt = 0
        while True:
            self._bucket.take()
            self.requests += 1
            status, body, retry_after = self._send(method, url, data)
            if status is not None and 200 <= status < 300:
                return status, body
            if status == 404 and allow_404:
                return status, body
            if status in (401, 403):
                raise AuthFailed(status)
            retryable = status is None or status == 429 or status >= 500
            if status == 429:
                self.rate_limited += 1
            if not retryable:
                raise UnexpectedResponse(status)
            wait = retry_after if retry_after is not None else min(8.0, 0.5 * 2**attempt)
            if self._clock() + wait > deadline:
                raise (RateLimited if status == 429 else Unavailable)(status)
            self._sleep(wait)
            attempt += 1

    def _send(self, method: str, url: str, data: bytes | None) -> tuple[int | None, bytes, float | None]:
        req = urllib.request.Request(url, data=data, method=method)
        req.add_header("Authorization", "Token " + self._key)
        req.add_header("Accept", "application/json")
        req.add_header("User-Agent", USER_AGENT)
        if data is not None:
            req.add_header("Content-Type", "application/json")
        try:
            with _OPENER.open(req, timeout=self._timeout) as resp:
                return resp.status, _read(resp), None
        except urllib.error.HTTPError as err:
            try:
                body = _read(err)
            except PlatformError:
                body = b""
            return err.code, body, _retry_after(err.headers.get("Retry-After"))
        except (OSError, ValueError):  # URLError, timeouts, resets, http.client errors
            return None, b"", None

    @staticmethod
    def _json(response: tuple[int, bytes]) -> object:
        try:
            return json.loads(response[1])
        except ValueError:
            raise UnexpectedResponse(response[0]) from None

    def _object(self, response: tuple[int, bytes]) -> dict[str, Any]:
        value = self._json(response)
        if not isinstance(value, dict):
            raise UnexpectedResponse(response[0])
        return value

    def _array(self, response: tuple[int, bytes]) -> list[Any]:
        value = self._json(response)
        if not isinstance(value, list):
            raise UnexpectedResponse(response[0])
        return value


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """A redirect could carry the key to another host: treat it as an unexpected answer."""

    def redirect_request(self, *args: object, **kwargs: object) -> None:
        return None


# No ProxyHandler from the environment (HTTPS_PROXY, ALL_PROXY): the key goes to the base URL directly.
_OPENER = urllib.request.build_opener(_NoRedirect, urllib.request.ProxyHandler({}))


def _path_id(memory_id: str) -> str:
    if not isinstance(memory_id, str) or not re.fullmatch(_ID, memory_id):
        raise ValueError("memory id")
    return memory_id


def _read(resp: Any) -> bytes:
    body = resp.read(MAX_BODY + 1)
    if len(body) > MAX_BODY:
        raise UnexpectedResponse
    return bytes(body)


def _is_not_found(body: bytes) -> bool:
    try:
        value = json.loads(body)
    except ValueError:
        return False
    if not isinstance(value, dict):
        return False
    return any(isinstance(value.get(k), str) and _NOT_FOUND.search(value[k]) for k in ("error", "detail"))


def _retry_after(value: str | None) -> float | None:
    if not value:
        return None
    try:
        return max(0.0, float(value))
    except ValueError:
        pass
    try:
        return max(0.0, parsedate_to_datetime(value).timestamp() - time.time())
    except (TypeError, ValueError):
        return None
