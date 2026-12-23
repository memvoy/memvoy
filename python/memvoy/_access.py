"""F2 access rules and the read guard (hub specs/f2-enforce-server.md, f2-minimal-setup-server.md §3;
briefs/f2-enforce-mode.md; DECISIONS 2026-12-16).

The collector serves each agent token its rules document, `GET /v1/access/rules`:

    {"generated_at", "caller": {"agent": <bound name> | null, "verified": bool}, "install_mode",
     "rules": [{"id", "kind", "mode", "agent"?, "scope"?, "kids"?, "targets"?, "allowed_agents"?,
                "category"?, "writers"?: [{"target", "agent"}], "writers_truncated"?,
                "first_owners"?: [{"target", "owner"}], "first_owners_truncated"?}]}

Each producer (one per agent file, so per token) fetches it on its sender thread at start and every 60 s
with ETag/304, sends `Memvoy-Rule-Kinds` (the kinds this SDK enforces), and keeps the last document on
disk next to its spill files, so a restart enforces at once. The parser is strict (P6) and capped; a
document it refuses is logged and the last one stays. Rule kinds it does not know are skipped (logged once,
`unknown_kinds` in status), so a newer server can add kinds.

The guard (`Index.check`) runs on the application's thread on every Mem0 read, after the store answered:
per result, every rule that would refuse it gives a verdict `blocked {rule_id, mode, cause}`; the one
recorded is enforce before detect, then the lowest rule_id in byte order. A result with an enforce verdict
is dropped from what the agent gets (still recorded on memory.read); detect only records.
- owner (built in): a read scoped to user X (its user_id filter) returns only user X's memories. A result
  with no user_id: `unknown_owner` (fail closed). `first_owners` (Mem0 gaps G4b; asks 0f3ccc98 A, 952d4408
  A): memories relabelled to another owner without a Memvoy command (an unresolved scope_changed finding),
  by native-id keyed hash, with the keyed hash of the user_id they were first seen under. Such a result
  counts as its first owner's: a read scoped to anyone else gets `rule`, whatever its user_id says now.
  Entries under another key id cannot be matched and are skipped (counted in status), as is a cut list
  (`first_owners_truncated`): failing closed would refuse every scoped read.
- agent_private {agent, writers}: only `agent` may read the memories listed in `writers` (by native-id
  keyed hash). Listed and the caller is not that agent: `rule`; not listed while `writers_truncated`:
  `unknown_owner` (it may be one of the agent's).
- label {scope, kids, targets, allowed_agents}: a result whose native id (scope memory) or user_id (scope
  user) hashes to a target is readable only by `allowed_agents`. An SDK whose key id is not in `kids`
  cannot tell: every result is blocked with `key_unknown`; scope user and a result with no user_id:
  `unknown_owner`.
- category {id = category, writers}: a result whose text, as the store returned it, holds the category
  (`_detect`, at read time) is readable only by its writer: the verified caller the server names as the
  memory's writer (in any category or agent_private rule's `writers`), or, with no writer known, this
  process if it wrote that memory itself (not for an unverified caller; kept when no document was ever
  fetched). Another writer: `rule`; none known: `unknown_owner`.
  credential, payment_card and gov_id act by mode on high-confidence hits; low hits, health and finance
  only detect. A scan that could not cover the text (the 64 KB read-time cap, a detector error) is
  `scan_incomplete` for the three (fail closed).
The caller is the document's `caller`; an unverified one (a legacy multi-name token) never passes an
allowed_agents or agent_private check. Rules are by the effective mode the server computed.

No document ever fetched (nor on disk): the owner rule and the credential, payment_card and gov_id
category rules (every writer unknown), in detect, or in enforce when blocking is required
(`access_enforce`: the agent file or MEMVOY_ACCESS_ENFORCE). A document whose last confirmation (a 200 or
a 304) is more than 10 minutes old is still enforced (decided: no lockdown); `stale` in status,
and the server raises the alert.

Nothing here logs a value: rule ids, kinds and counts only.
"""

from __future__ import annotations

import json
import logging
import os
import re
import threading
import time
from collections import OrderedDict
from collections.abc import Callable, Iterable, Mapping
from contextlib import suppress
from dataclasses import dataclass, field

import orjson

logger = logging.getLogger(__name__)

PATH = "/v1/access/rules"
KINDS_HEADER = "Memvoy-Rule-Kinds"
# Memvoy-Rule-Kinds: the rule kinds enforced, plus owner_first (the owner rule's first_owners, G4b).
ENFORCED_KINDS = ("owner", "owner_first", "agent_private", "label", "category")
REFRESH_S = 60.0
STALE_S = 600.0
MAX_BYTES = 8 * 1024 * 1024
MAX_RULES = 1000  # live rules besides owner and the built-in category rules
MAX_HASHES_PER_TARGET = 8
MAX_TARGETS = 1000 * MAX_HASHES_PER_TARGET  # hashes per label rule: 1,000 targets, one hash per kid
MAX_ALLOWED = 64
MAX_HASHES = 100_000  # targets, writers and first owners, all rules together
CATEGORIES = frozenset({"credential", "payment_card", "gov_id", "health", "finance"})
BLOCKING_CATEGORIES = ("credential", "payment_card", "gov_id")  # the others only ever detect
MODES = frozenset({"detect", "enforce"})
KNOWN_KINDS = frozenset({"owner", "category", "agent_private", "label"})
FILE_VERSION = 1
OWN_WRITES_S = 600.0  # decided (Maruf, ask e86e33b6 A): a memory this token wrote is its own for 10 min
OWN_WRITES_MAX = 10_000  # ... at most this many, oldest out first (then unknown_owner: fail closed)
READ_SCAN_MAX_CHARS = 65_536  # the read-time scan covers the first 64 KB of a result (spec §3)

_ULID = re.compile(r"[0-7][0-9A-HJKMNP-TV-Z]{25}")
_HASH = re.compile(r"k([1-9][0-9]{0,3}):[A-Za-z0-9_-]{43}")
_AGENT = re.compile(r"[A-Za-z0-9_.:-]{1,128}")  # defs.json agent_name
_KIND = re.compile(r"[a-z_]{1,32}")


class AccessError(ValueError):
    """A rules document that is not the documented shape (the message is a constant)."""


@dataclass(frozen=True)
class Caller:
    agent: str | None
    verified: bool


UNKNOWN_CALLER = Caller(None, False)


@dataclass(frozen=True)
class Rule:
    id: str
    kind: str
    mode: str
    agent: str | None = None  # agent_private
    scope: str | None = None  # label: memory | user
    kids: frozenset[int] = frozenset()  # label
    targets: frozenset[str] = frozenset()  # label
    allowed: frozenset[str] = frozenset()  # label: allowed_agents
    writers: Mapping[str, str] = field(default_factory=dict)  # category, agent_private: target -> agent
    truncated: bool = False  # writers_truncated, first_owners_truncated
    first_owners: Mapping[str, frozenset[str]] = field(default_factory=dict)  # owner: target -> user hashes


@dataclass(frozen=True)
class Rules:
    caller: Caller
    install_mode: str
    rules: tuple[Rule, ...]
    unknown_kinds: frozenset[str] = frozenset()

    def has(self, kind: str) -> bool:
        return any(r.kind == kind for r in self.rules)


def parse(body: bytes) -> Rules:
    """Strict: one JSON object, no duplicate keys, every field of the documented type, within the caps.
    Unknown top-level keys and fields are ignored (an open envelope); unknown rule kinds are skipped."""
    if len(body) > MAX_BYTES:
        raise AccessError("document too large")

    def no_duplicates(pairs: list[tuple[str, object]]) -> dict[str, object]:
        d = dict(pairs)
        if len(d) != len(pairs):
            raise AccessError("duplicate key")
        return d

    try:
        doc = json.loads(body.decode("utf-8"), object_pairs_hook=no_duplicates)
    except ValueError as exc:  # UnicodeDecodeError, JSONDecodeError (AccessError passes through as is)
        if isinstance(exc, AccessError):
            raise
        raise AccessError("not a JSON object") from exc
    if not isinstance(doc, dict):
        raise AccessError("not a JSON object")
    caller_doc, install, rules_doc = doc.get("caller"), doc.get("install_mode"), doc.get("rules")
    if not isinstance(caller_doc, dict) or not isinstance(caller_doc.get("verified"), bool):
        raise AccessError("bad caller")
    agent = caller_doc.get("agent")
    if agent is not None and not (isinstance(agent, str) and _AGENT.fullmatch(agent)):
        raise AccessError("bad caller")
    if install not in MODES or not isinstance(rules_doc, list):
        raise AccessError("bad install_mode or rules")
    rules: list[Rule] = []
    unknown: set[str] = set()
    ids: set[str] = set()
    hashes = custom = 0
    for raw in rules_doc:
        if not isinstance(raw, dict):
            raise AccessError("bad rule")
        kind = raw.get("kind")
        if not isinstance(kind, str) or not _KIND.fullmatch(kind):
            raise AccessError("bad rule kind")
        if kind not in KNOWN_KINDS:
            unknown.add(kind)
            continue
        rule = _rule(raw, kind)
        if rule.id in ids:
            raise AccessError("duplicate rule id")
        ids.add(rule.id)
        if kind in ("agent_private", "label"):
            custom += 1
        hashes += len(rule.targets) + len(rule.writers) + sum(len(o) for o in rule.first_owners.values())
        rules.append(rule)
    if custom > MAX_RULES or hashes > MAX_HASHES:
        raise AccessError("over the caps")
    return Rules(Caller(agent, caller_doc["verified"]), install, tuple(rules), frozenset(unknown))


def _rule(raw: dict[str, object], kind: str) -> Rule:
    rid, mode = raw.get("id"), raw.get("mode")
    if not isinstance(rid, str) or mode not in MODES:
        raise AccessError("bad rule id or mode")
    assert isinstance(mode, str)
    if kind == "owner":
        if rid != "owner":
            raise AccessError("bad owner rule")
        first, truncated = _first_owners(raw)
        return Rule(rid, kind, mode, first_owners=first, truncated=truncated)
    if kind == "category":
        if rid not in CATEGORIES or raw.get("category") != rid:
            raise AccessError("bad category rule")
        writers, truncated = _writers(raw)
        return Rule(rid, kind, mode, writers=writers, truncated=truncated)
    if not _ULID.fullmatch(rid):
        raise AccessError("bad rule id")
    if kind == "agent_private":
        agent = raw.get("agent")
        if not isinstance(agent, str) or not _AGENT.fullmatch(agent):
            raise AccessError("bad agent_private rule")
        writers, truncated = _writers(raw)
        return Rule(rid, kind, mode, agent=agent, writers=writers, truncated=truncated)
    scope, kids, targets, allowed = (
        raw.get("scope"),
        raw.get("kids"),
        raw.get("targets"),
        raw.get("allowed_agents"),
    )
    if scope not in ("memory", "user"):
        raise AccessError("bad label rule")
    assert isinstance(scope, str)
    if not isinstance(kids, list) or not all(type(k) is int and 1 <= k <= 9999 for k in kids):
        raise AccessError("bad label rule")
    if not isinstance(targets, list) or not 0 < len(targets) <= MAX_TARGETS:
        raise AccessError("bad label rule")
    if not all(isinstance(t, str) and _HASH.fullmatch(t) for t in targets):
        raise AccessError("bad label rule")
    if allowed is None:
        allowed = []
    if not isinstance(allowed, list) or len(allowed) > MAX_ALLOWED:
        raise AccessError("bad label rule")
    if not all(isinstance(a, str) and _AGENT.fullmatch(a) for a in allowed):
        raise AccessError("bad label rule")
    return Rule(
        rid,
        kind,
        mode,
        scope=scope,
        kids=frozenset(kids),
        targets=frozenset(targets),
        allowed=frozenset(allowed),
    )


def _first_owners(raw: dict[str, object]) -> tuple[dict[str, frozenset[str]], bool]:
    """The owner rule's first owners: target -> the user_id hashes it was first seen under (one per key
    namespace, so usually one)."""
    first, truncated = raw.get("first_owners", []), raw.get("first_owners_truncated", False)
    if not isinstance(first, list) or not isinstance(truncated, bool) or len(first) > MAX_HASHES:
        raise AccessError("bad first_owners")
    out: dict[str, set[str]] = {}
    for f in first:
        if not isinstance(f, dict):
            raise AccessError("bad first_owners")
        target, owner = f.get("target"), f.get("owner")
        if not (isinstance(target, str) and _HASH.fullmatch(target)):
            raise AccessError("bad first_owners")
        if not (isinstance(owner, str) and _HASH.fullmatch(owner)):
            raise AccessError("bad first_owners")
        out.setdefault(target, set()).add(owner)
    return {t: frozenset(o) for t, o in out.items()}, truncated


def _writers(raw: dict[str, object]) -> tuple[dict[str, str], bool]:
    writers, truncated = raw.get("writers", []), raw.get("writers_truncated", False)
    if not isinstance(writers, list) or not isinstance(truncated, bool) or len(writers) > MAX_HASHES:
        raise AccessError("bad writers")
    out: dict[str, str] = {}
    for w in writers:
        if not isinstance(w, dict):
            raise AccessError("bad writers")
        target, agent = w.get("target"), w.get("agent")
        if not (isinstance(target, str) and _HASH.fullmatch(target)):
            raise AccessError("bad writers")
        if not (isinstance(agent, str) and _AGENT.fullmatch(agent)):
            raise AccessError("bad writers")
        out[target] = agent
    return out, truncated


# ---- the guard ---------------------------------------------------------------------------------------


@dataclass(frozen=True)
class Verdict:
    rule_id: str
    mode: str
    cause: str

    def wire(self) -> dict[str, str]:
        return {"rule_id": self.rule_id, "mode": self.mode, "cause": self.cause}


def order(v: Verdict) -> tuple[int, bytes]:
    return (0 if v.mode == "enforce" else 1, v.rule_id.encode())


@dataclass(frozen=True)
class Result:
    """One read result as the guard sees it: its native-id keyed hash (None: no usable id) and its
    user_id value as the store returned it (None: none)."""

    native_hash: str | None
    user: str | None


class Index:
    """A rules document indexed for one key id: each result costs a few dict lookups, whatever the number
    of rules. Built off the application's thread (on fetch, or once when loaded from disk)."""

    def __init__(self, rules: Rules | None, kid: int, required: bool = False) -> None:
        self.rules = rules
        caller = rules.caller if rules is not None else UNKNOWN_CALLER
        me = caller.agent if caller.verified else None  # an unverified caller passes no agent check
        self.owner: str | None = None  # the owner rule's mode
        self.always: list[Verdict] = []  # every result (key_unknown)
        self.by_memory: dict[str, list[Verdict]] = {}
        self.by_user: dict[str, list[Verdict]] = {}
        self.no_user: list[Verdict] = []  # scope-user labels, for a result with no user_id
        self.no_id: list[Verdict] = []  # rules that need the native id, for a result without one
        self.truncated: list[tuple[Verdict, Mapping[str, str]]] = []  # agent_private with writers cut
        self.users = False  # whether results' user_ids need hashing
        self.first: dict[str, frozenset[str]] = {}  # owner rule's first_owners under this kid
        self.first_skipped = 0  # first_owners entries under another kid
        self.first_truncated = False
        self.me = me
        # Own writes stand in for the server's writer only for a verified caller, or before any document
        # (spec §3: an unverified caller is never the writer; a legacy multi-name token shares one producer).
        self.own_writes = rules is None or caller.verified
        self.categories: dict[str, str] = {}  # category rule id -> mode (a rule that is off is absent)
        self.writer_of: dict[str, str] = {}  # native-id hash -> verified writer (category, agent_private)
        if rules is None:  # never fetched: the built-in rules, no server data needed (every writer unknown)
            self.owner = "enforce" if required else "detect"
            self.categories = dict.fromkeys(BLOCKING_CATEGORIES, self.owner)
            self.enforcing = required
            return
        modes: set[str] = set()
        prefix = f"k{kid}:"
        for r in rules.rules:
            if r.kind == "owner":
                self.owner = r.mode
                modes.add(r.mode)
                self.first_truncated = r.truncated
                for target, owners in r.first_owners.items():
                    mine = frozenset(o for o in owners if o.startswith(prefix))
                    if target.startswith(prefix) and mine:
                        self.first[target] = mine
                    else:
                        self.first_skipped += 1
            elif r.kind in ("agent_private", "label"):
                modes.add(r.mode)
            elif r.kind == "category":
                self.categories[r.id] = r.mode if r.id in BLOCKING_CATEGORIES else "detect"
                modes.add(self.categories[r.id])
            if r.kind in ("category", "agent_private"):
                # One memory has one writer: every rule's list says who, under the kid the server holds.
                self.writer_of.update((t, a) for t, a in r.writers.items() if t.startswith(prefix))
            if r.kind == "agent_private" and me != r.agent:
                hit = Verdict(r.id, r.mode, "rule")
                for target in r.writers:
                    self.by_memory.setdefault(target, []).append(hit)
                # A writer listed under another key id (the server holds one kid per memory; after a
                # rotation, the old one) cannot be matched: unlisted results may be the agent's, as when
                # the list was cut (f2-minimal-setup §3 known limits: writer unknown, fail closed).
                foreign = any(not t.startswith(prefix) for t in r.writers)
                if r.truncated or foreign:
                    unknown = Verdict(r.id, r.mode, "unknown_owner")
                    self.truncated.append((unknown, r.writers))
                    self.no_id.append(unknown)
            elif r.kind == "label" and me not in r.allowed:
                if kid not in r.kids:
                    self.always.append(Verdict(r.id, r.mode, "key_unknown"))
                    continue
                hit = Verdict(r.id, r.mode, "rule")
                index = self.by_memory if r.scope == "memory" else self.by_user
                for target in r.targets:
                    index.setdefault(target, []).append(hit)
                (self.no_id if r.scope == "memory" else self.no_user).append(
                    Verdict(r.id, r.mode, "unknown_owner")
                )
        if self.owner is None:  # the server always lists it; if not, it is not off (fail safe)
            self.owner = rules.install_mode
            modes.add(rules.install_mode)
        self.users = bool(self.by_user or self.no_user)
        self.enforcing = "enforce" in modes  # whether a verdict could drop a result (an upper bound)

    def check(
        self, read_user: str | None, results: Iterable[Result], user_hash: Callable[[str], str]
    ) -> list[Verdict | None]:
        """The verdict recorded for each result (None: nothing refuses it). `read_user`: the read's
        user_id filter (the owner rule applies only to a read scoped to a user)."""
        out: list[Verdict | None] = []
        read_hash: str | None = None  # read_user's hash, once a result needs it
        for r in results:
            found = list(self.always)
            if self.owner is not None and read_user is not None:
                first = self.first.get(r.native_hash) if r.native_hash is not None else None
                if first is not None:  # relabelled: its first owner's, whatever user_id says now
                    if read_hash is None:
                        read_hash = user_hash(read_user)
                    if read_hash not in first:
                        found.append(Verdict("owner", self.owner, "rule"))
                elif r.user is None:
                    found.append(Verdict("owner", self.owner, "unknown_owner"))
                elif r.user != read_user:
                    found.append(Verdict("owner", self.owner, "rule"))
            if r.native_hash is None:
                found += self.no_id
            else:
                found += self.by_memory.get(r.native_hash, ())
                found += [v for v, writers in self.truncated if r.native_hash not in writers]
            if self.users:
                if r.user is None:
                    found += self.no_user
                else:
                    found += self.by_user.get(user_hash(r.user), ())
            out.append(min(found, key=order) if found else None)
        return out

    def scanned(self, blocking: bool) -> tuple[str, ...]:
        """The categories the read-time check scans for: those whose rule can block (`blocking`), or the
        others (detect only)."""
        return tuple(
            c
            for c, mode in self.categories.items()
            if (mode == "enforce" and c in BLOCKING_CATEGORIES) == blocking
        )

    def category_verdicts(
        self,
        native_hash: str | None,
        categories: Iterable[str],
        found: Mapping[str, str],
        complete: bool,
        own: Callable[[str], bool],
    ) -> list[Verdict]:
        """The category rules' verdicts on one result whose text was scanned for `categories`: `found`
        (category -> high | low) over the part scanned; `complete` False when the scan did not cover all
        of the text (the 64 KB cap, a detector error). A result is readable by its writer: the verified
        caller named by the server, or, with no writer known, this process if it wrote that memory itself
        (`own`; not for an unverified caller). Low hits, health and finance only ever detect; a scan that
        could not finish fails closed (`scan_incomplete`) for credential, payment_card and gov_id."""
        writer = self.writer_of.get(native_hash) if native_hash is not None else None
        if writer is not None and writer == self.me:
            return []
        if writer is None and self.own_writes and native_hash is not None and own(native_hash):
            return []
        out: list[Verdict] = []
        for c in categories:
            mode = self.categories.get(c)
            if mode is None:
                continue
            level = found.get(c)
            if level is not None:
                hit = mode if level == "high" and c in BLOCKING_CATEGORIES else "detect"
                out.append(Verdict(c, hit, "rule" if writer is not None else "unknown_owner"))
            elif not complete and c in BLOCKING_CATEGORIES:
                out.append(Verdict(c, mode, "scan_incomplete"))
        return out


class OwnWrites:
    """The native ids (keyed hashes) this producer's agent wrote in the last OWN_WRITES_S seconds, at most
    OWN_WRITES_MAX: such a memory, with no writer known to the server yet (its writers list refreshes
    about every 60 s, after the projection), is the agent's own. Thread-safe: writes are recorded on the
    application's threads, checked there and on the sender thread."""

    def __init__(self, clock: Callable[[], float] = time.monotonic) -> None:
        self._clock = clock
        self._at: OrderedDict[str, float] = OrderedDict()
        self._lock = threading.Lock()

    def add(self, native_hash: str) -> None:
        with self._lock:
            self._at[native_hash] = self._clock()
            self._at.move_to_end(native_hash)
            while len(self._at) > OWN_WRITES_MAX:
                self._at.popitem(last=False)

    def __contains__(self, native_hash: object) -> bool:
        if not isinstance(native_hash, str):
            return False
        with self._lock:
            at = self._at.get(native_hash)
            if at is None:
                return False
            if self._clock() - at > OWN_WRITES_S:
                del self._at[native_hash]
                return False
            return True


# ---- one producer's document ---------------------------------------------------------------------------


class State:
    """One producer's rules: the document on disk at start, then what its sender thread fetches. Caller
    threads read `index` (one attribute, swapped whole)."""

    def __init__(
        self, path: str | None, kid: int, required: bool, clock: Callable[[], float] = time.time
    ) -> None:
        self._path = path
        self._kid = kid
        self._clock = clock
        self.etag: str | None = None
        self.confirmed_at: float | None = None  # wall clock of the last 200 or 304
        self.refused = False  # the last document fetched was refused by the parser
        self.index = Index(None, kid, required)
        self.own = OwnWrites()
        if path is not None:
            self._load(path)

    @property
    def rules(self) -> Rules | None:
        return self.index.rules

    def stale(self) -> bool:
        return self.confirmed_at is None or self._clock() - self.confirmed_at > STALE_S

    def accept(self, body: bytes, etag: str | None) -> bool:
        """A 200: parse, index, swap, persist. False (the last document stays) if refused."""
        try:
            rules = parse(body)
        except AccessError as exc:
            if not self.refused:
                logger.warning("memvoy: access rules refused (%s); keeping the last rules", exc)
            self.refused = True
            return False
        self.refused = False
        if rules.unknown_kinds - self._unknown_logged():
            logger.warning(
                "memvoy: access rules of kinds this SDK does not know are skipped: %s",
                ", ".join(sorted(rules.unknown_kinds)),
            )
        self.index = Index(rules, self._kid)
        self.etag, self.confirmed_at = etag, self._clock()
        self._save(body)
        return True

    def confirm(self) -> None:
        """A 304: the document is still current."""
        self.confirmed_at = self._clock()
        self._touch()

    def _unknown_logged(self) -> frozenset[str]:
        rules = self.index.rules
        return rules.unknown_kinds if rules is not None else frozenset()

    def _load(self, path: str) -> None:
        try:
            with open(path, "rb") as f:
                saved = orjson.loads(f.read(MAX_BYTES * 2))
            if not isinstance(saved, dict) or saved.get("v") != FILE_VERSION:
                return
            rules = parse(orjson.dumps(saved.get("doc")))
            etag, confirmed = saved.get("etag"), os.stat(path).st_mtime  # touched on every 304
        except FileNotFoundError:
            return
        except (OSError, ValueError, AccessError):
            logger.warning("memvoy: saved access rules unreadable; waiting for the next fetch")
            return
        self.index = Index(rules, self._kid)
        self.etag = etag if isinstance(etag, str) else None
        self.confirmed_at = confirmed

    def _save(self, body: bytes) -> None:
        if self._path is None:
            return
        tmp = f"{self._path}.{os.getpid()}.tmp"
        try:
            data = orjson.dumps({"v": FILE_VERSION, "etag": self.etag, "doc": orjson.loads(body)})
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_CLOEXEC", 0), 0o600)
            try:
                os.write(fd, data)
                os.fsync(fd)
            finally:
                os.close(fd)
            os.replace(tmp, self._path)
        except (OSError, ValueError) as exc:
            logger.warning("memvoy: access rules not saved (%s)", type(exc).__name__)
            with suppress(OSError):
                os.unlink(tmp)

    def _touch(self) -> None:
        """The file's mtime is when its document was last confirmed (read back at the next start)."""
        if self._path is not None and self.rules is not None:
            with suppress(OSError):
                os.utime(self._path)

    def status(self) -> dict[str, object]:
        rules = self.rules
        return {
            "fetched": rules is not None,
            "stale": self.stale(),
            "refused": self.refused,
            "unknown_kinds": sorted(rules.unknown_kinds) if rules is not None else [],
            "enforcing": self.index.enforcing,
            "first_owners": len(self.index.first),
            "first_owners_skipped": self.index.first_skipped,
            "first_owners_truncated": self.index.first_truncated,
        }
