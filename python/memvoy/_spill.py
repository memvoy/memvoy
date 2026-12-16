"""Spill files (design 9.8; criterion 5).

`<spill_dir>/<producer_id>.spill` (a held file: `<producer_id>.held.<ulid>.spill`): a JSON header line
`{"v": 1, "destination": D, "producer": P}`, then frames `[u32 big-endian length][zstd payload]`.
A payload is the JSON object
`{"highest_seq_assigned": H, "dropped": [[from, to], ...], "events": [...]}`: the events of one batch
plus what the producer knew when it wrote them, so a crashed producer's file can still be uploaded with
exact numbering. Metadata only: the events are the same allowlisted events the sender posts.

`v` is the file format version. A file with another integer `v` (a newer SDK sharing the directory) is
left alone; only a header that cannot be read at all is deleted, with a warning. `P` is the batch
`producer` object. `D` is `destination()`: a one-way fingerprint of the ingest token
(never the token itself; not the endpoint, so a moved collector URL does not strand files). Several
services on one host can share the spill directory with different tokens; a process adopts only orphans
with its own destination, so events are never uploaded under another token, where the collector would
reject them (lost) or bind them to the wrong tenant. A foreign file nobody has touched for
`FOREIGN_TTL_S` (its token was likely rotated or revoked) is deleted with a warning, so it cannot hold
the directory cap forever; by then the collector has turned its holes into final gaps (PC-14).

The owning process holds an exclusive `flock` on its file for its whole life. A file whose lock can be
taken belongs to a dead process: the next SDK process on the host adopts it, uploads it under the
original producer id and deletes it. Files are created as `<id>.spill.tmp`, locked, given their header
and only then renamed, so a scanner never sees an unlocked file that is still being created.

A held file (events the collector refused one by one, retried hourly) is adopted only once it is
`held_min_age` old (untouched since its owner's last retry), and stays a held file: retried in the
adopter's next round, never at the replay rate. During a round nothing is written to it; the round
ends by rewriting it (`compact`) as the events still refused plus any held since, one copy per seq, so
a crash mid-round leaves the file as it was and the next process starts where this one stopped.

Durability: the file is fsynced before its rename, the directory after it, and each frame after it is
appended, so a power loss does not turn a renamed file into an empty one that is deleted unsent.

Directory mode 0700, file mode 0600. Only the spill directory itself is created or tightened to 0700;
parent directories that `makedirs` creates get the default mode (the files inside stay private). Not
available without `fcntl` (Windows): spilling then fails and the events are reported as dropped.
"""

from __future__ import annotations

import base64
import hashlib
import logging
import os
import stat
import struct
import time
from collections.abc import Sequence
from contextlib import suppress
from dataclasses import dataclass

import orjson
import zstandard

from ._errors import SpillCorruptError, SpillFullError

try:
    import fcntl
except ImportError:  # pragma: no cover - Windows
    fcntl = None  # type: ignore[assignment]

MB = 1024 * 1024
DIR_CAP_BYTES = 1024 * MB  # design 9.1: total directory cap
SUFFIX = ".spill"
HELD_MARK = ".held."  # in a held file's name
TMP_SUFFIX = ".spill.tmp"
MAX_HEADER_BYTES = 64 * 1024
MAX_FRAME_BYTES = 64 * MB
HEADER_VERSION = 1
FOREIGN_TTL_S = 24 * 3600.0  # the collector's pending-hole window (PC-14): keep the two in sync
STALE_TMP_S = 60.0  # a younger `.spill.tmp` may be between create and flock in another process
_LEN = struct.Struct(">I")
logger = logging.getLogger(__name__)
_datasync = getattr(os, "fdatasync", os.fsync)  # no fdatasync on macOS
_FLAGS = os.O_RDWR | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)


@dataclass
class Chunk:
    """Events read from one or more consecutive frames, ending at file offset `end`."""

    events: list[tuple[int, bytes]]
    highest: int
    dropped: list[list[int]]
    end: int


def encode_frame(
    compressor: zstandard.ZstdCompressor,
    events: Sequence[tuple[int, bytes]],
    highest: int,
    dropped: list[list[int]],
) -> bytes:
    payload = b'{"highest_seq_assigned":%d,"dropped":%s,"events":[%s]}' % (
        highest,
        orjson.dumps(dropped),
        b",".join(e for _, e in events),
    )
    data = compressor.compress(payload)
    return _LEN.pack(len(data)) + data


def _decode_frame(data: bytes) -> tuple[list[tuple[int, bytes]], int, list[list[int]]]:
    try:
        doc = orjson.loads(zstandard.ZstdDecompressor().decompress(data, max_output_size=MAX_FRAME_BYTES))
        events = [(e["seq"], orjson.dumps(e)) for e in doc["events"]]
        highest, dropped = doc["highest_seq_assigned"], doc["dropped"]
    except (zstandard.ZstdError, orjson.JSONDecodeError, KeyError, TypeError) as exc:
        raise SpillCorruptError("bad spill frame") from exc
    ok = isinstance(highest, int) and all(type(s) is int for s, _ in events)
    ok = ok and isinstance(dropped, list) and all(_is_range(r) for r in dropped)
    if not ok:
        raise SpillCorruptError("bad spill frame")
    return events, highest, dropped


def _is_range(r: object) -> bool:
    return isinstance(r, list) and len(r) == 2 and all(type(x) is int for x in r) and r[0] <= r[1]


def destination(token: str) -> str:
    """Which ingest token a spill file belongs to. The token has high entropy, so a truncated
    domain-separated SHA-256 of it is safe to keep in a 0600 file and cannot be used to authenticate."""
    digest = hashlib.sha256(b"memvoy-spill-destination-v1\0" + token.encode())
    return base64.urlsafe_b64encode(digest.digest()[:16]).rstrip(b"=").decode()


def ensure_dir(path: str) -> None:
    """Create the spill directory 0700, or check that an existing one is ours and tighten it."""
    os.makedirs(path, mode=0o700, exist_ok=True)
    st = os.lstat(path)
    if not stat.S_ISDIR(st.st_mode) or (hasattr(os, "getuid") and st.st_uid != os.getuid()):
        raise PermissionError("spill directory is not a directory owned by this user")
    if st.st_mode & 0o077:
        os.chmod(path, 0o700)


def dir_bytes(path: str) -> int:
    total = 0
    with os.scandir(path) as it:
        for entry in it:
            if entry.name.endswith((SUFFIX, TMP_SUFFIX)):
                try:
                    total += entry.stat(follow_symlinks=False).st_size
                except FileNotFoundError:
                    pass
    return total


def _try_lock(fd: int) -> bool:
    if fcntl is None:  # pragma: no cover - Windows
        raise OSError("spill files need fcntl")
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        return False
    return True


def _fsync_dir(directory: str) -> None:
    fd = os.open(directory, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _pwrite_all(fd: int, data: bytes, offset: int) -> None:
    view = memoryview(data)
    while view:
        n = os.pwrite(fd, view, offset)
        view, offset = view[n:], offset + n


class SpillFile:
    """A spill file this process holds the lock on: its own, or an adopted orphan. Sender thread only."""

    def __init__(
        self, fd: int, path: str, producer: dict[str, object], header_len: int, size: int, dest: str | None
    ):
        self.fd = fd
        self.path = path
        self.producer = producer
        self.destination = dest  # None: header unreadable, or of another format version
        self.unknown_version = False  # a newer SDK's file: neither uploaded nor deleted
        self.header_len = header_len
        self.size = size
        self.offset = header_len  # first frame not yet acknowledged
        # Orphan upload bookkeeping (sender thread): highest seq seen in the file, and seq ranges the
        # collector rejected (400), still to be reported in `batch.dropped` before the file is deleted.
        self.highest = -1
        self.rejected: list[list[int]] = []
        # A held file (`create(..., name=...)`): events the collector refused one by one, kept and
        # retried hourly. `round_end`: the retry round in progress covers frames before this offset.
        self.held = False
        self.round_end = header_len
        self.seen: set[int] = set()  # seqs read in the round in progress (a later copy is skipped)
        self.keep: list[tuple[int, bytes]] = []  # read in the round and refused again: kept by compact
        self.count = 0  # events held in the file (exact after each compact)

    @property
    def pending(self) -> bool:
        return self.offset < self.size

    @property
    def spilled_bytes(self) -> int:
        return self.size - self.header_len

    @classmethod
    def create(
        cls, directory: str, producer: dict[str, object], dest: str, name: str | None = None
    ) -> SpillFile:
        """`name` (default: the producer id) for a second file of one producer: a held file."""
        ensure_dir(directory)
        path = os.path.join(directory, (name or str(producer["id"])) + SUFFIX)
        tmp = path[: -len(SUFFIX)] + TMP_SUFFIX
        fd = os.open(tmp, _FLAGS | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            if not _try_lock(fd):
                raise OSError("spill file is locked")
            header = orjson.dumps({"v": HEADER_VERSION, "destination": dest, "producer": producer}) + b"\n"
            _pwrite_all(fd, header, 0)
            os.fsync(fd)
            os.rename(tmp, path)
            _fsync_dir(directory)
        except BaseException:
            os.close(fd)
            with suppress(OSError):
                os.unlink(tmp)
            raise
        return cls(fd, path, producer, len(header), len(header), dest)

    @classmethod
    def adopt(cls, path: str) -> SpillFile | None:
        """Lock and open a file left by a dead process. None when its owner is alive or it is gone. A
        file with an unreadable header comes back with nothing pending and no destination; one of
        another format version also has `unknown_version` set."""
        try:
            fd = os.open(path, _FLAGS)
        except (FileNotFoundError, IsADirectoryError):
            return None
        try:
            if not _try_lock(fd) or os.fstat(fd).st_nlink == 0:
                os.close(fd)
                return None  # alive, or deleted by whoever held it before us
            size = os.fstat(fd).st_size
            head = os.pread(fd, MAX_HEADER_BYTES, 0)
        except BaseException:
            os.close(fd)
            raise
        end = head.find(b"\n")
        doc: object = None
        if end > 0:
            try:
                doc = orjson.loads(head[:end])
            except orjson.JSONDecodeError:
                doc = None
        version = doc.get("v") if isinstance(doc, dict) else None
        producer = doc.get("producer") if isinstance(doc, dict) else None
        dest = doc.get("destination") if isinstance(doc, dict) else None
        if (
            version != HEADER_VERSION
            or not isinstance(producer, dict)
            or not isinstance(producer.get("id"), str)
            or not isinstance(dest, str)
        ):
            spill = cls(fd, path, {}, end + 1, size, None)
            spill.offset = spill.size  # nothing trustworthy to upload
            spill.unknown_version = type(version) is int and version != HEADER_VERSION
            return spill
        return cls(fd, path, producer, end + 1, size, dest)

    def append(self, frame: bytes, max_bytes: int, directory: str) -> None:
        """Append one frame, or raise SpillFullError / OSError leaving the file as it was."""
        if self.size + len(frame) > max_bytes or dir_bytes(directory) + len(frame) > DIR_CAP_BYTES:
            raise SpillFullError("spill full")
        try:
            _pwrite_all(self.fd, frame, self.size)
            _datasync(self.fd)
        except BaseException:
            with suppress(OSError):
                os.ftruncate(self.fd, self.size)
            raise
        self.size += len(frame)

    def read(self, max_events: int) -> Chunk | None:
        """Read whole frames from `offset`, at most `max_events` events (a single larger frame, written
        with a bigger batch size, comes alone). A frame whose payload cannot be decoded is skipped; the
        chunk may then hold no events and only move `end`. None when no complete frame is left (a crash
        can leave a torn last frame; it is ignored). SpillCorruptError when the next frame length is
        impossible: nothing after it can be located."""
        events: list[tuple[int, bytes]] = []
        highest, dropped, pos = -1, [], self.offset
        while pos + _LEN.size <= self.size:
            (n,) = _LEN.unpack(os.pread(self.fd, _LEN.size, pos))
            if n == 0 or n > MAX_FRAME_BYTES:
                if pos == self.offset:
                    raise SpillCorruptError("bad spill frame length")
                break  # deliver what came before it; the next read raises
            if pos + _LEN.size + n > self.size:
                break  # torn frame at the end
            data = os.pread(self.fd, n, pos + _LEN.size)
            if len(data) != n:
                break
            try:
                more, h, d = _decode_frame(data)
            except SpillCorruptError:
                pos += _LEN.size + n  # skip the damaged frame, keep the rest of the file
                continue
            if events and len(events) + len(more) > max_events:
                break
            events.extend(more)
            highest, dropped, pos = max(highest, h), d, pos + _LEN.size + n
            if len(events) >= max_events:
                break
        if pos == self.offset:
            return None
        return Chunk(events, highest, dropped, pos)

    def advance(self, end: int) -> None:
        """Frames up to `end` are delivered (or deliberately discarded)."""
        self.offset = max(self.offset, end)

    def unique_events(self) -> int:
        """Distinct seqs in the frames from `offset` on (an adopted held file's count)."""
        start, seqs = self.offset, set[int]()
        try:
            while (chunk := self.read(1 << 20)) is not None:
                seqs.update(s for s, _ in chunk.events)
                self.offset = chunk.end
        except SpillCorruptError:
            pass
        finally:
            self.offset = start
        return len(seqs)

    def compact(
        self,
        directory: str,
        compressor: zstandard.ZstdCompressor,
        keep: Sequence[tuple[int, bytes]],
        frame_events: int = 50,
    ) -> int:
        """Rewrite the file as `keep` plus the events of the frames from `offset` on, one copy per seq,
        in frames of up to `frame_events` (tmp under a fresh name, lock, fsync, rename, as create does;
        the lock moves to the new file). Returns the events written. OSError leaves the file as it was,
        and a crash before the rename too: nothing is ever appended to a held file during a round."""
        events: dict[int, bytes] = {}
        for seq, raw in keep:
            events.setdefault(seq, raw)
        highest, pos = self.highest, self.offset
        while pos + _LEN.size <= self.size:
            (n,) = _LEN.unpack(os.pread(self.fd, _LEN.size, pos))
            if n == 0 or n > MAX_FRAME_BYTES or pos + _LEN.size + n > self.size:
                break  # unreadable from here (read() would not deliver it either)
            data = os.pread(self.fd, n, pos + _LEN.size)
            pos += _LEN.size + n
            try:
                more, h, _ = _decode_frame(data)
            except SpillCorruptError:
                continue
            highest = max(highest, h)
            for seq, raw in more:
                events.setdefault(seq, raw)
        items = list(events.items())
        highest = max([highest, *events])
        body = b"".join(
            encode_frame(compressor, items[i : i + frame_events], highest, [])
            for i in range(0, len(items), frame_events)
        )
        tmp = f"{self.path[: -len(SUFFIX)]}.{os.urandom(6).hex()}{TMP_SUFFIX}"  # never a stale one's name
        fd = os.open(tmp, _FLAGS | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            if not _try_lock(fd):
                raise OSError("spill file is locked")
            _pwrite_all(fd, os.pread(self.fd, self.header_len, 0) + body, 0)
            os.fsync(fd)
            os.rename(tmp, self.path)
        except BaseException:
            os.close(fd)
            with suppress(OSError):
                os.unlink(tmp)
            raise
        with suppress(OSError):
            _fsync_dir(directory)
        old, self.fd = self.fd, fd
        os.close(old)
        self.size = self.header_len + len(body)
        self.offset = self.round_end = self.header_len
        self.highest, self.count = highest, len(items)
        return len(items)

    def reset(self) -> None:
        """Own file caught up: cut it back to its header so a long life does not grow it."""
        os.ftruncate(self.fd, self.header_len)
        self.size = self.offset = self.header_len

    def close(self, unlink: bool) -> None:
        if unlink:
            with suppress(OSError):
                os.unlink(self.path)
        with suppress(OSError):
            os.close(self.fd)  # releases the flock


def find_orphan(directory: str, own: str | None, dest: str, held_min_age: float = 0.0) -> SpillFile | None:
    """The first spill file in `directory` whose lock can be taken and whose destination is `dest`; a
    held file only once unmodified for `held_min_age` s (it comes back with `held` set).
    Files of another destination are left for a process with that token, unless unmodified for
    `FOREIGN_TTL_S`: those are deleted. Files of another format version are left alone. Files with an
    unreadable header, and stale `.spill.tmp` files (a crash between create and rename, header at
    most), are deleted on the way. Deletions of files that held data give one warning per scan."""
    try:
        names = sorted(os.listdir(directory))
    except (FileNotFoundError, NotADirectoryError):
        return None
    deleted: dict[str, list[int]] = {}  # reason -> [files, bytes]
    try:
        return _scan(directory, names, own, dest, deleted, held_min_age)
    finally:
        for reason, (files, size) in deleted.items():
            logger.warning("memvoy: deleted %d spill file(s), %d bytes: %s", files, size, reason)


def _scan(
    directory: str,
    names: list[str],
    own: str | None,
    dest: str,
    deleted: dict[str, list[int]],
    held_min_age: float,
) -> SpillFile | None:
    def count(reason: str, size: int) -> None:
        entry = deleted.setdefault(reason, [0, 0])
        entry[0] += 1
        entry[1] += size

    for name in names:
        path = os.path.join(directory, name)
        if path == own:
            continue
        if name.endswith(TMP_SUFFIX):
            try:
                if time.time() - os.lstat(path).st_mtime < STALE_TMP_S:
                    continue  # may be another process between create and flock
            except FileNotFoundError:
                continue
            stale = SpillFile.adopt(path)
            if stale is not None:
                stale.close(unlink=True)
        elif name.endswith(SUFFIX):
            held = HELD_MARK in name
            if held:
                try:
                    if time.time() - os.lstat(path).st_mtime < held_min_age:
                        continue  # retried by its owner within the hour: not yet due
                except FileNotFoundError:
                    continue
            found = SpillFile.adopt(path)
            if found is None:
                continue
            if found.destination == dest:
                found.held = held
                return found
            if found.unknown_version:
                found.close(unlink=False)  # a newer SDK's file: it uploads its own
                continue
            if found.destination is None:
                count("unreadable header", found.size)
                found.close(unlink=True)
                continue
            expired = False
            with suppress(OSError):
                expired = time.time() - os.fstat(found.fd).st_mtime > FOREIGN_TTL_S
            if expired:
                count("another ingest token, unused for 24 h", found.spilled_bytes)
            found.close(unlink=expired)
    return None
