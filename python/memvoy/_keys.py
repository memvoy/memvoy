"""Hash root parsing, HKDF purpose keys and keyed hashes (design 9.1, 9.4).

`MEMVOY_HMAC_KEY` = `mvk1.<tenant>.<kid>.<base64 secret>`. One purpose key per use is derived once with
HKDF-SHA256; every hash is HMAC-SHA256 under that key, written `k<kid>:<base64url, no padding>`.
Exact rules and test vectors: memvoy testdata/vectors (keys/, fingerprints/).
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import re
from collections.abc import Callable

from . import _jcs, _text
from ._errors import HashInputError, InvalidHashKeyError

HKDF_SALT = b"memvoy/hkdf/v1"
PURPOSES = ("content", "sentence", "query", "filters", "native", "args", "host", "subject", "attr")
FINGERPRINT_BYTES = 16

_MVK1 = re.compile(
    r"mvk1\.([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})\.([1-9][0-9]{0,3})\.([A-Za-z0-9+/]{43}=)"
)
_UPPER_ASCII = {c: c + 32 for c in range(ord("A"), ord("Z") + 1)}


class HashKey:
    """A parsed hash root. The secret never appears in repr, str or pickles of this object."""

    __slots__ = ("tenant", "kid", "_root")

    def __init__(self, tenant: str, kid: int, root: bytes) -> None:
        self.tenant = tenant
        self.kid = kid
        self._root = root

    def __repr__(self) -> str:
        return f"HashKey(tenant={self.tenant!r}, kid={self.kid})"

    def __reduce__(self) -> tuple[object, ...]:
        raise TypeError("HashKey cannot be pickled")


def parse_hash_key(s: str) -> HashKey:
    """Strict parse: the whole string must match (no whitespace, lowercase tenant, kid 1-9999)."""
    m = _MVK1.fullmatch(s) if isinstance(s, str) else None
    if m is None:
        raise InvalidHashKeyError("malformed mvk1 key")
    return HashKey(m.group(1), int(m.group(2)), base64.b64decode(m.group(3), validate=True))


def hkdf_sha256(ikm: bytes, salt: bytes, info: bytes, length: int = 32) -> bytes:
    """RFC 5869 HKDF with SHA-256."""
    prk = hmac.new(salt, ikm, hashlib.sha256).digest()
    okm, block, counter = b"", b"", 1
    while len(okm) < length:
        block = hmac.new(prk, block + info + bytes([counter]), hashlib.sha256).digest()
        okm += block
        counter += 1
    return okm[:length]


def purpose_key(key: HashKey, purpose: str) -> bytes:
    return hkdf_sha256(key._root, HKDF_SALT, f"memvoy/v1/{purpose}/{key.tenant}".encode())


def normalize_host(host: str) -> str:
    """Drop one trailing dot, then lowercase ASCII A-Z only."""
    return (host[:-1] if host.endswith(".") else host).translate(_UPPER_ASCII)


def normalize_email(email: str) -> str:
    """A git author email before keyed hashing: the whole address case-folded (Unicode 15.1.0 full
    folding, the vendored table the sentence fingerprints use), so an erasure request finds every
    capitalisation of it. No other change (no NFC, no trimming)."""
    return _text.casefold(email)


def _utf8(s: str) -> bytes:
    if not isinstance(s, str):
        raise HashInputError("expected str")
    try:
        return s.encode("utf-8")
    except UnicodeEncodeError:
        raise HashInputError("lone surrogate") from None


class Hasher:
    """Keyed hashes for one tenant key. Purpose keys are derived once, here (design 9.2)."""

    __slots__ = ("kid", "tenant", "_prefix", "_macs")

    def __init__(self, key: HashKey) -> None:
        self.kid = key.kid
        self.tenant = key.tenant
        self._prefix = f"k{key.kid}:"
        self._macs = {p: hmac.new(purpose_key(key, p), digestmod=hashlib.sha256) for p in PURPOSES}

    def __repr__(self) -> str:
        return f"Hasher(tenant={self.tenant!r}, kid={self.kid})"

    def __reduce__(self) -> tuple[object, ...]:
        raise TypeError("Hasher cannot be pickled")

    def _hash(self, purpose: str, data: bytes, n: int = 32) -> str:
        mac = self._macs[purpose].copy()
        mac.update(data)
        return self._prefix + base64.urlsafe_b64encode(mac.digest()[:n]).rstrip(b"=").decode("ascii")

    def content(self, text: str) -> str:
        """Exact UTF-8 bytes of a memory text or message (no Unicode normalization)."""
        return self._hash("content", _utf8(text))

    def query(self, text: str) -> str:
        return self._hash("query", _utf8(text))

    def native(self, value: str) -> str:
        """Store-native id or scope value; sent next to the plain value as a {v, h} pair."""
        return self._hash("native", _utf8(value))

    def subject(self, value: str) -> str:
        return self._hash("subject", _utf8(value))

    def attr(self, value: str) -> str:
        return self._hash("attr", _utf8(value))

    def host(self, hostname: str) -> str:
        return self._hash("host", _utf8(normalize_host(hostname)))

    def host_exact(self, text: str) -> str:
        """Host-purpose hash of an already-composed string (store.ref endpoint), byte for byte."""
        return self._hash("host", _utf8(text))

    def filters(self, filters: object) -> str:
        """JCS of the filter object; raises HashInputError if it is not JSON."""
        return self._hash("filters", _jcs.dumps(filters))

    def args(self, args: object) -> str:
        """JCS of tool arguments after replacing non-JSON values with their type name."""
        return self._hash("args", _jcs.dumps(_jcs.jsonable(args)))

    def sentence(self, normalized: str) -> str:
        """Fingerprint of one already-normalized sentence (16 bytes)."""
        return self._hash("sentence", _utf8(normalized), FINGERPRINT_BYTES)

    def fingerprints(self, text: str, pause: Callable[[], None] | None = None) -> list[str]:
        """Sentence fingerprints: split, normalize, keep >= 12 code points, de-duplicate, cap at 256.
        The text is split lazily, so a long one stops being scanned at the 256th fingerprint.
        `pause` is called before each sentence (the sender uses it to hand over the GIL)."""
        if not isinstance(text, str):
            raise HashInputError("expected str")
        fps: list[str] = []
        seen: set[str] = set()
        for piece in _text.iter_split(text):
            if pause is not None:
                pause()
            normalized = _text.normalize(piece)
            if len(normalized) < _text.MIN_CHARS:
                continue
            fp = self.sentence(normalized)
            if fp in seen:
                continue
            seen.add(fp)
            fps.append(fp)
            if len(fps) == _text.MAX_SENTENCES:
                break
        return fps
