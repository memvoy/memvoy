"""RFC 8785 canonical JSON of Python values, for the `filters` and `args` keyed hashes (design 9.4).

Rules from memvoy testdata/vectors/README.md: the top level is an object or array; numbers must lie in
+-(2^53-1) after rounding to binary64 and are written as ECMAScript Number.prototype.toString; object
keys sort by UTF-16 code units; lone surrogates, NaN and Infinity are rejected (never repaired).
"""

from __future__ import annotations

import math
import re

from ._errors import HashInputError

MAX_SAFE = 2**53 - 1
MAX_DEPTH = 64

_ESCAPES = {'"': '\\"', "\\": "\\\\", "\b": "\\b", "\f": "\\f", "\n": "\\n", "\r": "\\r", "\t": "\\t"}
_NEEDS_ESCAPE = re.compile('[\x00-\x1f"\\\\]')


def _escape(m: re.Match[str]) -> str:
    c = m.group(0)
    return _ESCAPES.get(c) or f"\\u{ord(c):04x}"


def _string(s: str) -> str:
    return '"' + _NEEDS_ESCAPE.sub(_escape, s) + '"'


def _float(x: float) -> str:
    if not math.isfinite(x) or abs(x) > MAX_SAFE:
        raise HashInputError("number out of range")
    if x.is_integer():
        return str(int(x))  # also maps -0.0 to "0"
    mantissa, _, exp = repr(abs(x)).partition("e")
    int_part, _, frac = mantissa.partition(".")
    digits = (int_part + frac).lstrip("0")
    stripped = digits.rstrip("0")
    # value = int(stripped) * 10**(n - k), the form ECMAScript's algorithm starts from
    k = len(stripped)
    n = k + (int(exp or "0") - len(frac) + (len(digits) - k))
    sign = "-" if x < 0 else ""
    if 0 < n <= 21:
        return sign + stripped[:n] + "." + stripped[n:]
    if -6 < n <= 0:
        return sign + "0." + "0" * -n + stripped
    e = n - 1
    exp_text = ("+" if e > 0 else "-") + str(abs(e))
    if k == 1:
        return sign + stripped + "e" + exp_text
    return sign + stripped[0] + "." + stripped[1:] + "e" + exp_text


def _value(v: object, out: list[str], depth: int) -> None:
    if depth > MAX_DEPTH:
        raise HashInputError("nesting too deep")
    if v is None:
        out.append("null")
    elif v is True:
        out.append("true")
    elif v is False:
        out.append("false")
    elif isinstance(v, int):
        if abs(v) > MAX_SAFE:
            raise HashInputError("number out of range")
        out.append(str(int(v)))
    elif isinstance(v, float):
        out.append(_float(v))
    elif isinstance(v, str):
        out.append(_string(v))
    elif isinstance(v, (list, tuple)):
        out.append("[")
        for i, item in enumerate(v):
            if i:
                out.append(",")
            _value(item, out, depth + 1)
        out.append("]")
    elif isinstance(v, dict):
        if not all(isinstance(k, str) for k in v):
            raise HashInputError("object key is not a string")
        out.append("{")
        for i, key in enumerate(sorted(v, key=_utf16_key)):
            if i:
                out.append(",")
            out.append(_string(key))
            out.append(":")
            _value(v[key], out, depth + 1)
        out.append("}")
    else:
        raise HashInputError("value is not JSON")


def _utf16_key(k: str) -> bytes:
    return k.encode("utf-16-be", "surrogatepass")


def dumps(v: object) -> bytes:
    """Canonical UTF-8 bytes of a JSON-shaped Python value (dict, list or tuple at the top)."""
    if not isinstance(v, (dict, list, tuple)):
        raise HashInputError("top level must be an object or array")
    out: list[str] = []
    _value(v, out, 0)
    try:
        return "".join(out).encode("utf-8")
    except UnicodeEncodeError:
        raise HashInputError("lone surrogate") from None


def jsonable(v: object, depth: int = 0) -> object:
    """Tool arguments for `args_hash`: any value that is not JSON becomes its type name (design 9.4).

    JSON here means None, bool, int, float, str, list/tuple and dicts whose keys are all strings.
    Numbers outside the JCS range stay numbers, so `dumps` rejects them.
    """
    if depth > MAX_DEPTH:
        raise HashInputError("nesting too deep")
    if v is None or isinstance(v, (bool, int, float, str)):
        return v
    if isinstance(v, (list, tuple)):
        return [jsonable(x, depth + 1) for x in v]
    if isinstance(v, dict) and all(isinstance(k, str) for k in v):
        return {k: jsonable(x, depth + 1) for k, x in v.items()}
    return type(v).__name__
