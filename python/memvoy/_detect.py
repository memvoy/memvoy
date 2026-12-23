"""Sensitive-data detectors for zero-setup protection (F2, hub briefs/f2-minimal-setup.md).

`detect(text)` says which sensitive categories a text contains and how sure it is, and nothing else: no
matched text, span, count or value derived from a match ever leaves this module, and it never logs. The
SDK puts the labels on write/version events and, when blocking is on, checks read results for the
high-precision categories (credential, payment_card, gov_id) on the application's thread.

Families and confidence:
- credential (high): exact vendor formats (prefix, length, alphabet), PEM private-key blocks with a body,
  JWTs whose header decodes to JSON with "alg", URLs with an inline password, an AWS secret access key
  after its key name, and Password=/Pwd= in a connection string with Server=/Host=/Data Source=. No
  entropy guessing.
  Low when the only inline password is a placeholder (password, changeme, ***, ${VAR}, {password}, ...).
  Identifiers that are not secrets (Twilio account and API key SIDs, AWS account ids) are not reported.
- payment_card (high): 13-19 digits, plain or grouped by single spaces or dashes, Luhn, a known IIN range
  and brand length. A plain digit run right after an id or order label (user_id:, "id":, order #) is an
  id, unless a card word is next to it. Numbers with two or fewer distinct digits or with sequential
  digits are rejected (that also drops well-known test numbers such as 4111 1111 1111 1111 and
  4242 4242 4242 4242). Also high for a valid IBAN (length table + mod-97; the category is IBAN_CATEGORY),
  so the read-time check covers bank account numbers.
- gov_id (high): US SSN (ddd-dd-dddd or ddd dd dddd, SSA rules), UK NINO, and next to a context word
  Canadian SIN (Luhn) and Indian Aadhaar (Verhoeff). A bare 9-digit run is not a gov_id.
- email (high): local@labels.tld, not in a URL's userinfo, not a file name such as icon@2x.png.
- phone: high for E.164 (+, 8-15 digits); low for national numbers written with separators.
- finance (low only): English topic words (an IBAN is payment_card, see above).
- health (low only): English topic words.
Topic words need two distinct terms of a topic or one strong term, matched as whole words.

Limits: only text[:max_chars] is read, so a value cut at that boundary is missed. ASCII digits and letters
only: every class is explicit ([0-9], never \\d or \\w), so full-width or other non-ASCII digits never reach
a checksum; homoglyphs and values split by markup are not seen. Space-separated digit groups
are judged as one number or one group at a time, so two space-grouped cards in a row are missed.

Speed: each family is one linear pass (plus fixed-cost checks per candidate). Every pattern is bounded,
and each candidate starts at a token boundary, so a run of characters is scanned a bounded number of
times. Families the caller did not ask for are not run; a family stops at its first high-confidence hit.
"""

from __future__ import annotations

import base64
import binascii
import json
import re
from collections.abc import Callable, Collection

CATEGORIES = ("credential", "payment_card", "gov_id", "email", "phone", "health", "finance")
HIGH, LOW = "high", "low"
# The category a valid IBAN is reported under: payment_card, so blocking reads cover it (ask 35facb00).
IBAN_CATEGORY = "payment_card"

_KNOWN = frozenset(CATEGORIES)
_NUMBER_CATEGORIES = frozenset(("payment_card", "gov_id", "phone"))
_DIGITS = frozenset("0123456789")
_WORD_CHARS = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_")
_TOKEN_CHARS = _WORD_CHARS | {"-"}


# --- credential -----------------------------------------------------------------------------------------

_B64URL = "[A-Za-z0-9_\\-]"
_ALNUM = "[A-Za-z0-9]"
_END = "(?![A-Za-z0-9_\\-])"
_PEM_GAP = "(?:[ \\t\\r\\n]|\\\\[rn]){1,8}"  # real newlines, or "\n" escaped inside JSON

# prefix -> body. Each body is bounded and ends at a token boundary; the prefix must start a token.
_CREDENTIAL_FORMATS: dict[str, str] = {
    # AWS access key id (base32 body).
    **dict.fromkeys(("AKIA", "ASIA", "ABIA", "ACCA"), f"[A-Z2-7]{{16}}{_END}"),
    # GitHub classic and fine-grained tokens.
    **dict.fromkeys(("ghp_", "gho_", "ghu_", "ghs_", "ghr_"), f"{_ALNUM}{{36}}{_END}"),
    "github_pat_": f"{_ALNUM}{{22}}_{_ALNUM}{{59}}{_END}",
    # GitLab personal access token (legacy 20 characters; newer routable tokens are longer and dotted).
    "glpat-": f"[A-Za-z0-9_.\\-]{{20,120}}{_END}",
    # Slack: at least 20 body characters in three or more dash-separated parts.
    **dict.fromkeys(
        ("xoxa-", "xoxb-", "xoxp-", "xoxr-", "xoxs-"),
        f"(?=[A-Za-z0-9\\-]{{20}}){_ALNUM}{{1,40}}(?:-{_ALNUM}{{1,64}}){{2,6}}{_END}",
    ),
    # Stripe live secret and restricted keys.
    **dict.fromkeys(("sk_live_", "rk_live_"), f"{_ALNUM}{{24,247}}{_END}"),
    # Google API key.
    "AIza": f"{_B64URL}{{35}}{_END}",
    # Anthropic (95-character body today); OpenAI project, service-account and admin keys (48 or more);
    # legacy OpenAI keys (exactly 48 alphanumerics).
    "sk-": (
        f"(?:ant-(?:api|admin|sid)[0-9]{{2}}-{_B64URL}{{90,128}}"
        f"|(?:proj|svcacct|admin)-{_B64URL}{{48,250}}"
        f"|{_ALNUM}{{48}}){_END}"
    ),
    # SendGrid.
    "SG.": f"{_B64URL}{{22}}\\.{_B64URL}{{43}}{_END}",
    # npm.
    "npm_": f"{_ALNUM}{{36}}{_END}",
    # PyPI and TestPyPI upload tokens (macaroons whose first bytes name the index).
    "pypi-": f"AgE(?:IcHlwaS5vcmc|NdGVzdC5weXBpLm9yZw){_B64URL}{{50,500}}{_END}",
    # PEM private key block with at least 40 characters of body (optionally after RFC 1421 headers).
    "-----BEGIN ": (
        "(?:[A-Z0-9]{1,16} ){0,3}PRIVATE KEY(?: BLOCK)?-----"
        + _PEM_GAP
        + "(?:[A-Za-z][A-Za-z\\-]{0,23}: [^\\r\\n\\\\]{1,100}"
        + _PEM_GAP
        + "){0,4}[A-Za-z0-9+/=]{40}"
    ),
    # JWT: header.payload.signature; the header is decoded and checked in Python.
    "eyJ": f"{_B64URL}{{8,1000}}\\.{_B64URL}{{8,8000}}\\.{_B64URL}{{16,1000}}{_END}",
}
# Prefixes starting with an upper-case letter or "-" share one scan: the regex engine skips quickly to
# their first characters, which are rare in prose. The boundary lookbehind sits after the literal so every
# branch still starts with one. Lower-case prefixes are found with str.find (common first letters would
# make the shared scan slow).
_UPPER_PREFIXES = [p for p in _CREDENTIAL_FORMATS if not p[0].islower()]
_CREDENTIAL_UPPER = re.compile(
    "|".join(
        f"{re.escape(p)}(?<![A-Za-z0-9_\\-]{re.escape(p)}){_CREDENTIAL_FORMATS[p]}" for p in _UPPER_PREFIXES
    )
)
_CREDENTIAL_LOWER = [
    (p, re.compile(re.escape(p) + body)) for p, body in _CREDENTIAL_FORMATS.items() if p[0].islower()
]
# "://", userinfo with a password (the user may be empty: "redis://:pw@host"), then a host.
_URL_USERINFO = re.compile(r"://[^\s:@/?#\[\]]{0,256}:([^\s@/?#\[\]]{1,256})@[A-Za-z0-9\[{$<%]")
_ASCII_LETTERS = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ")
_SCHEME_CHARS = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+.-")
# Whole-value template forms and stock words. Only whole values count: a percent-encoded or "$"-leading
# real password ("%40Sup3r%21", "$ecretP4ss") is still a password. $VAR must be all upper or all lower case.
_PLACEHOLDER = re.compile(
    r"\$\{[^}]*\}|\$\([^)]*\)|\$(?:[A-Z_][A-Z0-9_]*|[a-z_][a-z0-9_]*)|<[^>]*>|\{\{.*\}\}|\{[A-Za-z_][A-Za-z0-9_]*\}"
    r"|%\([A-Za-z_]+\)s|%s|\[[^\]]*\]|\*+|\.+|…"
    r"|(?i:x+|(?:my|your|the)?[-_]?(?:password|passwd|pass|pwd|secret|token)|changeme|redacted)",
    re.DOTALL | re.ASCII,
)


def _jwt_header_ok(token: str) -> bool:
    head = token.split(".", 1)[0]
    try:
        obj = json.loads(base64.urlsafe_b64decode(head + "=" * (-len(head) % 4)))
    except (binascii.Error, ValueError):  # ValueError covers JSON and UTF-8 decode errors
        return False
    return isinstance(obj, dict) and isinstance(obj.get("alg"), str)


def _url_password(text: str, lo: int, hi: int) -> str | None:
    """HIGH for a URL with an inline password; LOW when every such password is a placeholder
    (docs and READMEs are full of "user:password@host" and "${DB_PASSWORD}")."""
    level = None
    for m in _URL_USERINFO.finditer(text, lo, min(len(text), hi + _REACH)):
        if m.start() >= hi:
            break  # matches start at "://", which no match holds after its start: none hides another
        i = start = m.start()
        while start > 0 and i - start < 32 and text[start - 1] in _SCHEME_CHARS:
            start -= 1
        if start < i and text[start] in _ASCII_LETTERS:
            if not _PLACEHOLDER.fullmatch(m.group(1)):
                return HIGH
            level = LOW
    return level


# Secrets with no prefix of their own, found by the key that names them: an AWS secret access key, and the
# password of a ";"-separated connection string (ADO.NET, ODBC, JDBC properties).
_AWS_SECRET_KEYS = ("aws_secret_access_key", "secretaccesskey", "secret_access_key")
_AWS_SECRET_VALUE = re.compile(r"[\"']?[ \t]{0,4}[:=][ \t]{0,4}[\"']?[A-Za-z0-9/+]{40}(?![A-Za-z0-9/+=])")
_ASCII_LOWER = str.maketrans("ABCDEFGHIJKLMNOPQRSTUVWXYZ", "abcdefghijklmnopqrstuvwxyz")
_CONN_PASSWORD_KEYS = ("password=", "pwd=")
_CONN_PASSWORD_VALUE = re.compile(r"[ \t]{0,2}([^;\"'\r\n]{1,128})")
_CONN_HOST_KEYS = ("server=", "data source=", "host=", "address=", "addr=")


def _keyed_secret(text: str, lo: int, hi: int) -> str | None:
    # Lower-cased around [lo, hi) only (same length and offsets as text, unlike str.lower()): `base` is
    # where it starts in text. Keys start in [lo, hi); the connection-string check looks back 300.
    base = max(0, lo - _CONTEXT)
    lowered = text[base : min(len(text), hi + _REACH)].translate(_ASCII_LOWER)
    for key in _AWS_SECRET_KEYS:
        i = lowered.find(key, lo - base, hi - base + len(key) - 1)
        while i != -1:
            at = base + i
            if (at == 0 or text[at - 1] not in _WORD_CHARS) and _AWS_SECRET_VALUE.match(text, at + len(key)):
                return HIGH
            i = lowered.find(key, i + 1, hi - base + len(key) - 1)
    level = None
    for key in _CONN_PASSWORD_KEYS:
        i = lowered.find(key, lo - base, hi - base + len(key) - 1)
        while i != -1:
            at = base + i
            if at == 0 or text[at - 1] in "; \t\"'":
                m = _CONN_PASSWORD_VALUE.match(text, at + len(key))
                back = max(0, i - 300)
                seg = lowered[max(back, *(lowered.rfind(c, back, i) + 1 for c in "\n\"'")) : i]
                value = m.group(1).strip() if m else ""
                if value and ";" in seg and any(k in seg for k in _CONN_HOST_KEYS):
                    if not _PLACEHOLDER.fullmatch(value):
                        return HIGH
                    level = LOW
            i = lowered.find(key, i + 1, hi - base + len(key) - 1)
    return level


def _credential(text: str, lo: int, hi: int) -> str | None:
    # A match of the shared scan that starts before hi ends within _REACH of it, so endpos never cuts one.
    m = _CREDENTIAL_UPPER.search(text, lo, min(len(text), hi + _REACH))
    if m and m.start() < hi:
        return HIGH
    for prefix, pattern in _CREDENTIAL_LOWER:
        end = hi + len(prefix) - 1  # the prefix starts before hi
        i = text.find(prefix, lo, end)
        while i != -1:
            if i == 0 or text[i - 1] not in _TOKEN_CHARS:
                m = pattern.match(text, i)  # a JWT may run 10 KB past hi: matched on the whole text
                if m and (prefix != "eyJ" or _jwt_header_ok(m.group())):
                    return HIGH
            i = text.find(prefix, i + 1, end)
    keyed = _keyed_secret(text, lo, hi)
    if keyed == HIGH:
        return HIGH
    url = _url_password(text, lo, hi) if text.find("://", lo, hi + 2) != -1 else None
    return url or keyed


# --- numbers: payment_card, gov_id (SSN, SIN, Aadhaar), phone ----------------------------------------------

# One scan for digit groups joined by single separators, starting at a digit, "+" or "(" with at least 8
# number characters. Python checks the boundaries and judges the candidate and its space-separated chunks
# against the card, ID and phone shapes.
_NUMBER = re.compile(r"[0-9+(](?=[0-9 ().\-]{8})[0-9]{0,19}(?:(?: ?\(|\) ?|[ .\-])[0-9]{1,19}){0,7}")
_CHUNK_SPACE = re.compile(r"(?<!\)) (?!\()")
_CARD_SHAPE = re.compile(r"[0-9]{13,19}|[0-9]{3,6}(?:[ \-][0-9]{3,6}){1,5}")
_SSN = re.compile(r"([0-9]{3})([ \-])([0-9]{2})\2([0-9]{4})")
_SIN = re.compile(r"[1-79][0-9]{2}([ \-]?)[0-9]{3}\1[0-9]{3}")
_AADHAAR = re.compile(r"[2-9][0-9]{3}([ \-]?)[0-9]{4}\1[0-9]{4}")
_NANP = re.compile(r"(?:1[ .\-])?(?:\([2-9][0-9]{2}\) ?|[2-9][0-9]{2}[ .\-])[0-9]{3}[ .\-][0-9]{4}")
_NATIONAL = re.compile(r"(?:0[0-9]{1,4}[ .\-]|\(0[0-9]{1,4}\) ?)[0-9]{2,8}(?:[ .\-][0-9]{2,8}){0,3}")
_PHONE_SEPS = frozenset(" .-")
_SIN_CONTEXT = re.compile(r"\bSIN\b|\bS\.I\.N\b|(?i:social insurance|assurance sociale)|\bNAS\b", re.ASCII)
_AADHAAR_CONTEXT = re.compile(r"(?i:\baadhaa?r\b|\buidai\b|\buid\b)|\u0906\u0927\u093e\u0930", re.ASCII)
_PHONE_CONTEXT = re.compile(r"(?i:phone|tel\b|mobile|cell|call|fax|whatsapp|contact|ring|dial)", re.ASCII)
_ORDER_CONTEXT = re.compile(
    r"(?:\b(?i:order|invoice|ref|reference|ticket|tracking|sku|serial|part|po|case|id|no)|#)[\s:#.]*\Z",
    re.ASCII,
)
_ID_CONTEXT = re.compile(r"(?:id|ID|Id|number|Number|NUMBER|num|no)[\"']?[ \t]*[:=][ \t]*[\"']?\Z", re.ASCII)
_CARD_CONTEXT = re.compile(
    r"(?i:\bcard|\bcc\b|\bvisa\b|mastercard|\bamex\b|\bcredit\b|\bdebit\b|\bpan\b)", re.ASCII
)
_IBAN_GROUP_BEFORE = re.compile(r"(?:\A|[^A-Za-z0-9])(?=[0-9]{0,3}[A-Z])[A-Z0-9]{4} \Z")
_CONTEXT_BEFORE, _CONTEXT_AFTER = 48, 32
# Windows (`detect_windows`): a value starting in a window is judged with at most _CONTEXT characters before
# it and, but for a JWT (matched on the whole text), within _REACH after the window's end (the longest
# other match, a PEM header block, is about 710 characters, plus its context).
_CONTEXT, _REACH = 1024, 1024

# (low, high, lengths) on the leading digits: Visa, Mastercard, Amex, Discover, JCB, Diners, UnionPay,
# Maestro.
_IIN: tuple[tuple[int, int, frozenset[int]], ...] = (
    (4, 4, frozenset((13, 16, 19))),
    (51, 55, frozenset((16,))),
    (2221, 2720, frozenset((16,))),
    (34, 34, frozenset((15,))),
    (37, 37, frozenset((15,))),
    (6011, 6011, frozenset(range(16, 20))),
    (644, 649, frozenset(range(16, 20))),
    (65, 65, frozenset(range(16, 20))),
    (622126, 622925, frozenset(range(16, 20))),
    (3528, 3589, frozenset(range(16, 20))),
    (300, 305, frozenset(range(14, 20))),
    (3095, 3095, frozenset(range(14, 20))),
    (36, 36, frozenset(range(14, 20))),
    (38, 39, frozenset(range(16, 20))),
    (62, 62, frozenset(range(16, 20))),
    (5018, 5018, frozenset(range(13, 20))),
    (5020, 5020, frozenset(range(13, 20))),
    (5038, 5038, frozenset(range(13, 20))),
    (5893, 5893, frozenset(range(13, 20))),
    (6304, 6304, frozenset(range(13, 20))),
    (6759, 6759, frozenset(range(13, 20))),
    (6761, 6763, frozenset(range(13, 20))),
)


_IIN_PREFIXES = tuple((lo, hi, len(str(lo)), lengths) for lo, hi, lengths in _IIN)


def luhn_ok(digits: str) -> bool:
    """Luhn checksum over an ASCII digit string (cards, Canadian SIN)."""
    total = 0
    for i, ch in enumerate(reversed(digits)):
        d = ord(ch) - 48
        if i % 2:
            d = d * 2 - 9 if d > 4 else d * 2
        total += d
    return total % 10 == 0


_VERHOEFF_D = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9),
    (1, 2, 3, 4, 0, 6, 7, 8, 9, 5),
    (2, 3, 4, 0, 1, 7, 8, 9, 5, 6),
    (3, 4, 0, 1, 2, 8, 9, 5, 6, 7),
    (4, 0, 1, 2, 3, 9, 5, 6, 7, 8),
    (5, 9, 8, 7, 6, 0, 4, 3, 2, 1),
    (6, 5, 9, 8, 7, 1, 0, 4, 3, 2),
    (7, 6, 5, 9, 8, 2, 1, 0, 4, 3),
    (8, 7, 6, 5, 9, 3, 2, 1, 0, 4),
    (9, 8, 7, 6, 5, 4, 3, 2, 1, 0),
)
_VERHOEFF_P = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9),
    (1, 5, 7, 6, 2, 8, 3, 0, 9, 4),
    (5, 8, 0, 3, 7, 9, 6, 1, 4, 2),
    (8, 9, 1, 6, 0, 4, 3, 5, 2, 7),
    (9, 4, 5, 3, 1, 2, 6, 8, 7, 0),
    (4, 2, 8, 6, 5, 7, 3, 9, 0, 1),
    (2, 7, 9, 3, 8, 0, 6, 4, 1, 5),
    (7, 0, 4, 6, 9, 1, 3, 2, 5, 8),
)


def verhoeff_ok(digits: str) -> bool:
    """Verhoeff checksum over an ASCII digit string (Aadhaar)."""
    c = 0
    for i, ch in enumerate(reversed(digits)):
        c = _VERHOEFF_D[c][_VERHOEFF_P[i % 8][ord(ch) - 48]]
    return c == 0


_NOT_DIGITS = str.maketrans("", "", " .-()+")


def _only_digits(s: str) -> str:
    """The digits of a _NUMBER candidate (which holds only digits and these separators)."""
    return s.translate(_NOT_DIGITS)


def _boring(digits: str) -> bool:
    """Two or fewer distinct digits, or digits that step by +1 or by -1 (mod 10) throughout."""
    if len(set(digits)) <= 2:
        return True
    steps = {(ord(b) - ord(a)) % 10 for a, b in zip(digits, digits[1:])}  # noqa: B905 (unequal on purpose)
    return steps == {1} or steps == {9}


def _is_card(s: str) -> bool:
    if not _CARD_SHAPE.fullmatch(s) or (" " in s and "-" in s):  # one separator style only
        return False
    digits = _only_digits(s)
    n = len(digits)
    for lo, hi, k, lengths in _IIN_PREFIXES:
        if n in lengths and lo <= int(digits[:k]) <= hi:
            return not _boring(digits) and luhn_ok(digits)
    return False


def _is_ssn(s: str) -> bool:
    m = _SSN.fullmatch(s)
    if not m:
        return False
    area, group, serial = m.group(1), m.group(3), m.group(4)
    return area not in ("000", "666") and area[0] != "9" and group != "00" and serial != "0000"


def _near(pattern: re.Pattern[str], text: str, start: int, end: int) -> bool:
    lo, hi = max(0, start - _CONTEXT_BEFORE), min(len(text), end + _CONTEXT_AFTER)
    return pattern.search(text, lo, hi) is not None


def _is_gov_number(s: str, text: str, start: int, end: int) -> bool:
    if _is_ssn(s):
        return True
    if _SIN.fullmatch(s):
        digits = _only_digits(s)
        return not _boring(digits) and luhn_ok(digits) and _near(_SIN_CONTEXT, text, start, end)
    if _AADHAAR.fullmatch(s):
        digits = _only_digits(s)
        return not _boring(digits) and verhoeff_ok(digits) and _near(_AADHAAR_CONTEXT, text, start, end)
    return False


def _phone(s: str, text: str, start: int) -> str | None:
    if s[0] == "+":
        # The candidate scan already allows only digit groups and single separators: E.164 adds a
        # non-zero country code, 8-15 digits and balanced parentheses.
        n = len(_only_digits(s))
        if s[1] in "123456789" and 8 <= n <= 15 and s.count("(") == s.count(")"):
            return HIGH
        return None
    if not (_NANP.fullmatch(s) or _NATIONAL.fullmatch(s)):
        return None
    if len(set(s.replace(") ", ")")) & _PHONE_SEPS) > 1:  # one separator style only
        return None
    digits = _only_digits(s)
    national = s[0] == "0" or s[:2] == "(0"
    if _boring(digits) or (national and not 10 <= len(digits) <= 11):
        return None
    before = text[max(0, start - 32) : start]
    if _ORDER_CONTEXT.search(before) and not _PHONE_CONTEXT.search(before):
        return None
    if _IBAN_GROUP_BEFORE.search(before):  # digit groups of a spaced IBAN ("NL91 ABNA 0417 1643 00")
        return None
    return LOW


def _id_like(w: str, text: str, start: int) -> bool:
    """A plain digit run right after an id or order label ("user_id: ", '{"id": ', "order #") is an id.
    Grouped numbers ("4539 1488 ...") and runs after a card word ("card number: ") stay cards."""
    if " " in w or "-" in w:
        return False
    before = text[max(0, start - 40) : start]
    if _CARD_CONTEXT.search(before):
        return False
    return bool(_ID_CONTEXT.search(before) or _ORDER_CONTEXT.search(before))


def _bad_edge(text: str, i: int, step: int) -> bool:
    """The character at i (and beyond, in direction step) continues a longer token or digit run."""
    if i < 0 or i >= len(text):
        return False
    c = text[i]
    if c in _WORD_CHARS:
        return True
    j = i + step
    return c in ".-" and 0 <= j < len(text) and text[j] in _DIGITS


def _numbers(text: str, want: frozenset[str], found: dict[str, str], pos: int, hi: int) -> int:
    """Candidates that start in [pos, hi); returns where the next window's scan resumes: the scan's own
    position, so a window never starts inside a number an earlier one judged."""
    card, gov, phone = "payment_card" in want, "gov_id" in want, "phone" in want
    resume = pos
    for m in _NUMBER.finditer(text, pos, min(len(text), hi + _REACH)):
        if m.start() >= hi:
            break
        resume = m.end()
        s, start = m.group(), m.start()
        # Nothing below has fewer than 9 digits except E.164 (8): skip dates, versions, short numbers.
        if len(_only_digits(s)) < (8 if s[0] == "+" else 9):
            continue
        if " " in s:
            cuts = [0, *(c.end() for c in _CHUNK_SPACE.finditer(s)), len(s) + 1]
            chunks = [(cuts[k], cuts[k + 1] - 1) for k in range(len(cuts) - 1)]
        else:
            chunks = [(0, len(s))]
        # Drop a chunk glued to a longer token on either side ("ID12 555-123-4567" keeps the phone).
        if _bad_edge(text, start - 1, -1) or (start > 0 and text[start - 1] in "+("):
            chunks = chunks[1:]
        if chunks and _bad_edge(text, m.end(), 1):
            chunks = chunks[:-1]
        if not chunks:
            continue
        windows = [(chunks[0][0], chunks[-1][1])]
        if len(chunks) > 1:
            windows.extend(chunks)
        for a, b in windows:
            w = s[a:b]
            n = len(_only_digits(w))
            if card and 13 <= n <= 19 and _is_card(w) and not _id_like(w, text, start + a):
                found["payment_card"] = HIGH
                card = False
            if gov and n in (9, 12) and _is_gov_number(w, text, start + a, start + b):
                found["gov_id"] = HIGH
                gov = False
            if phone and 8 <= n <= 15:
                level = _phone(w, text, start + a)
                if level:
                    found["phone"] = level
                    phone = level != HIGH
        if not (card or gov or phone):
            break
    return max(hi, resume)


# --- upper-case codes: UK NINO (gov_id) and IBAN (IBAN_CATEGORY) -----------------------------------------

_UPPER_CODE = re.compile(r"[A-Z][A-Z](?= ?[0-9][0-9])")
# NINO: no D, F, I, Q, U, V in either prefix letter, no O second; six digits; suffix A-D. Either no spaces
# or the usual "AB 12 34 56 C" layout.
_NINO = re.compile(
    r"[A-CEGHJ-PR-TW-Z][A-CEGHJ-NPR-TW-Z]( ?)[0-9]{2}\1[0-9]{2}\1[0-9]{2}\1[A-D](?![A-Za-z0-9])"
)
_NINO_BAD_PREFIX = frozenset(("BG", "GB", "KN", "NK", "NT", "TN", "ZZ"))
_IBAN = re.compile(
    r"[A-Z]{2}[0-9]{2}(?:[A-Z0-9]{11,30}|(?: [A-Z0-9]{4}){2,7}(?: [A-Z0-9]{1,3})?)(?![A-Za-z0-9])"
)
_IBAN_LENGTHS = {
    "AD": 24, "AE": 23, "AL": 28, "AT": 20, "AZ": 28, "BA": 20, "BE": 16, "BG": 22, "BH": 22, "BI": 27,
    "BR": 29, "BY": 28, "CH": 21, "CR": 22, "CY": 28, "CZ": 24, "DE": 22, "DJ": 27, "DK": 18, "DO": 28,
    "EE": 20, "EG": 29, "ES": 24, "FI": 18, "FK": 18, "FO": 18, "FR": 27, "GB": 22, "GE": 22, "GI": 23,
    "GL": 18, "GR": 27, "GT": 28, "HR": 21, "HU": 28, "IE": 22, "IL": 23, "IQ": 23, "IS": 26, "IT": 27,
    "JO": 30, "KW": 30, "KZ": 20, "LB": 28, "LC": 32, "LI": 21, "LT": 20, "LU": 20, "LV": 21, "LY": 25,
    "MC": 27, "MD": 24, "ME": 22, "MK": 19, "MN": 20, "MR": 27, "MT": 31, "MU": 30, "NI": 28, "NL": 18,
    "NO": 15, "OM": 23, "PK": 24, "PL": 28, "PS": 29, "PT": 25, "QA": 29, "RO": 24, "RS": 22, "RU": 33,
    "SA": 24, "SC": 31, "SD": 18, "SE": 24, "SI": 19, "SK": 24, "SM": 27, "SO": 23, "ST": 25, "SV": 28,
    "TL": 23, "TN": 24, "TR": 26, "UA": 29, "VA": 22, "VG": 24, "XK": 20, "YE": 30,
}  # fmt: skip


def iban_ok(compact: str) -> bool:
    """Country length table and ISO 7064 mod-97 over an upper-case IBAN without spaces."""
    if _IBAN_LENGTHS.get(compact[:2]) != len(compact):
        return False
    rearranged = compact[4:] + compact[:4]
    return int("".join(str(int(c, 36)) for c in rearranged)) % 97 == 1


def _iban_in(s: str) -> bool:
    """An IBAN at the start of s. A spaced form may run on into a following word ("... 7034 SENT"), so it
    is cut to the country's length when that falls at a group end."""
    compact = s.replace(" ", "")
    length = _IBAN_LENGTHS.get(compact[:2], 0)
    if " " in s and len(compact) > length:
        cut = length + (length - 1) // 4  # characters of the spaced form holding `length` alphanumerics
        if s[cut : cut + 1] != " ":
            return False
        compact = compact[:length]
    return iban_ok(compact)


def _upper_codes(text: str, want: frozenset[str], found: dict[str, str], pos: int, hi: int) -> int:
    """As _numbers: candidates starting in [pos, hi); returns where the next window resumes."""
    nino = "gov_id" in want and "gov_id" not in found
    iban = IBAN_CATEGORY in want and found.get(IBAN_CATEGORY) != HIGH
    resume = pos
    for m in _UPPER_CODE.finditer(text, pos, min(len(text), hi + _REACH)):
        if m.start() >= hi:
            break
        resume = m.end()
        start = m.start()
        if start and text[start - 1] in _WORD_CHARS:
            continue
        if nino and m.group() not in _NINO_BAD_PREFIX and _NINO.match(text, start):
            found["gov_id"] = HIGH
            nino = False
        if iban:
            im = _IBAN.match(text, start)
            if im and _iban_in(im.group()):
                found[IBAN_CATEGORY] = HIGH
                iban = False
        if not (nino or iban):
            break
    return max(hi, resume)


# --- email -------------------------------------------------------------------------------------------------

_EMAIL_DOMAIN = re.compile(r"@((?:[A-Za-z0-9\-]{1,63}\.){1,8}([A-Za-z]{2,24}))(?![A-Za-z0-9\-@])")
_LOCAL_CHARS = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._%+-")
_LOCAL_REVERSED = re.compile(r"[A-Za-z0-9._%+\-]{1,64}")
# Endings of name@host.ext strings that are file names (icon@2x.png) or code, not addresses.
_NOT_TLD = frozenset(
    "png jpg jpeg gif svg webp bmp ico tif tiff heic css scss js mjs cjs ts tsx jsx json yaml yml toml "
    "lock txt log csv tsv html htm xml md py pyc rb go rs java kt swift sh bat exe dll so zip gz tgz tar "
    "pdf mp3 mp4 wav mov avi woff woff2 ttf otf map".split()
)


def _email(text: str, lo: int, hi: int) -> bool:
    if text.find("@", lo, hi) == -1:
        return False
    n = len(text)
    for m in _EMAIL_DOMAIN.finditer(text, lo, min(n, hi + _REACH)):
        at, end = m.start(), m.end()
        if at >= hi:
            break  # matches start at "@", which no match holds after its start: none hides another
        domain, tld = m.group(1), m.group(2)
        if tld.lower() in _NOT_TLD or any(label[0] == "-" or label[-1] == "-" for label in domain.split(".")):
            continue
        lm = _LOCAL_REVERSED.match(text[max(0, at - 65) : at][::-1])  # the local part, read backwards
        if not lm:
            continue
        start = at - lm.end()
        if start and (text[start - 1] in _LOCAL_CHARS or text[start - 1] == "/"):
            continue  # longer than 64 characters, or "scheme://user@host"
        local = text[start:at]
        if local[0] == "." or local[-1] == "." or ".." in local:
            continue
        if start and text[start - 1] == ":":  # "scheme://user:pass@host" is userinfo, not an address
            back = max(0, start - 600)
            token_start = max(text.rfind(c, back, start) for c in " \t\r\n\"'<(") + 1
            if "://" in text[max(token_start, back) : start]:
                continue
        if end < n and text[end] == ":" and end + 1 < n and text[end + 1] not in " \t\r\n":
            continue  # scp-style git@github.com:org/repo
        return True
    return False


# --- topics (health, finance; low only) ---------------------------------------------------------------------

# Terms are lower-case words or two-word phrases, matched after punctuation becomes space. Ambiguous everyday
# words (patient, treatment, dose, condition, therapy, portfolio, ...) are left out on purpose: topic labels
# are alerts, and silly ones erode trust.
_TOPIC_SPECS = (
    (
        "health",
        True,
        "chemotherapy, radiotherapy, oncologist, oncology, hiv, diabetes, diabetic, "
        "schizophrenia, schizophrenic, bipolar disorder, antidepressant, antidepressants, psychiatrist, "
        "psychiatric, pregnant, pregnancy, miscarriage, dementia, alzheimer, alzheimers, epilepsy, "
        "epileptic, tumor, tumour, cancer, insulin, hepatitis, chlamydia, gonorrhea, syphilis, opioid, "
        "opioids, overdose, ptsd, adhd, mental health, medical record, medical records, medical history, "
        "blood pressure, blood test, panic attacks",
    ),
    (
        "health",
        False,
        "diagnosis, diagnosed, doctor, doctors, physician, hospital, hospitalized, hospitalised, clinic, "
        "symptom, symptoms, medication, medications, prescription, prescribed, therapist, illness, disease, "
        "allergy, allergic, nurse, surgery, surgeon, anxiety, infection, migraine, vaccine, vaccinated, "
        "pharmacy, dosage, asthma, arthritis, cholesterol, depression, depressed, injury, fracture, rehab",
    ),
    (
        "finance",
        True,
        "salary, payslip, paycheck, mortgage, bankruptcy, overdraft, foreclosure, bank account, "
        "account number, routing number, sort code, credit score, tax return, net worth, credit card debt, "
        "bank statement, bank balance, savings account",
    ),
    (
        "finance",
        False,
        "loan, loans, debt, debts, income, bank, banking, investment, investments, stocks, "
        "dividend, dividends, credit, tax, taxes, irs, payroll, brokerage, pension, retirement, 401k, "
        "wire transfer, wages, earnings, invoice, invoices",
    ),
)
_TOPIC_WORDS: dict[str, tuple[str, bool]] = {}
_TOPIC_PHRASES: list[tuple[str, str, bool]] = []  # (phrase, topic, strong)
for _topic, _strong, _spec in _TOPIC_SPECS:
    for _term in _spec.split(", "):
        if " " in _term:
            _TOPIC_PHRASES.append((_term, _topic, _strong))
        else:
            _TOPIC_WORDS[_term] = (_topic, _strong)
_TOPIC_KEYS = frozenset(_TOPIC_WORDS)
_PHRASE_WORDS = frozenset(w for p, _, _ in _TOPIC_PHRASES for w in p.split())
# Every ASCII character other than a letter or digit, plus typographic quotes, becomes a space.
_TOPIC_SPACE = str.maketrans(
    {chr(c): " " for c in range(128) if not chr(c).isalnum()} | dict.fromkeys("\u2018\u2019\u201c\u201d", " ")
)


def _topics(text: str, want: frozenset[str], found: dict[str, str]) -> None:
    normalized = text.lower().translate(_TOPIC_SPACE)
    words = set(normalized.split())
    seen: dict[str, set[str]] = {"health": set(), "finance": set()}
    strong: set[str] = set()
    for word in words & _TOPIC_KEYS:
        topic, is_strong = _TOPIC_WORDS[word]
        seen[topic].add(word)
        if is_strong:
            strong.add(topic)
    if words & _PHRASE_WORDS:
        padded = " " + " ".join(normalized.split()) + " "
        for phrase, topic, is_strong in _TOPIC_PHRASES:
            if all(w in words for w in phrase.split()) and f" {phrase} " in padded:
                seen[topic].add(phrase)
                if is_strong:
                    strong.add(topic)
    for topic in ("health", "finance"):
        if topic in want and topic not in found and (topic in strong or len(seen[topic]) >= 2):
            found[topic] = LOW


class _Topics:
    """_topics over a text fed in pieces, in order, with the same result as one call: a word cut by a
    piece's end is carried into the next, and the last two whole words are kept for phrases."""

    def __init__(self) -> None:
        self.seen: dict[str, set[str]] = {"health": set(), "finance": set()}
        self.strong: set[str] = set()
        self.tail: list[str] = []  # the last two whole words before `pending`
        self.pending = ""  # a word the last piece ended inside (capped: past 64 it can match nothing)

    def feed(self, piece: str, last: bool) -> None:
        normalized = piece.lower().translate(_TOPIC_SPACE)
        words = normalized.split()
        if self.pending:
            if words and not normalized[0].isspace():
                words[0] = self.pending + words[0]
            else:
                words.insert(0, self.pending)
        self.pending = ""
        if not last and words and not normalized[-1].isspace():
            self.pending = words.pop()[:65]
        seq = self.tail + words
        for word in set(words) & _TOPIC_KEYS:
            topic, is_strong = _TOPIC_WORDS[word]
            self.seen[topic].add(word)
            if is_strong:
                self.strong.add(topic)
        if set(seq) & _PHRASE_WORDS:
            padded = " " + " ".join(seq) + " "
            for phrase, topic, is_strong in _TOPIC_PHRASES:
                if f" {phrase} " in padded:
                    self.seen[topic].add(phrase)
                    if is_strong:
                        self.strong.add(topic)
        self.tail = seq[-2:]

    def finish(self, want: frozenset[str], found: dict[str, str]) -> None:
        for topic in ("health", "finance"):
            if topic in want and topic not in found and (topic in self.strong or len(self.seen[topic]) >= 2):
                found[topic] = LOW


# --- entry points ----------------------------------------------------------------------------------------


def detect(text: str, categories: Collection[str] = CATEGORIES, max_chars: int = 1_000_000) -> dict[str, str]:
    """Category -> confidence ("high" or "low") for each category found in text[:max_chars].

    Only the requested categories are checked. Raises TypeError for a non-str text and ValueError for an
    unknown category or a negative max_chars. Returns labels only: never text, spans or counts.
    """
    text, want = _arguments(text, categories, max_chars)
    found: dict[str, str] = {}
    if not text or not want:
        return found
    n = len(text)
    if "credential" in want:
        level = _credential(text, 0, n)
        if level:
            found["credential"] = level
    if want & _NUMBER_CATEGORIES:
        _numbers(text, want, found, 0, n)
    if ("gov_id" in want and "gov_id" not in found) or (
        IBAN_CATEGORY in want and found.get(IBAN_CATEGORY) != HIGH
    ):
        _upper_codes(text, want, found, 0, n)
    if "email" in want and _email(text, 0, n):
        found["email"] = HIGH
    if ("health" in want and "health" not in found) or ("finance" in want and "finance" not in found):
        _topics(text, want, found)
    return {c: found[c] for c in CATEGORIES if c in found}


def _arguments(text: object, categories: Collection[str], max_chars: int) -> tuple[str, frozenset[str]]:
    if not isinstance(text, str):
        raise TypeError("text must be str")
    want = frozenset(categories)
    if not want <= _KNOWN:
        raise ValueError("unknown detector category")
    if max_chars < 0:
        raise ValueError("max_chars must be >= 0")
    return text[:max_chars], want


WINDOW = 8192
_TOPIC_CATEGORIES = frozenset(("health", "finance"))


def detect_windows(
    text: str,
    categories: Collection[str] = CATEGORIES,
    max_chars: int = 1_000_000,
    pace: Callable[[], None] | None = None,
    window: int = WINDOW,
) -> dict[str, str]:
    """`detect`, with the same result, in windows of `window` characters, calling `pace` before each (on a
    thread that must hand the GIL back between them: one call over 1 MB holds it for hundreds of ms).

    Each window judges only the values that start inside it, with the whole text as context; scans whose
    matches cannot overlap resume where the last window's stopped, and topic words are carried across
    windows, so no window ever sees a value cut, or loses the context before it. A window's work is
    bounded by its size plus _CONTEXT and _REACH (a JWT is matched on the whole text, as in `detect`)."""
    if window < 1:
        raise ValueError("window must be >= 1")
    text, want_all = _arguments(text, categories, max_chars)
    n = len(text)
    if n <= window:
        return detect(text, want_all)
    found: dict[str, str] = {}
    numbers_at = codes_at = 0
    topics = _Topics() if want_all & _TOPIC_CATEGORIES else None
    for lo in range(0, n, window):
        if pace is not None:
            pace()
        hi = min(n, lo + window)
        want = frozenset(c for c in want_all if found.get(c) != HIGH and c not in _TOPIC_CATEGORIES)
        if "credential" in want:
            level = _credential(text, lo, hi)
            if level:
                found["credential"] = level
        if want & _NUMBER_CATEGORIES:
            numbers_at = _numbers(text, want, found, numbers_at, hi)
        if "gov_id" in want or IBAN_CATEGORY in want:
            codes_at = _upper_codes(text, want, found, codes_at, hi)
        if "email" in want and _email(text, lo, hi):
            found["email"] = HIGH
        if topics is not None:
            topics.feed(text[lo:hi], hi == n)
            if all(t in found or t not in want_all for t in _TOPIC_CATEGORIES):
                topics = None
            else:
                topics.finish(want_all, found)  # a topic, once found, stays: stop feeding when both are
        if all(found.get(c) == HIGH or (c in _TOPIC_CATEGORIES and c in found) for c in want_all):
            break
    return {c: found[c] for c in CATEGORIES if c in found}
