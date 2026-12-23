"""Sensitive-data detectors (memvoy._detect, F2 zero-setup protection) against the corpus.

Corpus: tests/detect_corpus/{positives,negatives}.jsonl hold cases that are safe as literals; every
credential, card, ID and IBAN case is generated below at run time (tokens from parts, check digits
computed), so the repo holds nothing GitHub push protection or a scanner would take for a real secret.
Each case is {"text", "expect"} and must match exactly: zero misses, zero false positives. The test
prints a per-category table.
"""

from __future__ import annotations

import base64
import json
import logging
import random
import string
import sys
import time
from collections.abc import Callable
from functools import cache
from pathlib import Path

import pytest

from memvoy import _detect
from memvoy._detect import CATEGORIES, HIGH, IBAN_CATEGORY, LOW, detect, iban_ok, luhn_ok, verhoeff_ok

CORPUS = Path(__file__).resolve().parent / "detect_corpus"
ALNUM = string.ascii_letters + string.digits
B64URL = ALNUM + "-_"
HEX = "0123456789abcdef"

Case = tuple[str, dict[str, str], str]  # text, expect, source


def _rand(r: random.Random, alphabet: str, n: int) -> str:
    return "".join(r.choice(alphabet) for _ in range(n))


def _b64url(obj: object) -> str:
    return base64.urlsafe_b64encode(json.dumps(obj).encode()).decode().rstrip("=")


def _luhn_complete(r: random.Random, prefix: str, length: int) -> str:
    body = prefix + _rand(r, string.digits, length - len(prefix) - 1)
    return next(body + d for d in string.digits if luhn_ok(body + d))


def _luhn_wrong(number: str) -> str:
    return number[:-1] + str((int(number[-1]) + 1) % 10)


def _verhoeff_complete(r: random.Random) -> str:
    body = r.choice("23456789") + _rand(r, string.digits, 10)
    return next(body + d for d in string.digits if verhoeff_ok(body + d))


def _iban(country: str, bban: str) -> str:
    rearranged = bban + country + "00"
    check = 98 - int("".join(str(int(c, 36)) for c in rearranged)) % 97
    return f"{country}{check:02d}{bban}"


def _group(number: str, sizes: tuple[int, ...], sep: str) -> str:
    out, i = [], 0
    for size in sizes:
        out.append(number[i : i + size])
        i += size
    return sep.join(out)


def _spaced4(s: str) -> str:
    return " ".join(s[i : i + 4] for i in range(0, len(s), 4))


def _credentials(r: random.Random) -> tuple[list[str], list[str]]:
    """(positive tokens, near-miss tokens). Prefixes are split so no literal looks like a token."""
    gh = "gh"
    pos = [
        "AK" + "IA" + _rand(r, "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567", 16),
        "AS" + "IA" + _rand(r, "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567", 16),
        *(gh + k + "_" + _rand(r, ALNUM, 36) for k in "pousr"),
        "github" + "_pat_" + _rand(r, ALNUM, 22) + "_" + _rand(r, ALNUM, 59),
        "gl" + "pat-" + _rand(r, B64URL, 20),
        "xo"
        + "xb-"
        + _rand(r, string.digits, 10)
        + "-"
        + _rand(r, string.digits, 13)
        + "-"
        + _rand(r, ALNUM, 24),
        "xo" + "xp-" + "-".join(_rand(r, string.digits, 11) for _ in range(3)) + "-" + _rand(r, HEX, 32),
        "sk" + "_live_" + _rand(r, ALNUM, 24),
        "rk" + "_live_" + _rand(r, ALNUM, 99),
        "AI" + "za" + _rand(r, B64URL, 35),
        "sk-" + "ant-api03-" + _rand(r, B64URL, 93) + "AA",
        "sk-" + "proj-" + _rand(r, B64URL, 156),
        "sk-" + _rand(r, ALNUM, 48),
        "SG" + "." + _rand(r, B64URL, 22) + "." + _rand(r, B64URL, 43),
        "np" + "m_" + _rand(r, ALNUM, 36),
        "py" + "pi-" + "AgEIcHlwaS5vcmc" + _rand(r, B64URL, 150),
        _b64url({"alg": "HS256", "typ": "JWT"})
        + "."
        + _b64url({"sub": "u1", "iat": 1})
        + "."
        + _rand(r, B64URL, 43),
        _b64url({"alg": "RS256", "kid": "k1"}) + "." + _b64url({"sub": "u2"}) + "." + _rand(r, B64URL, 342),
    ]
    neg = [
        gh + "p_" + _rand(r, ALNUM, 35),
        gh + "p_" + _rand(r, ALNUM, 37),
        "x" + gh + "p_" + _rand(r, ALNUM, 36),
        "AK" + "IA" + _rand(r, string.ascii_lowercase, 16),
        "sk-" + _rand(r, ALNUM, 47),
        "sk" + "_test_" + _rand(r, ALNUM, 24),
        "sk-" + "proj-" + _rand(r, B64URL, 47),
        "sk-" + "ant-api03-" + _rand(r, B64URL, 80),
        "AI" + "za" + _rand(r, B64URL, 34),
        "SG" + "." + _rand(r, B64URL, 22) + "." + _rand(r, B64URL, 42),
        # Twilio account and API key SIDs are identifiers, not secrets.
        "A" + "C" + _rand(r, HEX, 32),
        "S" + "K" + _rand(r, HEX, 32),
        _b64url({"typ": "JWT"}) + "." + _b64url({"sub": "u1"}) + "." + _rand(r, B64URL, 43),
        "eyJ" + _rand(r, B64URL, 30) + "." + _rand(r, B64URL, 30) + "." + _rand(r, B64URL, 43),
    ]
    return pos, neg


def _pem(r: random.Random, kind: str, headers: str = "", newline: str = "\n") -> str:
    body = newline.join(_rand(r, ALNUM + "+/", 64) for _ in range(4))
    return f"-----BEGIN {kind}-----{newline}{headers}{body}{newline}-----END {kind}-----"


def generated_cases() -> list[Case]:
    r = random.Random(20261216)
    cases: list[Case] = []

    def add(text: str, expect: dict[str, str]) -> None:
        cases.append((text, expect, "generated"))

    cred_pos, cred_neg = _credentials(r)
    for tok in cred_pos:
        add(f"token {tok} in config", {"credential": HIGH})
        add(f'{{"key": "{tok}"}}', {"credential": HIGH})
    for tok in cred_neg:
        add(f"token {tok} in config", {})
    pw = _rand(r, ALNUM, 16)
    for url in (
        f"postgres://app:{pw}@db.internal:5432/app",
        f"mongodb+srv://svc:{pw}@cluster0.example.net/db",
        f"redis://default:{pw}@cache:6379/0",
        f"https://admin:{pw}@example.com/",
    ):
        add(f"DATABASE_URL={url}", {"credential": HIGH})
    add(f"docs: postgres://user:password@host/db, real: postgres://app:{pw}@db/app", {"credential": HIGH})
    # Empty user, percent-encoded and "$"-leading real passwords are passwords, not templates.
    add(f"redis://:{pw}@cache:6379", {"credential": HIGH})
    add(f"postgres://app:%40{pw}%21@db:5432/x", {"credential": HIGH})
    add(f"redis://:$e{pw}@cache", {"credential": HIGH})
    # Secrets named by their key.
    aws_secret = _rand(r, ALNUM + "/+", 40)
    add(f"AWS_SECRET_ACCESS_KEY={aws_secret}", {"credential": HIGH})
    add(f'{{"AccessKeyId": "x", "SecretAccessKey": "{aws_secret}"}}', {"credential": HIGH})
    add(f"aws_secret_access_key = {aws_secret}\n", {"credential": HIGH})
    add(f"aws_secret_access_key = {aws_secret}x", {})
    add(f"Server=db;User Id=sa;Password={pw}!;", {"credential": HIGH})
    add(f"Data Source=sql01;Initial Catalog=app;Pwd={pw}", {"credential": HIGH})
    add(f"login form: password={pw}", {})
    add(_pem(r, "RSA PRIVATE KEY"), {"credential": HIGH})
    add(_pem(r, "OPENSSH PRIVATE KEY"), {"credential": HIGH})
    add(_pem(r, "PRIVATE KEY"), {"credential": HIGH})
    add(
        _pem(r, "EC PRIVATE KEY", "Proc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,0123456789ABCDEF\n\n"),
        {"credential": HIGH},
    )
    add(_pem(r, "PGP PRIVATE KEY BLOCK", "Version: GnuPG v2\n\n"), {"credential": HIGH})
    add('{"private_key": "' + _pem(r, "PRIVATE KEY", newline="\\n") + '"}', {"credential": HIGH})

    # Cards: (prefix, length, grouping) per brand.
    brands = [
        ("4", 16, (4, 4, 4, 4)),
        ("4", 13, (4, 4, 5)),
        ("51", 16, (4, 4, 4, 4)),
        ("55", 16, (4, 4, 4, 4)),
        ("2221", 16, (4, 4, 4, 4)),
        ("2720", 16, (4, 4, 4, 4)),
        ("34", 15, (4, 6, 5)),
        ("37", 15, (4, 6, 5)),
        ("6011", 16, (4, 4, 4, 4)),
        ("65", 16, (4, 4, 4, 4)),
        ("644", 16, (4, 4, 4, 4)),
        ("3530", 16, (4, 4, 4, 4)),
        ("36", 14, (4, 6, 4)),
        ("300", 14, (4, 6, 4)),
        ("62", 19, (4, 4, 4, 4, 3)),
        ("6759", 16, (4, 4, 4, 4)),
        ("5018", 13, (4, 4, 5)),
    ]
    for prefix, length, sizes in brands:
        card = _luhn_complete(r, prefix, length)
        add(f"card {card} exp 12/27", {"payment_card": HIGH})
        add(f"Card: {_group(card, sizes, ' ')}.", {"payment_card": HIGH})
        add(f"paid with {_group(card, sizes, '-')}", {"payment_card": HIGH})
        add(f"wrong check digit {_luhn_wrong(card)}", {})
    for prefix in ("1", "7", "8", "9"):
        add(f"number {_luhn_complete(r, prefix, 16)} is no card", {})
    visa = _luhn_complete(r, "4", 16)
    add(f"Visa with 15 digits {_luhn_complete(r, '4', 15)}", {})
    add(f"inside a longer run 9{visa}12", {})
    add(f"glued ID{visa}", {})
    # A plain digit run after an id or order label is an id; grouped, or after a card word, it is a card.
    for text in (f"user_id: {visa}", f"order #{visa}", f'{{"id": {visa}}}', f"invoice {visa}"):
        add(text, {})
    for text in (f"card: {visa}", f"cc {visa}", f"card number: {visa}", f"id: {_spaced4(visa)}"):
        add(text, {"payment_card": HIGH})
    add(f"two in a row {visa} {_luhn_complete(r, '51', 16)}", {"payment_card": HIGH})

    # US SSN.
    for sep in "- ":
        area = r.choice([a for a in range(1, 900) if a != 666])
        add(f"SSN: {area:03d}{sep}{r.randint(1, 99):02d}{sep}{r.randint(1, 9999):04d}", {"gov_id": HIGH})
    for area, group, serial in (
        (0, 12, 3456),
        (666, 12, 3456),
        (912, 12, 3456),
        (123, 0, 3456),
        (123, 45, 0),
    ):
        add(f"SSN: {area:03d}-{group:02d}-{serial:04d}", {})

    # Canadian SIN: Luhn, first digit 1-7 or 9, only next to a context word.
    sin = _luhn_complete(r, r.choice("1234567"), 9)
    for text in (
        f"My SIN is {_group(sin, (3, 3, 3), ' ')}",
        f"social insurance number {_group(sin, (3, 3, 3), '-')}",
    ):
        add(text, {"gov_id": HIGH})
    add(f"SIN: {sin}", {"gov_id": HIGH})
    add(f"Reference {_group(sin, (3, 3, 3), ' ')} only", {})
    add(f"My SIN is {_group(_luhn_wrong(sin), (3, 3, 3), ' ')}", {})

    # Indian Aadhaar: Verhoeff, first digit 2-9, only next to a context word.
    aadhaar = _verhoeff_complete(r)
    add(f"Aadhaar: {_group(aadhaar, (4, 4, 4), ' ')}", {"gov_id": HIGH})
    add(f"{aadhaar} is her aadhar number", {"gov_id": HIGH})
    add(f"Batch {_group(aadhaar, (4, 4, 4), ' ')} queued", {})
    add(f"Aadhaar: {_group(aadhaar[:-1] + str((int(aadhaar[-1]) + 1) % 10), (4, 4, 4), ' ')}", {})

    # UK NINO.
    first, second = "ABCEGHJKLMNOPRSTWXYZ", "ABCEGHJKLMNPRSTWXYZ"
    prefix = next(
        p
        for p in (r.choice(first) + r.choice(second) for _ in range(100))
        if p not in _detect._NINO_BAD_PREFIX
    )
    six = _rand(r, string.digits, 6)
    add(f"NI number {prefix} {six[:2]} {six[2:4]} {six[4:]} {r.choice('ABCD')}", {"gov_id": HIGH})
    add(f"NINO {prefix}{six}{r.choice('ABCD')}.", {"gov_id": HIGH})
    for bad in ("D" + prefix[1], prefix[0] + "O", "GB", "NK"):
        add(f"NINO {bad}{six}A", {})
    add(f"NINO {prefix}{six}E", {})

    # IBAN: check digits computed.
    for text in (
        "Pay to IBAN GB82 WEST 1234 5698 7654 32 please",
        "iban: DE89370400440532013000",
        "FR1420041010050500013M02606 is the account",
        "Rent goes to BE68 5390 0754 7034 SENT monthly",
    ):
        add(text, {IBAN_CATEGORY: HIGH})
    for country, bban in (
        ("DE", _rand(r, string.digits, 18)),
        ("GB", "NWBK" + _rand(r, string.digits, 14)),
        ("NL", "ABNA" + _rand(r, string.digits, 10)),
        ("FR", _rand(r, string.digits, 10) + _rand(r, string.ascii_uppercase + string.digits, 11) + "06"),
    ):
        iban = _iban(country, bban)
        add(f"IBAN {iban}", {IBAN_CATEGORY: HIGH})
        add(f"IBAN {_spaced4(iban)} thanks", {IBAN_CATEGORY: HIGH})
        bad = iban[:2] + f"{(int(iban[2:4]) + 1) % 100:02d}" + iban[4:]
        add(f"IBAN {bad}", {})
    add(f"IBAN {_iban('DE', _rand(r, string.digits, 17))}", {})  # one character short

    # Non-ASCII digits never reach a checksum: full-width, Arabic-Indic and Devanagari look-alikes.
    ssn = f"{r.randint(1, 665):03d}-{r.randint(1, 99):02d}-{r.randint(1, 9999):04d}"
    for zero in (0xFF10, 0x0660, 0x0966):
        shift = str.maketrans({str(d): chr(zero + d) for d in range(10)})
        add(f"card {visa.translate(shift)} exp 12/27", {})
        add(f"card {_spaced4(visa).translate(shift)}", {})
        add(f"SSN: {ssn.translate(shift)}", {})
        add("call +44 20 7946 0958".translate(shift), {})

    # Random blobs.
    add("blob " + base64.b64encode(r.randbytes(768)).decode(), {})
    add("blob " + base64.urlsafe_b64encode(r.randbytes(768)).decode(), {})
    add("digest " + r.randbytes(32).hex() + " " + r.randbytes(20).hex(), {})
    return cases


def corpus_cases() -> list[Case]:
    cases: list[Case] = []
    for name in ("positives", "negatives"):
        for line in (CORPUS / f"{name}.jsonl").read_text(encoding="utf-8").splitlines():
            if line.strip():
                case = json.loads(line)
                cases.append((case["text"], case["expect"], name))
    return cases


def test_corpus_exact_with_table(capsys: pytest.CaptureFixture[str]) -> None:
    cases = corpus_cases() + generated_cases()
    stats = {c: {"pos": 0, "hit": 0, "miss": 0, "fp": 0} for c in CATEGORIES}
    failures = []
    for i, (text, expect, source) in enumerate(cases):
        got = detect(text)
        for c in CATEGORIES:
            if c in expect:
                stats[c]["pos"] += 1
                stats[c]["hit" if got.get(c) == expect[c] else "miss"] += 1
            elif c in got:
                stats[c]["fp"] += 1
        if got != expect:
            # Case number, source and labels only: the text may be a generated secret.
            failures.append(f"case {i} ({source}): expected {expect}, got {got}")
    negatives = sum(1 for _, e, _ in cases if not e)
    lines = [
        f"\ndetect corpus: {len(cases)} cases, {negatives} with nothing to find",
        f"{'category':<13} {'positives':>9} {'found':>6} {'missed':>6} {'false+':>6}",
    ]
    for c, s in stats.items():
        lines.append(f"{c:<13} {s['pos']:>9} {s['hit']:>6} {s['miss']:>6} {s['fp']:>6}")
    with capsys.disabled():
        sys.stdout.write("\n".join(lines) + "\n")
    assert not failures, "\n".join(failures)
    assert all(s["pos"] for s in stats.values())


def test_results_hold_labels_only() -> None:
    for text, _, _ in corpus_cases() + generated_cases():
        got = detect(text)
        assert set(got) <= set(CATEGORIES)
        assert set(got.values()) <= {HIGH, LOW}
        assert list(got) == [c for c in CATEGORIES if c in got]


def test_categories_restrict_the_work() -> None:
    r = random.Random(1)
    card = _luhn_complete(r, "4", 16)
    text = f"card {card}, mail a@example.com, salary and mortgage"
    assert detect(text) == {"payment_card": HIGH, "email": HIGH, "finance": LOW}
    assert detect(text, ("credential", "payment_card", "gov_id")) == {"payment_card": HIGH}
    assert detect(text, ("credential",)) == {}
    assert detect(text, ()) == {}
    assert detect(text, ["email"]) == {"email": HIGH}


def test_iban_is_in_the_read_time_check() -> None:
    assert IBAN_CATEGORY == "payment_card"
    read_time = ("credential", "payment_card", "gov_id")
    iban = _iban("DE", "".join(random.Random(2).choice(string.digits) for _ in range(18)))
    for text in (f"IBAN {iban}", f"pay to {_spaced4(iban)} thanks"):
        assert detect(text, read_time) == {"payment_card": HIGH}
        assert detect(text, ("finance",)) == {}
    # Topic words stay finance (low), next to an IBAN too.
    assert detect(f"salary goes to IBAN {iban}") == {"payment_card": HIGH, "finance": LOW}


def test_phone_high_wins_over_low() -> None:
    assert detect("call (555) 123-4567 or +44 20 7946 0958", ("phone",)) == {"phone": HIGH}
    assert detect("call (555) 123-4567", ("phone",)) == {"phone": LOW}


def test_max_chars() -> None:
    text = "x" * 100 + " a@example.com"
    assert detect(text) == {"email": HIGH}
    assert detect(text, max_chars=100) == {}
    assert detect(text, max_chars=0) == {}
    assert detect("") == {}


def test_bad_arguments() -> None:
    with pytest.raises(ValueError):
        detect("x", ("credentials",))
    with pytest.raises(ValueError):
        detect("x", "email")  # a bare string is a collection of letters
    with pytest.raises(ValueError):
        detect("x", max_chars=-1)
    with pytest.raises(TypeError):
        detect(b"x")  # type: ignore[arg-type]


def test_checksums() -> None:
    assert luhn_ok("79927398713") and not luhn_ok("79927398710")
    assert verhoeff_ok("2363") and not verhoeff_ok("2364")
    assert iban_ok("GB82WEST12345698765432") and not iban_ok("GB82WEST12345698765433")
    assert not iban_ok("XX82WEST12345698765432")


def test_never_logs(caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level(logging.DEBUG)
    for text, _, _ in generated_cases():
        detect(text)
    assert caplog.records == []
    assert "logging" not in Path(_detect.__file__).read_text(encoding="utf-8")


@cache
def _adversarial() -> dict[str, str]:
    r = random.Random(3)
    mb = 1_000_000
    return {
        "digits": "1" * mb,
        "spaced digit groups": "1234 " * (mb // 5),
        "dashed digits": "1-" * (mb // 2),
        "a@a@": "a@" * (mb // 2),
        "dotted locals": ("a." * 30 + "a@") * (mb // 62),
        "long domains": ("x@" + "a" * 62 + ".") * (mb // 65),
        "BEGIN repeated": "-----BEGIN " * (mb // 11),
        "BEGIN PRIVATE KEY repeated": "-----BEGIN PRIVATE KEY-----\n" * (mb // 28),
        "base64": base64.b64encode(r.randbytes(mb * 3 // 4)).decode(),
        "base64url": base64.urlsafe_b64encode(r.randbytes(mb * 3 // 4)).decode(),
        "eyJ repeated": "eyJ" * (mb // 3),
        "JWT-like runs": (" eyJ" + "a" * 990 + ".") * (mb // 995),
        "scheme repeated": "a://b:" * (mb // 6),
        "userinfo without host": ("s://" + "u" * 250 + ":" + "p" * 250 + "@ ") * (mb // 507),
        "slack-like": ("xoxb-" + "1-" * 50) * (mb // 105),
        "token prefixes": "ghp_" * (mb // 4),
        "plus ones": "+1 " * (mb // 3),
        "parens": "(1) " * (mb // 4),
        "upper alnum": base64.b32encode(r.randbytes(mb * 5 // 8)).decode(),
        "upper pairs": "AB 12 " * (mb // 6),
        "topic words": "bank " * (mb // 5),
        "connection strings": "Server=a;Password=;" * (mb // 19),
        "password keys": " password=x;" * (mb // 12),
        "aws key names": "aws_secret_access_key=" * (mb // 22),
    }


@pytest.mark.parametrize("name", sorted(_adversarial()))
def test_adversarial_inputs_stay_linear(name: str) -> None:
    text = _adversarial()[name]
    started = time.perf_counter()
    detect(text)
    elapsed = time.perf_counter() - started
    # Linear work is well under a second per MB here; anything super-linear takes minutes.
    assert elapsed < 4.0, f"{name}: {elapsed:.2f} s for {len(text)} characters"


def _timed(fn: Callable[[], object], reps: int) -> float:
    best = float("inf")
    for _ in range(3):
        started = time.perf_counter()
        for _ in range(reps):
            fn()
        best = min(best, (time.perf_counter() - started) / reps)
    return best


def test_typical_memory_speed() -> None:
    """A loose regression guard; bench/bench_detect.py reports the real numbers."""
    text = (Path(__file__).resolve().parent / "detect_corpus" / "negatives.jsonl").read_text(encoding="utf-8")
    text = (text * (100_000 // len(text) + 1))[:100_000]
    assert _timed(lambda: detect(text), 5) < 0.1


# ---- windows (detect_windows: write-time labels on the sender thread) -------------------------------------

SEPARATORS = (" ", "\n", ", ", "; ", " Ref: ", "-", "", ":", "@", " +", " order #", "\t", "://")


def test_windows_say_what_one_call_says_for_mixed_cases() -> None:
    """Random runs of corpus cases with random joins, in windows of 1 to 300 characters (so every kind of
    value and context crosses window edges): the same categories and confidences as one call."""
    cases = [t for t, _, _ in corpus_cases() + generated_cases()]
    r = random.Random(11)
    for _ in range(600):
        text = "".join(r.choice(cases) + r.choice(SEPARATORS) for _ in range(r.randint(1, 6)))
        for window in (r.randint(1, 40), r.randint(41, 300)):
            assert _detect.detect_windows(text, window=window) == detect(text), (window, text[:300])


@pytest.mark.parametrize("window", [64, 257])
def test_windows_match_one_call_with_each_case_at_every_edge_offset(window: int) -> None:
    for text, _, _ in corpus_cases() + generated_cases():
        for shift in range(0, len(text) + 2, max(1, len(text) // 9)):
            body = "x " * ((window * 2 - shift) // 2) + text + " tail"
            assert _detect.detect_windows(body, window=window) == detect(body), (shift, text[:120])


def test_windows_are_paced_and_find_values_longer_than_a_window() -> None:
    calls: list[int] = []
    header = _b64url({"alg": "HS256", "typ": "JWT"})
    jwt = header + "." + "a" * 7_990 + "." + "b" * 900  # longer than a window: matched on the whole text
    text = "x " * 5_000 + jwt + " " + "y " * 5_000
    assert _detect.detect_windows(text, pace=lambda: calls.append(1)) == detect(text) == {"credential": HIGH}
    assert len(calls) == -(-len(text) // _detect.WINDOW)  # one pace() per window
    assert _detect.detect_windows(text, ["credential"], pace=lambda: calls.append(1)) == {"credential": HIGH}
    assert len(calls) == -(-len(text) // _detect.WINDOW) + 2  # all it was asked for, by the second window
    with pytest.raises(ValueError):
        _detect.detect_windows("x" * 10, window=0)


@pytest.mark.parametrize("name", ["digits", "base64", "upper pairs", "topic words", "dotted locals"])
def test_each_window_costs_a_window_not_the_text(name: str) -> None:
    """The point of windows: the work between two pace() calls is bounded by the window, not by the text
    (a window that touched the whole text would cost about as much as one call over it)."""
    text = _adversarial()[name]
    gaps: list[float] = []
    last = [time.thread_time()]

    def pace() -> None:
        now = time.thread_time()
        gaps.append(now - last[0])
        last[0] = now

    started = time.thread_time()
    detect(text)
    one_call = time.thread_time() - started
    _detect.detect_windows(text, pace=pace)
    gaps.sort()
    assert len(gaps) > 100 and gaps[len(gaps) // 2] < one_call / 20, (name, gaps[len(gaps) // 2], one_call)


@pytest.mark.parametrize(
    "text",
    [
        # Found by search against a version whose number scan restarted at each window's start (no
        # resume): a window then judged the tail of a number the previous one had judged whole.
        "+1 415 555 0123  SSN 555-123-4567078-05-1120078-05-1120 078-05-1120",
        "123 45 6789card SSN SSN card   9 020 7946 0958",
        "SSN 41114539 1488 0343 6467 4539 1488 0343 6467Ref: ",
        "4539 1488 0343 6467(415) 555-0123 123 45 6789",
    ],
)
def test_the_number_scan_resumes_where_the_last_window_stopped(text: str) -> None:
    for window in range(1, 31):
        assert _detect.detect_windows(text, window=window) == detect(text), window


NEAR_MISSES = [
    "AKIA" + "Q" * 15 + "2" + "QQQQ",  # too long for an AWS key id: cut after 20 characters it is one
    "icon@2x.png",  # a file name: cut after ".pn" it reads as an address
    "ghp_" + "a" * 40,  # too long for a GitHub token
    "4539 1488 0343 64671",  # a card number glued to a longer digit run
]


@pytest.mark.parametrize("value", NEAR_MISSES)
def test_a_value_cut_at_a_windows_reach_is_not_judged_there(value: str) -> None:
    """A window reads at most _REACH past its end; a value starting after the window's end, cut there,
    must be left to the window it starts in (where it is whole)."""
    window = 64
    for cut in range(1, len(value)):
        start = window + _detect._REACH - cut
        # "@ " in the first window: its email scan runs (it skips a window without an "@").
        text = "@ " + "x " * (start // 2 - 1) + " " * (start % 2) + value + " end"
        assert _detect.detect_windows(text, window=window) == detect(text) == {}, cut
