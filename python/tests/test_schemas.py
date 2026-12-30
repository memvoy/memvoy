"""Schema checks for every schemas/v<N> (issue #1; v2: DECISIONS 2026-12-16).

- every schema is valid JSON Schema 2020-12 and every $ref resolves;
- every object node is closed (allowlist) unless marked open or mixin;
- every example under testdata/schemas/<schema>/valid-*.json validates in
  every version, and every invalid-*.json is rejected; testdata/schemas-v2
  holds the examples only v2 accepts or rejects, checked against v2.
"""

from __future__ import annotations

import json
import pathlib

import ledgerschemas
import pytest
from jsonschema import Draft202012Validator
from referencing import Registry, Resource

ROOT = pathlib.Path(__file__).resolve().parents[2]
ALL_SCHEMAS = ROOT / "schemas"
VERSIONS = ledgerschemas.VERSIONS
SCHEMAS = ALL_SCHEMAS / "v1"  # the lint unit tests' base; schema files come from every version
EXAMPLES = ROOT / "testdata" / "schemas"
EXAMPLES_V2 = ROOT / "testdata" / "schemas-v2"
# (examples root, versions it must hold in): shared examples hold in every version.
EXAMPLE_SETS = [(EXAMPLES, VERSIONS), (EXAMPLES_V2, [2])]
CANARY = "CANARY-7f3a"


def _load(path: pathlib.Path):
    return json.loads(path.read_text(encoding="utf-8"))


SCHEMA_FILES = sorted(ALL_SCHEMAS.glob("v[0-9]*/**/*.json"))
REGISTRY = Registry().with_resources((s["$id"], Resource.from_contents(s)) for s in map(_load, SCHEMA_FILES))


def _validator(rel: str, version: int = 1) -> Draft202012Validator:
    schema = _load(ALL_SCHEMAS / f"v{version}" / f"{rel}.json")
    return Draft202012Validator(schema, registry=REGISTRY, format_checker=None)


def _rel(path: pathlib.Path) -> str:
    """v<N>/<path under the version> without .json."""
    return path.relative_to(ALL_SCHEMAS).with_suffix("").as_posix()


def test_schema_versions():
    assert VERSIONS == [1, 2]


@pytest.mark.parametrize("path", SCHEMA_FILES, ids=_rel)
def test_schema_is_valid_2020_12(path):
    schema = _load(path)
    assert schema["$schema"] == "https://json-schema.org/draft/2020-12/schema"
    assert schema["$id"].endswith("/schemas/" + path.relative_to(ALL_SCHEMAS).as_posix())
    Draft202012Validator.check_schema(schema)


def _object_nodes(node, where="#"):
    if isinstance(node, dict):
        t = node.get("type")
        if t == "object" or (isinstance(t, list) and "object" in t):
            yield where, node
        for k, v in node.items():
            yield from _object_nodes(v, f"{where}/{k}")
    elif isinstance(node, list):
        for i, v in enumerate(node):
            yield from _object_nodes(v, f"{where}/{i}")


EXEMPT = ("x-memvoy-open", "x-memvoy-mixin")


# Map values that are strings must be one of these id formats (or an enum/const).
ID_DEFS = frozenset({"ulid", "uuid", "sha256_hex", "keyed_hash", "fingerprint", "key_name"})
# native {v, h} is the wire's one sanctioned carrier of a plaintext native id (design 5.2): the
# sequencer moves it to native_id and ledgers a ULID, and no ledger schema admits it.
CARRIER_DEFS = frozenset({"native"})


def _resolve(ref: str, here: pathlib.Path) -> tuple[pathlib.Path, dict]:
    file, _, frag = ref.partition("#")
    path = (here.parent / file).resolve() if file else here
    doc = _load(path)
    for part in frag.strip("/").split("/") if frag else []:
        doc = doc[part]
    return path, doc


def _def_name(ref: str, here: pathlib.Path) -> str | None:
    """The defs.json definition a $ref names, or None if it points anywhere else."""
    file, _, frag = ref.partition("#")
    path = (here.parent / file).resolve() if file else here
    if path.name != "defs.json" or path.parent.parent != ALL_SCHEMAS or not frag.startswith("/$defs/"):
        return None
    name = frag.removeprefix("/$defs/")
    return name if "/" not in name else None


def _keys_constrained(names, here: pathlib.Path) -> bool:
    """propertyNames must be an enum, a const, or $ref key_name; nothing else."""
    if not isinstance(names, dict):
        return False
    if "$ref" in names:
        return _def_name(names["$ref"], here) == "key_name"
    return "enum" in names or "const" in names


def _allows_free_text(schema, here: pathlib.Path) -> bool:
    """True unless every string admitted, at any depth, is an enum/const value or an allowlisted id."""
    if schema is False:
        return False
    if schema is True or not isinstance(schema, dict):
        return True
    if "$ref" in schema:
        if _def_name(schema["$ref"], here) in ID_DEFS | CARRIER_DEFS:
            return False
        return _allows_free_text(*reversed(_resolve(schema["$ref"], here)))
    if "const" in schema or "enum" in schema:
        return False
    branches = schema.get("anyOf", []) + schema.get("oneOf", [])
    t = schema.get("type")
    if t is None:
        return not branches or any(_allows_free_text(b, here) for b in branches)
    types = [t] if isinstance(t, str) else t
    # A raw "pattern" is never enough: a pattern loose enough to admit text would pass.
    if "string" in types:
        return True
    if "array" in types and _array_allows_free_text(schema, here):
        return True
    return "object" in types and _object_allows_free_text(schema, here)


def _array_allows_free_text(schema: dict, here: pathlib.Path) -> bool:
    children = [*schema.get("prefixItems", []), schema.get("items", True)]
    if "contains" in schema:
        children.append(schema["contains"])
    return any(_allows_free_text(c, here) for c in children)


def _object_allows_free_text(schema: dict, here: pathlib.Path) -> bool:
    if schema.get("patternProperties") or any(
        _allows_free_text(v, here) for v in schema.get("properties", {}).values()
    ):
        return True
    # Only additionalProperties: false closes an object inside a map value. unevaluatedProperties:
    # false also admits properties declared in allOf/anyOf/oneOf/$ref/if branches, which this lint
    # does not walk, so it never counts as closed here (top-level events still use it with the
    # common mixin; there it only closes the object, and the free-text rule does not apply).
    if schema.get("additionalProperties", True) is False:
        return False
    return not _map_is_closed(schema, here)


def _map_is_closed(node: dict, here: pathlib.Path) -> bool:
    ap = node.get("additionalProperties")
    return (
        isinstance(ap, dict)
        and _keys_constrained(node.get("propertyNames"), here)
        and not _allows_free_text(ap, here)
    )


@pytest.mark.parametrize("path", SCHEMA_FILES, ids=_rel)
def test_objects_are_closed(path):
    """No-text rule (design 5.2): every object is an allowlist, so a stray field cannot carry text.

    Allowed: additionalProperties or unevaluatedProperties false; a map whose propertyNames is an
    enum, a const or $ref key_name, and whose values admit no string except an enum/const value or
    an allowlisted id def (ID_DEFS); or an explicit x-memvoy-open / mixin marker.
    """
    for where, node in _object_nodes(_load(path)):
        if any(node.get(k) for k in EXEMPT):
            continue
        if node.get("additionalProperties") is False or node.get("unevaluatedProperties") is False:
            continue
        if _map_is_closed(node, path):
            continue
        pytest.fail(f"{_rel(path)} {where}: object is not closed")


_LABEL = {"$ref": "../defs.json#/$defs/label"}
_ULID = {"$ref": "../defs.json#/$defs/ulid"}
_KEY = {"$ref": "../defs.json#/$defs/key_name"}


@pytest.mark.parametrize(
    "node",
    [
        # The three shapes from the review of #19: each must fail.
        {
            "type": "object",
            "propertyNames": {"type": "string"},
            "additionalProperties": {"type": "string", "pattern": ".*"},
        },
        {"type": "object", "propertyNames": {"maxLength": 10000}, "additionalProperties": _LABEL},
        {"type": "object", "propertyNames": {}, "additionalProperties": _ULID},
        # Constrained keys do not rescue free values, and vice versa.
        {"type": "object", "propertyNames": _KEY, "additionalProperties": _LABEL},
        {
            "type": "object",
            "propertyNames": _KEY,
            "additionalProperties": {"type": "string", "pattern": "^[A-Z]{26}$"},
        },
        {
            "type": "object",
            "propertyNames": _KEY,
            "additionalProperties": {"anyOf": [_ULID, {"type": "string"}]},
        },
        {"type": "object", "propertyNames": {"pattern": "^[a-z]+$"}, "additionalProperties": _ULID},
        {
            "type": "object",
            "propertyNames": {"$ref": "../defs.json#/$defs/label"},
            "additionalProperties": _ULID,
        },
        {"type": "object", "additionalProperties": _ULID},
        {"type": "object", "propertyNames": _KEY},
        # Strings nested inside map values (review of #19, second round).
        {
            "type": "object",
            "propertyNames": _KEY,
            "additionalProperties": {"type": "array", "items": {"type": "string", "maxLength": 5000}},
        },
        {"type": "object", "propertyNames": _KEY, "additionalProperties": {"type": "array", "items": _LABEL}},
        {
            "type": "object",
            "propertyNames": _KEY,
            "additionalProperties": {
                "type": "object",
                "properties": {"t": {"type": "string"}},
                "additionalProperties": False,
            },
        },
        {"type": "object", "propertyNames": _KEY, "additionalProperties": {"type": "array"}},
        {
            "type": "object",
            "propertyNames": _KEY,
            "additionalProperties": {"type": "array", "prefixItems": [_ULID, _LABEL], "items": False},
        },
        {
            "type": "object",
            "propertyNames": _KEY,
            "additionalProperties": {"type": "array", "items": _ULID, "contains": _LABEL},
        },
        {"type": "object", "propertyNames": _KEY, "additionalProperties": {"type": "object"}},
        {
            "type": "object",
            "propertyNames": _KEY,
            "additionalProperties": {
                "type": "object",
                "patternProperties": {"^a": _ULID},
                "additionalProperties": False,
            },
        },
        {
            "type": "object",
            "propertyNames": _KEY,
            "additionalProperties": {
                "type": "object",
                "propertyNames": _KEY,
                "additionalProperties": {"type": "array", "items": _LABEL},
            },
        },
        # unevaluatedProperties: false with a branch that declares a free string (review of #19).
        {
            "type": "object",
            "propertyNames": _KEY,
            "additionalProperties": {
                "type": "object",
                "allOf": [{"properties": {"t": {"type": "string"}}}],
                "unevaluatedProperties": False,
            },
        },
        {
            "type": "object",
            "propertyNames": _KEY,
            "additionalProperties": {
                "type": "object",
                "$ref": "../defs.json#/$defs/common",
                "unevaluatedProperties": False,
            },
        },
        {
            "type": "object",
            "propertyNames": _KEY,
            "additionalProperties": {
                "type": "object",
                "properties": {"id": _ULID},
                "oneOf": [{"properties": {"t": _LABEL}}],
                "unevaluatedProperties": False,
            },
        },
    ],
    ids=lambda n: json.dumps(n, sort_keys=True)[:80],
)
def test_lint_rejects_open_maps(node):
    assert not _map_is_closed(node, SCHEMAS / "ledger" / "x.json")


@pytest.mark.parametrize(
    "node",
    [
        {"type": "object", "propertyNames": _KEY, "additionalProperties": _ULID},
        {
            "type": "object",
            "propertyNames": {"enum": ["a", "b"]},
            "additionalProperties": {"$ref": "../defs.json#/$defs/bounded_number"},
        },
        {"type": "object", "propertyNames": {"const": "a"}, "additionalProperties": {"enum": ["x", "y"]}},
        {
            "type": "object",
            "propertyNames": _KEY,
            "additionalProperties": {"$ref": "../defs.json#/$defs/native"},
        },
        {
            "type": "object",
            "propertyNames": _KEY,
            "additionalProperties": {"anyOf": [_ULID, {"type": "null"}]},
        },
    ],
    ids=lambda n: json.dumps(n, sort_keys=True)[:80],
)
def test_lint_accepts_closed_maps(node):
    assert _map_is_closed(node, SCHEMAS / "ledger" / "x.json")


def test_open_markers_only_on_batch_envelope():
    opened = [
        (_rel(p), w) for p in SCHEMA_FILES for w, n in _object_nodes(_load(p)) if n.get("x-memvoy-open")
    ]
    markers = ("#", "#/properties/producer", "#/properties/batch")
    want = [(f"v{v}/batch", w) for v in VERSIONS for w in markers]
    assert opened == want


def _examples(root: pathlib.Path) -> list[pathlib.Path]:
    return sorted(p for p in root.rglob("*.json") if p.parent != root)


EXAMPLE_CASES = [(root, v, p) for root, versions in EXAMPLE_SETS for v in versions for p in _examples(root)]


def _example_id(path: pathlib.Path) -> str:
    return path.relative_to(ROOT / "testdata").as_posix()


def _case_id(case) -> str:
    root, v, path = case
    return f"v{v}:{_example_id(path)}"


def _schema_of(root: pathlib.Path, path: pathlib.Path) -> str:
    return path.parent.relative_to(root).as_posix()


@pytest.mark.parametrize("version", VERSIONS)
def test_every_schema_has_a_valid_example(version):
    roots = [root for root, versions in EXAMPLE_SETS if version in versions]
    covered = {_schema_of(root, p) for root in roots for p in root.rglob("valid-*.json")}
    vdir = ALL_SCHEMAS / f"v{version}"
    have = {p.relative_to(vdir).with_suffix("").as_posix() for p in vdir.rglob("*.json")}
    missing = have - covered - {"defs"}
    assert not missing


@pytest.mark.parametrize("case", EXAMPLE_CASES, ids=_case_id)
def test_example(case):
    root, version, path = case
    v = _validator(_schema_of(root, path), version)
    errors = list(v.iter_errors(_load(path)))
    if path.name.startswith("valid-"):
        assert not errors, [e.message for e in errors]
    else:
        assert path.name.startswith("invalid-")
        want = _load(root / "invalid-expected.json")[path.relative_to(root).as_posix()]
        got = {(e.json_path, e.validator) for e in _flatten(errors)}
        assert (want["json_path"], want["validator"]) in got, sorted(got)


V2_VALID = [p for p in _examples(EXAMPLES_V2) if p.name.startswith("valid-")]


@pytest.mark.parametrize("path", V2_VALID, ids=_example_id)
def test_v2_examples_are_v2_only(path):
    """A valid v2-only example shows a v2 change: v1 rejects it (else it belongs in testdata/schemas)."""
    assert not _validator(_schema_of(EXAMPLES_V2, path), 1).is_valid(_load(path))


def _flatten(errors):
    for e in errors:
        yield e
        yield from _flatten(e.context or [])


@pytest.mark.parametrize("root", [EXAMPLES, EXAMPLES_V2], ids=lambda r: r.name)
def test_expected_errors_match_fixtures(root):
    invalid = {p.relative_to(root).as_posix() for p in _examples(root) if p.name.startswith("invalid-")}
    assert set(_load(root / "invalid-expected.json")) == invalid


def test_rejection_messages_never_echo_canary_values():
    """Validation errors may be logged by the collector; they must not be how text leaks.

    jsonschema puts the offending instance into .message, so the collector must log only
    error paths and keywords. This test pins the safe fields the collector will use.
    """
    for root, version, path in EXAMPLE_CASES:
        if not path.name.startswith("invalid-"):
            continue
        v = _validator(_schema_of(root, path), version)
        for e in _flatten(v.iter_errors(_load(path))):
            safe = f"{e.json_path} {e.validator}"
            assert CANARY not in safe


def test_batch_event_limit():
    batch = _load(EXAMPLES / "batch" / "valid-heartbeat.json")
    event = _load(EXAMPLES / "events" / "run.start" / "valid-5.4-example.json")
    v = _validator("batch")
    batch["events"] = [event] * 500
    assert v.is_valid(batch)
    batch["events"] = [event] * 501
    assert not v.is_valid(batch)


def test_schema_version_only_on_batch():
    """Events never carry schema_version; the batch declares it once (design 5.14 rule 1)."""
    event = _load(EXAMPLES / "events" / "run.start" / "valid-5.4-example.json")
    event["schema_version"] = 1
    assert not _validator("events/run.start").is_valid(event)


SERVER_KINDS = ["producer.batch", "producer.close", "ledger.redact", "ledger.key_rotate", "ledger.restore"]
SERVER_KINDS += ["ledger.archive"]
SERVER_KINDS += ["finding.raise", "finding.retract", "finding.resolve"]
SERVER_KINDS += ["redact.residual"]  # PP7: a redacted mixed read or write, minus the erased person (ask 725319c6 B)
COMMAND_STATES = ("create", "approve", "sign", "step", "done", "fail", "cancel", "expire")
SERVER_KINDS += [f"command.{k}" for k in COMMAND_STATES]  # the internal redact command only (PC-08)
SERVER_KINDS += [f"plan.{k}" for k in ("create", "approve", "verify", "receipt", "cancel", "expire")]
SERVER_KINDS += ["audit"]  # every audit.* kind, written only by the server producer


@pytest.mark.parametrize("version", VERSIONS)
@pytest.mark.parametrize("kind", ledgerschemas.WIRE_KINDS)
def test_ledger_schemas_are_derived_from_wire(kind, version):
    """schemas/v<N>/ledger/<wire kind>.json must equal the derivation (run ledgerschemas.py --write)."""
    committed = (ALL_SCHEMAS / f"v{version}" / "ledger" / f"{kind}.json").read_text(encoding="utf-8")
    fix = "run: python -I python/tests/ledgerschemas.py --write"
    assert committed == ledgerschemas.render(kind, version), fix


@pytest.mark.parametrize("version", VERSIONS)
def test_every_ledgered_kind_has_a_schema(version):
    have = {p.stem for p in (ALL_SCHEMAS / f"v{version}" / "ledger").glob("*.json")}
    assert have == set(ledgerschemas.WIRE_KINDS) | set(SERVER_KINDS)


def test_v2_differs_from_v1_only_in_memory_read():
    """v2 is v1 plus memory.read paging (DECISIONS 2026-12-16) and the view grant's source-id-only
    hash_check target (DECISIONS 2026-12-23, ask 43cfe476); any other change needs its own decision."""
    v1, v2 = ALL_SCHEMAS / "v1", ALL_SCHEMAS / "v2"
    files = sorted({p.relative_to(d).as_posix() for d in (v1, v2) for p in d.rglob("*.json")})
    changed = []
    for rel in files:
        a, b = v1 / rel, v2 / rel
        if not (a.exists() and b.exists()):
            changed.append(rel)
            continue
        old = a.read_text(encoding="utf-8").replace("/schemas/v1/", "/schemas/v2/")
        old = old.replace("Memvoy v1 schemas", "Memvoy v2 schemas")
        if old != b.read_text(encoding="utf-8"):
            changed.append(rel)
    assert changed == ["events/memory.read.json", "ledger/memory.read.json", "view-grant.json"]


WRITE_PATH_KINDS = {"write.expect", "command.lease", "command.reject"}


@pytest.mark.parametrize("version", VERSIONS)
def test_no_write_path_is_left(version):
    """Memvoy never writes to customer memory (DECISIONS 2026-12-18, ask 5dde7e4f A): no executor producer,
    no write.expect, no executor-only command kinds, and the only command is the internal redact."""
    vdir = ALL_SCHEMAS / f"v{version}"
    kinds = {p.stem for d in ("events", "ledger") for p in (vdir / d).glob("*.json")}
    assert not kinds & WRITE_PATH_KINDS
    batch = _load(vdir / "batch.json")
    ledgered = _load(vdir / "ledger" / "producer.batch.json")
    for doc in (batch, ledgered):
        assert "executor" not in doc["properties"]["producer"]["properties"]["kind"]["enum"]
    assert not set(batch["$defs"]["wire_event"]["properties"]["kind"]["enum"]) & WRITE_PATH_KINDS
    command = _load(vdir / "command.json")
    assert command["properties"]["kind"] == {"const": "redact"}
    assert command["properties"]["steps"]["items"]["properties"]["op"] == {"const": "redact"}
    # Only an old audit record may still name an executor token (token_kind), never a new path.
    mentions = sorted(_rel(p) for p in vdir.rglob("*.json") if '"executor"' in p.read_text(encoding="utf-8"))
    assert mentions == [f"v{version}/events/audit", f"v{version}/ledger/audit"]


@pytest.mark.parametrize("version", VERSIONS)
def test_ledgered_audit_matches_wire(version):
    """ledger/audit.json is events/audit.json under its own $id and title (no native values to swap)."""
    vdir = ALL_SCHEMAS / f"v{version}"
    wire, led = _load(vdir / "events" / "audit.json"), _load(vdir / "ledger" / "audit.json")
    for doc in (wire, led):
        doc.pop("$id")
        doc.pop("title")
    assert wire == led
