"""Schema checks for schemas/v1 (issue #1).

- every schema is valid JSON Schema 2020-12 and every $ref resolves;
- every object node is closed (allowlist) unless marked open or mixin;
- every example under testdata/schemas/<schema>/valid-*.json validates,
  and every invalid-*.json is rejected.
"""

from __future__ import annotations

import json
import pathlib

import pytest
from jsonschema import Draft202012Validator
from referencing import Registry, Resource

ROOT = pathlib.Path(__file__).resolve().parents[2]
SCHEMAS = ROOT / "schemas" / "v1"
EXAMPLES = ROOT / "testdata" / "schemas"
CANARY = "CANARY-7f3a"


def _load(path: pathlib.Path):
    return json.loads(path.read_text(encoding="utf-8"))


SCHEMA_FILES = sorted(SCHEMAS.rglob("*.json"))
REGISTRY = Registry().with_resources((s["$id"], Resource.from_contents(s)) for s in map(_load, SCHEMA_FILES))


def _validator(rel: str) -> Draft202012Validator:
    schema = _load(SCHEMAS / f"{rel}.json")
    return Draft202012Validator(schema, registry=REGISTRY, format_checker=None)


def _rel(path: pathlib.Path) -> str:
    return path.relative_to(SCHEMAS).with_suffix("").as_posix()


@pytest.mark.parametrize("path", SCHEMA_FILES, ids=_rel)
def test_schema_is_valid_2020_12(path):
    schema = _load(path)
    assert schema["$schema"] == "https://json-schema.org/draft/2020-12/schema"
    assert schema["$id"].endswith("/schemas/v1/" + path.relative_to(SCHEMAS).as_posix())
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


CLOSERS = ("additionalProperties", "unevaluatedProperties", "x-memvoy-open", "x-memvoy-mixin", "allOf")


@pytest.mark.parametrize("path", SCHEMA_FILES, ids=_rel)
def test_objects_are_closed(path):
    """No-text rule (design 5.2): bodies are allowlists, so a stray field cannot carry text."""
    for where, node in _object_nodes(_load(path)):
        assert any(k in node for k in CLOSERS), f"{_rel(path)} {where}: object is not closed"
        if node.get("additionalProperties") is True or node.get("unevaluatedProperties") is True:
            pytest.fail(f"{_rel(path)} {where}: explicitly open object without x-memvoy-open")


def test_open_markers_only_on_batch_envelope():
    opened = [
        (_rel(p), w) for p in SCHEMA_FILES for w, n in _object_nodes(_load(p)) if n.get("x-memvoy-open")
    ]
    assert opened == [("batch", "#"), ("batch", "#/properties/producer"), ("batch", "#/properties/batch")]


EXAMPLE_FILES = sorted(EXAMPLES.rglob("*.json"))


def _example_id(path: pathlib.Path) -> str:
    return path.relative_to(EXAMPLES).as_posix()


def test_every_schema_has_a_valid_example():
    covered = {p.parent.relative_to(EXAMPLES).as_posix() for p in EXAMPLES.rglob("valid-*.json")}
    missing = {_rel(p) for p in SCHEMA_FILES} - covered - {"defs"}
    assert not missing


@pytest.mark.parametrize("path", EXAMPLE_FILES, ids=_example_id)
def test_example(path):
    rel = path.parent.relative_to(EXAMPLES).as_posix()
    v = _validator(rel)
    errors = list(v.iter_errors(_load(path)))
    if path.name.startswith("valid-"):
        assert not errors, [e.message for e in errors]
    else:
        assert path.name.startswith("invalid-")
        assert errors, f"{_example_id(path)} should be rejected"


def test_rejection_messages_never_echo_canary_values():
    """Validation errors may be logged by the collector; they must not be how text leaks.

    jsonschema puts the offending instance into .message, so the collector must log only
    error paths and keywords. This test pins the safe fields the collector will use.
    """
    v = _validator("batch")
    for path in EXAMPLES.joinpath("batch").glob("invalid-*.json"):
        for e in v.iter_errors(_load(path)):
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
