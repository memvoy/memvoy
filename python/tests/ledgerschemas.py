"""Derive schemas/v<N>/ledger/<kind>.json for the wire kinds from schemas/v<N>/events/ (issue #15).

A ledgered wire event is the post-upcast event with every native {v,h} pair replaced by the ULID of
its native_id row, `kind` (and, for producer events, `seq` and `ts`) required, and server-assigned
ids added (`read_id`, `action_id`). Deriving keeps the two copies from drifting; the server-only
kinds (producer.*, ledger.*) are written by hand in schemas/v<N>/ledger/. Every version directory
is derived the same way.
specs/m02-ledger-formats.md §1, §3; design §8.4.

    python -I python/tests/ledgerschemas.py --write
"""

from __future__ import annotations

import copy
import json
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parents[2]
VERSIONS = sorted(int(p.name[1:]) for p in (ROOT / "schemas").glob("v[0-9]*"))


def schemas_dir(version: int) -> pathlib.Path:
    return ROOT / "schemas" / f"v{version}"


WIRE_KINDS = [
    "run.start",
    "run.end",
    "memory.write",
    "memory.read",
    "tool.action",
    "store.observed",
    "version.observed",
    "record.absent",
    "reconcile.done",
    "write.expect",
    "gap",
]
ASSIGNED_IDS = {"memory.read": "read_id", "tool.action": "action_id"}
REPLACE = {
    "../defs.json#/$defs/native": "../defs.json#/$defs/ulid",
    "../defs.json#/$defs/scope": "../defs.json#/$defs/ledger_scope",
    "../defs.json#/$defs/common": "../defs.json#/$defs/ledger_common",
}


def _swap(node):
    if isinstance(node, dict):
        return {k: (REPLACE.get(v, v) if k == "$ref" else _swap(v)) for k, v in node.items()}
    if isinstance(node, list):
        return [_swap(x) for x in node]
    return node


def derive(kind: str, version: int = 1) -> dict:
    wire = json.loads((schemas_dir(version) / "events" / f"{kind}.json").read_text(encoding="utf-8"))
    out = _swap(copy.deepcopy(wire))
    out["$id"] = f"https://github.com/memvoy/memvoy/schemas/v{version}/ledger/{kind}.json"
    out["title"] = f"{kind} as ledgered (derived from events/{kind}.json; native values are native_id ULIDs)"
    required = list(out["required"])
    extra = ["kind"] if kind == "gap" else ["kind", "seq", "ts"]
    if kind in ASSIGNED_IDS:
        field = ASSIGNED_IDS[kind]
        props = {}
        for k, v in out["properties"].items():
            props[k] = v
            if k == "kind":
                props[field] = {"$ref": "../defs.json#/$defs/ulid"}
        out["properties"] = props
        extra.append(field)
    out["required"] = [r for r in ["kind", "seq", "ts", ASSIGNED_IDS.get(kind, "")] if r in extra] + [
        r for r in required if r not in extra
    ]
    return out


def fmt(v, ind=0) -> str:
    one = json.dumps(v, ensure_ascii=False, separators=(", ", ": "))
    if len(one) + ind <= 108 or not isinstance(v, (dict, list)) or not v:
        return one
    pad = " " * (ind + 2)
    if isinstance(v, dict):
        body = ",\n".join(f"{pad}{json.dumps(k)}: {fmt(x, ind + 2)}" for k, x in v.items())
        return "{\n" + body + "\n" + " " * ind + "}"
    return "[\n" + ",\n".join(pad + fmt(x, ind + 2) for x in v) + "\n" + " " * ind + "]"


def render(kind: str, version: int = 1) -> str:
    return fmt(derive(kind, version)) + "\n"


if __name__ == "__main__":
    if sys.argv[1:] != ["--write"]:
        sys.exit("usage: ledgerschemas.py --write")
    for v in VERSIONS:
        (schemas_dir(v) / "ledger").mkdir(exist_ok=True)
        for k in WIRE_KINDS:
            (schemas_dir(v) / "ledger" / f"{k}.json").write_text(render(k, v), encoding="utf-8")
