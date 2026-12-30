"""store.ref natural key and MEMVOY_STORE_REF override (design 5.5, DECISIONS 2026-12-15) against the
golden vectors in testdata/vectors/store_ref (issue #28)."""

from __future__ import annotations

import json
import logging
import random
import types
from pathlib import Path

import pytest

import memvoy
from memvoy import _config, _keys, _storeref
from memvoy._errors import InvalidHashKeyError, InvalidStoreRefError

VECTORS = json.loads(
    (Path(__file__).resolve().parents[2] / "testdata/vectors/store_ref/vectors.json").read_text("utf-8")
)
HASHER = _keys.Hasher(_keys.parse_hash_key(VECTORS["hmac_key"]))


def _override(case):
    return _storeref.parse_override(case["override"]) if "override" in case else None


@pytest.mark.parametrize("case", VECTORS["cases"], ids=lambda c: c["name"])
def test_store_ref_matches_vector(case):
    assert _storeref.store_ref(case["provider"], case["config"], HASHER, _override(case)) == case["ref"]
    assert (
        memvoy.store_ref(
            case["provider"], case["config"], hmac_key=VECTORS["hmac_key"], override=case.get("override")
        )
        == case["ref"]
    )
    if "override" not in case:
        prov = case["ref"].split(":", 1)[0]
        assert _storeref.endpoint(prov, case["config"]) == case["endpoint"]


@pytest.mark.parametrize("case", VECTORS["cases"], ids=lambda c: c["name"])
def test_config_objects_work_like_dicts(case):
    """Mem0 passes pydantic config objects; attributes and dict keys give the same ref."""
    obj = types.SimpleNamespace(**case["config"])
    assert _storeref.store_ref(case["provider"], obj, HASHER, _override(case)) == case["ref"]


@pytest.mark.parametrize("bad", VECTORS["invalid_overrides"])
def test_invalid_overrides_rejected(bad):
    assert _storeref.parse_override(bad) is None
    with pytest.raises(InvalidStoreRefError):
        memvoy.store_ref("pgvector", {}, hmac_key=VECTORS["hmac_key"], override=bad)


def test_refs_are_schema_safe_and_carry_no_plain_host_or_password():
    for case in VECTORS["cases"]:
        ref = case["ref"]
        assert _storeref.REF_TOKEN.fullmatch(ref) and _storeref.REF_SHAPE.fullmatch(ref)
        assert "CANARY" not in ref and "example" not in ref.lower()


def test_endpoint_parsing_never_echoes_the_input(caplog):
    """CANARY in password (and other) positions appears in no ref, exception or log line."""
    _storeref._warned = False
    caplog.set_level(logging.DEBUG)
    for case in VECTORS["cases"]:
        if "override" not in case:
            memvoy.store_ref(case["provider"], case["config"], hmac_key=VECTORS["hmac_key"])
    for bad in VECTORS["invalid_overrides"]:
        with pytest.raises(InvalidStoreRefError) as exc:
            memvoy.store_ref("pgvector", {}, hmac_key=VECTORS["hmac_key"], override=bad + "CANARY")
        assert "CANARY" not in str(exc.value) and "CANARY" not in repr(exc.value.args)
    with pytest.raises(InvalidHashKeyError) as exc:
        memvoy.store_ref("pgvector", {}, hmac_key="mvk1.CANARY")
    assert "CANARY" not in str(exc.value)
    assert "CANARY" not in caplog.text
    unparsed = [r for r in caplog.records if "store address" in r.getMessage()]
    assert len(unparsed) == 1  # warn once per process, fixed message


class _Exploding:
    collection_name = "memories"

    @property
    def connection_string(self):
        raise RuntimeError("CANARY")


@pytest.mark.parametrize(
    "provider,config",
    [
        ("pgvector", _Exploding()),
        ("pgvector", {"host": "db", "port": 10**5000}),
        ("pgvector", {"host": "db", "port": "9" * 10000}),
        ("pgvector", {"connection_string": "host=\ud800"}),
        ("pgvector", {"host": "db\ud800"}),
        ("pgvector", {"connection_string": "postgresql://[::1"}),
        ("pgvector", {"connection_string": "postgresql://h/%"}),
        ("pgvector", {"connection_string": b"host=db"}),
        ("qdrant", {"url": "http://h:-1"}),
        ("qdrant", {"path": "/tmp/\ud800"}),
        ("qdrant", {"host": ["a"]}),
        (None, None),
        ("pgvector", 42),
    ],
)
def test_odd_inputs_never_raise(provider, config):
    ref = _storeref.store_ref(provider, config, HASHER)
    assert _storeref.REF_SHAPE.fullmatch(ref)


def test_fuzzed_connection_strings_never_raise():
    rnd = random.Random(28)
    alphabet = "postgresql:/@?#[]%=' \\,.:0123456789abcXYZ\u00e9"
    for _ in range(3000):
        text = "".join(rnd.choice(alphabet) for _ in range(rnd.randint(0, 40)))
        for cfg in ({"connection_string": text}, {"connection_string": "postgresql://" + text}):
            assert _storeref.REF_SHAPE.fullmatch(_storeref.store_ref("pgvector", cfg, HASHER))
        assert _storeref.REF_SHAPE.fullmatch(_storeref.store_ref("qdrant", {"url": text}, HASHER))


def test_sdk_agrees_with_reference_on_random_configs():
    """Differential fuzz against the independent README implementation in vectorref.py."""
    import vectorref

    rnd = random.Random(44)
    pieces = [
        "postgresql://",
        "postgres://",
        "http://",
        "q.example.com",
        "db",
        ":",
        "5432",
        "070000",
        "/",
        "?",
        "#",
        "@",
        "&",
        "=",
        "'",
        "\\",
        " ",
        "\t",
        ",",
        "[",
        "]",
        "::1",
        "%",
        "%2F",
        "%zz",
        "%ff",
        "%41",
        "host",
        "hostaddr",
        "port",
        "dbname",
        "user",
        "u",
        "CANARY",
        ".",
        "A",
        "\u00e9",
        "\ud800",
    ]

    def text():
        return "".join(rnd.choice(pieces) for _ in range(rnd.randint(0, 6)))

    def libpq():
        items = []
        for _ in range(rnd.randint(0, 4)):
            key = rnd.choice(["host", "hostaddr", "port", "dbname", "user", "password", "", text()])
            val = rnd.choice([text(), "'" + text() + "'", "'" + text(), text() + "\\"])
            items.append(key + rnd.choice(["=", " =", "= ", " = ", "=\t"]) + val)
        return rnd.choice([" ", "  ", "\n", ""]).join(items)

    def uri():
        scheme = rnd.choice(["postgresql://", "postgres://", "http://", "", "1x://"])
        user = rnd.choice(["", text() + "@", text() + ":" + text() + "@"])
        host = rnd.choice(["", text(), "[" + text() + "]", "q.example.com", "[::1]"])
        port = rnd.choice(["", ":" + text(), ":5433", ":070000"])
        path = rnd.choice(["", "/" + text(), "/db"])
        query = rnd.choice(["", "?" + "&".join(rnd.choice(pieces[27:32]) + "=" + text() for _ in range(2))])
        return scheme + user + host + port + path + query + rnd.choice(["", "#" + text()])

    def value():
        return rnd.choice([None, "", text(), libpq(), uri(), rnd.randint(-2, 70000), True, 5433.0])

    for _ in range(30000):
        provider = rnd.choice(["pgvector", "qdrant"])
        keys = [
            "connection_string",
            "connection_pool",
            "url",
            "client",
            "host",
            "port",
            "dbname",
            "user",
            "path",
        ]
        cfg = {k: value() for k in rnd.sample(keys, rnd.randint(0, 4))}
        if provider == "qdrant" and isinstance(cfg.get("path"), str) and not cfg["path"].startswith("/"):
            cfg["path"] = "/" + cfg["path"]  # relative paths depend on the working directory
        assert _storeref.endpoint(provider, cfg) == vectorref.ref_endpoint(provider, cfg), cfg


def test_collection_is_always_hashed_in_one_place():
    ref = _storeref.store_ref("pgvector", {"collection_name": "memories"}, HASHER)
    assert ref.rsplit(":", 2)[1:] == HASHER.native("memories").split(":")
    surrogate = _storeref.store_ref("pgvector", {"collection_name": "\ud800"}, HASHER)
    assert surrogate.endswith(":" + HASHER.native("unparsed"))


def test_a_git_origin_wins_over_install_fields_that_are_not_unicode():
    # A repository in a directory whose name is not UTF-8 (fsdecode surrogateescape on Linux): the
    # parsed origin names the store; only the install fallback reads the common git dir, and checks it.
    import vectorref

    machine = "0123456789abcdef0123456789abcdef"
    bad = "/home/ana/caf\udce9/app/.git"
    for cfg, want in [
        ({"url": "https://github.com/o/r", "machine": machine, "path": bad}, "github.com/o/r"),
        ({"machine": machine, "path": bad}, "unparsed"),
        ({"url": "https://github.com/o/r", "machine": "caf\udce9", "path": "/r/.git"}, "github.com/o/r"),
        (
            {"url": "https://github.com/o/caf\udce9", "machine": machine, "path": "/r/.git"},
            f"{machine}:path:/r/.git",
        ),
    ]:
        assert _storeref.endpoint("git", cfg) == want == vectorref.ref_endpoint("git", cfg), cfg


def test_relative_qdrant_path_is_made_absolute(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    assert _storeref.endpoint("qdrant", {"path": "q/../qdrant"}) == f"path:{tmp_path}/qdrant"


def test_store_ref_setting_from_env_and_configure(caplog):
    prod = _case("override-single")["override"]
    env = {
        "MEMVOY_ENDPOINT": "https://c.test",
        "MEMVOY_TOKEN": "t",
        "MEMVOY_HMAC_KEY": VECTORS["hmac_key"],
        "MEMVOY_STORE_REF": f"memories={prod}\n",
    }
    s = _config.resolve(env, {})
    assert s.store_ref is not None and s.store_ref.get("memories") == prod
    assert s.store_ref.get("other") is None
    bad = _config.resolve(dict(env, MEMVOY_STORE_REF="pgvector:prod-db:memories"), {})
    assert bad.enabled and bad.store_ref is None and "MEMVOY_STORE_REF" in caplog.text
    assert "prod-db" not in caplog.text
    assert _config.resolve(env, {"store_ref": prod}).store_ref.get("other") == prod


def test_public_store_ref_uses_configured_key_and_override(monkeypatch):
    prod = _case("override-single")["override"]
    _config.reset_for_tests()
    try:
        assert memvoy.store_ref("pgvector", {}) is None  # no key configured
        monkeypatch.setenv("MEMVOY_ENDPOINT", "https://c.test")
        monkeypatch.setenv("MEMVOY_TOKEN", "t")
        monkeypatch.setenv("MEMVOY_HMAC_KEY", VECTORS["hmac_key"])
        monkeypatch.setenv("MEMVOY_STORE_REF", prod)
        _config.load()
        assert memvoy.store_ref("pgvector", {"collection_name": "memories"}) == prod
    finally:
        _config.reset_for_tests()


def _case(name):
    return next(c for c in VECTORS["cases"] if c["name"] == name)


def _mem0_platform_case(name):
    return next(c for c in VECTORS["cases"] if c["name"] == name)


def test_mem0_platform_ref_from_client_object():
    """A later SDK wrapper passes the `MemoryClient` itself: its `host` and `project_id` attributes give
    the connector's ref, and the org id is not part of it (the project id alone names the store)."""
    case = _mem0_platform_case("mem0-platform-https")
    client = types.SimpleNamespace(host="https://api.mem0.ai", org_id="org_CANARY", project_id="proj_A1")
    assert _storeref.store_ref("mem0_platform", client, HASHER) == case["ref"]
    assert _mem0_platform_case("mem0-platform-default-host")["ref"] == case["ref"]
    assert _mem0_platform_case("mem0-platform-org-ignored")["ref"] == case["ref"]
    assert _mem0_platform_case("mem0-platform-other-project")["ref"] != case["ref"]


def test_mem0_platform_ref_never_echoes_userinfo(caplog):
    caplog.set_level(logging.DEBUG)
    cfg = {"host": "https://u:CANARY@api.mem0.ai", "project_id": "proj_A1"}
    ref = _storeref.store_ref("mem0_platform", cfg, HASHER)
    assert "CANARY" not in ref and "CANARY" not in caplog.text
    assert _storeref.endpoint("mem0_platform", cfg) == "api.mem0.ai:443"


def test_mem0_platform_without_project_fails_closed(caplog):
    """A client built without a project id must not share one valid-looking ref with every other such
    client (projects of different orgs on api.mem0.ai): the ref is visibly degraded, never the default."""
    caplog.set_level(logging.WARNING)
    _storeref._warned = False
    client = types.SimpleNamespace(host="https://api.mem0.ai", org_id="org_CANARY", project_id=None)
    ref = _storeref.store_ref("mem0_platform", client, HASHER)
    assert ref == _mem0_platform_case("mem0-platform-no-project")["ref"]
    assert ref != _mem0_platform_case("mem0-platform-https")["ref"]
    assert _storeref.endpoint("mem0_platform", client) == "unparsed"
    assert _storeref.collection_name(client, "mem0_platform") == "unparsed"
    assert "reported once" in caplog.text and "CANARY" not in caplog.text
