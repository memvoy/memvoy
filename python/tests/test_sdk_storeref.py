"""store.ref natural key and MEMVOY_STORE_REF override (design 5.5, DECISIONS 2026-12-15) against the
golden vectors in testdata/vectors/store_ref (issue #28)."""

from __future__ import annotations

import json
import types
from pathlib import Path

import pytest

import memvoy
from memvoy import _config, _keys, _storeref
from memvoy._errors import InvalidStoreRefError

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
        assert _storeref.REF_TOKEN.fullmatch(ref)
        assert "CANARY" not in ref and "example.com" not in ref.lower()


def test_store_ref_setting_from_env_and_configure(caplog):
    env = {
        "MEMVOY_ENDPOINT": "https://c.test",
        "MEMVOY_TOKEN": "t",
        "MEMVOY_HMAC_KEY": VECTORS["hmac_key"],
        "MEMVOY_STORE_REF": "memories=pgvector:prod-db:memories",
    }
    s = _config.resolve(env, {})
    assert s.store_ref is not None and s.store_ref.get("memories") == "pgvector:prod-db:memories"
    assert s.store_ref.get("other") is None
    bad = _config.resolve(dict(env, MEMVOY_STORE_REF="has space"), {})
    assert bad.enabled and bad.store_ref is None and "MEMVOY_STORE_REF" in caplog.text
    assert _config.resolve(env, {"store_ref": "x:1"}).store_ref.get("memories") == "x:1"


def test_public_store_ref_uses_configured_key_and_override(monkeypatch):
    _config.reset_for_tests()
    try:
        assert memvoy.store_ref("pgvector", {}) is None  # no key configured
        monkeypatch.setenv("MEMVOY_ENDPOINT", "https://c.test")
        monkeypatch.setenv("MEMVOY_TOKEN", "t")
        monkeypatch.setenv("MEMVOY_HMAC_KEY", VECTORS["hmac_key"])
        monkeypatch.setenv("MEMVOY_STORE_REF", "pgvector:prod-db:memories")
        _config.load()
        assert memvoy.store_ref("pgvector", {"collection_name": "memories"}) == "pgvector:prod-db:memories"
    finally:
        _config.reset_for_tests()
