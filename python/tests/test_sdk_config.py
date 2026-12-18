"""SDK configuration (issue #23, design 9.1): env + configure(), disabled pass-through, no secrets in
logs or repr."""

from __future__ import annotations

import logging

import pytest

import memvoy
from memvoy import _config

KEY = "mvk1.6f1c2a9e-1d7b-4c55-9a39-0d9c1e2f3a4b.1.vurKguqblMT9CPKZ9NBHJ7nyBhuA2pzbIOaCLf8mVBs="  # test-only
OLD_KEY = "mvk1.6f1c2a9e-1d7b-4c55-9a39-0d9c1e2f3a4b.2.KOOzerQD0IhcWnW43HqMp8GLc1sjrX61T2Mfm2o9h40="
TOKEN = "CANARY-token-7f3a"
GOOD = {"MEMVOY_ENDPOINT": "https://collector.test:8443", "MEMVOY_TOKEN": TOKEN, "MEMVOY_HMAC_KEY": KEY}


@pytest.fixture(autouse=True)
def _clean(monkeypatch):
    for var in list(__import__("os").environ):
        if var.startswith("MEMVOY_"):
            monkeypatch.delenv(var)
    _config.reset_for_tests()
    yield
    _config.reset_for_tests()


def resolve(env: dict, **overrides) -> _config.Settings:
    return _config.resolve(env, overrides)


def test_defaults_when_fully_configured():
    s = resolve(dict(GOOD, XDG_CACHE_HOME="/tmp/xdg"))
    assert s.enabled and s.disabled_reason is None
    assert s.endpoint == "https://collector.test:8443" and s.token == TOKEN
    assert s.hash_key is not None and s.hash_key.kid == 1 and s.hasher is not None
    assert (s.queue_events, s.batch_events, s.flush_ms) == (10_000, 100, 200)
    assert (s.spill_max_mb, s.shutdown_ms, s.handle_sigterm) == (100, 500, False)
    assert s.spill_dir == "/tmp/xdg/memvoy/spill"
    assert s.auto == frozenset({"mem0"}) and s.agent is None and s.tls_ca is None


def test_env_values_are_read():
    env = dict(
        GOOD,
        MEMVOY_AGENT="support-bot",
        MEMVOY_AUTO="mem0, otel",
        MEMVOY_SOURCE_METADATA_KEY="source_ref",
        MEMVOY_QUEUE_EVENTS="5000",
        MEMVOY_BATCH_EVENTS="500",
        MEMVOY_FLUSH_MS="50",
        MEMVOY_SPILL_DIR="/var/tmp/mv",
        MEMVOY_SPILL_MAX_MB="10",
        MEMVOY_SHUTDOWN_MS="0",
        MEMVOY_HANDLE_SIGTERM="1",
        MEMVOY_TLS_CA="/etc/ca.pem",
        MEMVOY_HMAC_KEYS_OLD=OLD_KEY,
    )
    s = resolve(env)
    assert s.enabled
    assert s.agent == "support-bot" and s.auto == frozenset({"mem0", "otel"})
    assert s.source_metadata_key == "source_ref" and s.spill_dir == "/var/tmp/mv"
    assert (s.queue_events, s.batch_events, s.flush_ms, s.spill_max_mb, s.shutdown_ms) == (
        5000,
        500,
        50,
        10,
        0,
    )
    assert s.handle_sigterm and s.tls_ca == "/etc/ca.pem"
    assert [k.kid for k in s.old_hash_keys] == [2]


def test_overrides_win_over_env():
    s = resolve(dict(GOOD, MEMVOY_AGENT="from-env"), agent="from-code", batch_events=7, auto=["otel"])
    assert s.agent == "from-code" and s.batch_events == 7 and s.auto == frozenset({"otel"})


def test_empty_auto_means_no_hooks():
    assert resolve(dict(GOOD, MEMVOY_AUTO="")).auto == frozenset()


@pytest.mark.parametrize(
    ("change", "reason"),
    [
        ({"MEMVOY_ENDPOINT": None}, "missing_endpoint"),
        ({"MEMVOY_ENDPOINT": "ftp://collector.test"}, "malformed_endpoint"),
        ({"MEMVOY_ENDPOINT": "http://collector.test:8443"}, "malformed_endpoint"),
        ({"MEMVOY_ENDPOINT": "https://user:pw@collector.test"}, "malformed_endpoint"),
        ({"MEMVOY_ENDPOINT": "https://collector.test:99999"}, "malformed_endpoint"),
        ({"MEMVOY_ENDPOINT": "https://"}, "malformed_endpoint"),
        ({"MEMVOY_TOKEN": None}, "missing_token"),
        ({"MEMVOY_TOKEN": "has space"}, "malformed_token"),
        ({"MEMVOY_TOKEN": "line\nbreak"}, "malformed_token"),
        ({"MEMVOY_HMAC_KEY": None}, "missing_hmac_key"),
        ({"MEMVOY_HMAC_KEY": KEY + "\n"}, "malformed_hmac_key"),
        ({"MEMVOY_HMAC_KEYS_OLD": OLD_KEY + ",oops"}, "malformed_hmac_key"),
        ({"MEMVOY_AGENT": "has space"}, "malformed_agent"),
        ({"MEMVOY_AGENT": "a" * 129}, "malformed_agent"),
        ({"MEMVOY_DISABLED": "1"}, "disabled"),
    ],
)
def test_missing_or_malformed_disables_with_one_warning(change, reason, caplog):
    env = {k: v for k, v in dict(GOOD, **change).items() if v is not None}
    caplog.set_level(logging.DEBUG, logger="memvoy")
    s = resolve(env)
    assert not s.enabled and s.disabled_reason == reason
    assert s.endpoint is None and s.token is None and s.hasher is None
    warnings = [r for r in caplog.records if r.levelno >= logging.WARNING]
    assert len(warnings) == (0 if reason == "disabled" else 1)


def test_wrong_unicodedata2_disables(monkeypatch):
    from memvoy import _text

    monkeypatch.setattr(_text, "UNICODE_OK", False)
    s = resolve(GOOD)
    assert not s.enabled and s.disabled_reason == "unicode_version_mismatch"


def test_plain_http_allowed_only_to_loopback():
    for url in ("http://localhost:4318", "http://127.0.0.1:8443", "http://[::1]:8443"):
        assert resolve(dict(GOOD, MEMVOY_ENDPOINT=url)).enabled, url


@pytest.mark.parametrize(
    ("var", "value", "attr", "default"),
    [
        ("MEMVOY_QUEUE_EVENTS", "lots", "queue_events", 10_000),
        ("MEMVOY_BATCH_EVENTS", "501", "batch_events", 100),
        ("MEMVOY_BATCH_EVENTS", "0", "batch_events", 100),
        ("MEMVOY_FLUSH_MS", "-5", "flush_ms", 200),
        ("MEMVOY_SPILL_MAX_MB", "1e3", "spill_max_mb", 100),
        ("MEMVOY_SHUTDOWN_MS", "１０", "shutdown_ms", 500),
        ("MEMVOY_HANDLE_SIGTERM", "maybe", "handle_sigterm", False),
        ("MEMVOY_AUTO", "mem0,langchain", "auto", frozenset({"mem0"})),
    ],
)
def test_malformed_tuning_value_falls_back_with_warning(var, value, attr, default, caplog):
    caplog.set_level(logging.WARNING, logger="memvoy")
    s = resolve(dict(GOOD, **{var: value}))
    assert s.enabled and getattr(s, attr) == default
    assert len(caplog.records) == 1 and var in caplog.text and value not in caplog.records[0].getMessage()


def test_bool_override_rejected_for_int_setting(caplog):
    caplog.set_level(logging.WARNING, logger="memvoy")
    assert resolve(GOOD, queue_events=True).queue_events == 10_000
    assert len(caplog.records) == 1


def test_configure_overrides_env_and_never_raises(monkeypatch, caplog):
    for k, v in GOOD.items():
        monkeypatch.setenv(k, v)
    assert _config.load().enabled
    memvoy.configure(agent="claims", flush_ms=25)
    s = _config.current()
    assert s.agent == "claims" and s.flush_ms == 25 and s.enabled
    memvoy.configure(hmac_key="not-a-key")  # malformed: pass-through, no exception
    assert not _config.current().enabled
    assert _config.current().disabled_reason == "malformed_hmac_key"


def test_current_loads_lazily_from_env(monkeypatch):
    for k, v in GOOD.items():
        monkeypatch.setenv(k, v)
    assert _config.current().enabled
    assert _config.current() is _config.current()


def test_secrets_never_in_logs_or_repr(caplog):
    caplog.set_level(logging.DEBUG, logger="memvoy")
    secret = KEY.rsplit(".", 1)[1]
    s = resolve(GOOD)
    bad = resolve(dict(GOOD, MEMVOY_HMAC_KEY=KEY + "x", MEMVOY_AGENT="CANARY-agent 7f3a"))
    bad2 = resolve(dict(GOOD, MEMVOY_ENDPOINT="https://CANARY-host-7f3a:bad"))
    text = caplog.text + repr(s) + repr(bad) + repr(bad2) + str(s)
    for needle in (TOKEN, secret, "CANARY-agent", "CANARY-host"):
        assert needle not in text, needle


@pytest.mark.parametrize("enabled", [True, False])
def test_settings_refuse_every_generic_serialization(enabled):
    import copy
    import dataclasses
    import json
    import pickle

    s = resolve(GOOD if enabled else {})
    assert s.enabled is enabled
    for dump in (
        pickle.dumps,
        copy.copy,
        copy.deepcopy,
        dataclasses.asdict,
        dataclasses.astuple,
        vars,
        json.dumps,
    ):
        with pytest.raises(TypeError) as exc:
            dump(s)
        assert TOKEN not in str(exc.value), dump
