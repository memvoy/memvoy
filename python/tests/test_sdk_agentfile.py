"""Agent files and their pinned name (agent identity step 1; briefs/agent-identity-step1-note.md)."""

from __future__ import annotations

import json
import logging
import os
import ssl
from pathlib import Path

import pytest

from memvoy import _agentfile, _config, _context, _producer

KEY = "mvk1.6f1c2a9e-1d7b-4c55-9a39-0d9c1e2f3a4b.1.vurKguqblMT9CPKZ9NBHJ7nyBhuA2pzbIOaCLf8mVBs="  # test-only
TOKEN = "CANARY-agentfile-token-91c2"
BAD_PEM = "-----BEGIN CERTIFICATE-----\nMIIBCANARYPEM\n-----END CERTIFICATE-----\n"


def _self_signed_pem() -> str:
    import datetime

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "agent file test CA")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(1)
        .not_valid_before(now)
        .not_valid_after(now + datetime.timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    return cert.public_bytes(serialization.Encoding.PEM).decode()


PEM = _self_signed_pem()


def doc(**over: object) -> dict[str, object]:
    d: dict[str, object] = {
        "v": 1,
        "agent": "support-bot",
        "endpoint": "https://memvoy.example:8443",
        "token": TOKEN,
        "hmac_key": KEY,
    }
    d.update(over)
    return {k: v for k, v in d.items() if v is not None}


def write(directory: Path, name: str, content: object, mode: int = 0o600) -> Path:
    directory.mkdir(parents=True, exist_ok=True, mode=0o700)
    path = directory / name
    path.write_bytes(content if isinstance(content, bytes) else json.dumps(content).encode())
    path.chmod(mode)
    return path


@pytest.fixture
def env(tmp_path):
    return {"XDG_CONFIG_HOME": str(tmp_path / "config"), "MEMVOY_SPILL_DIR": str(tmp_path / "spill")}


def agents(env: dict[str, str]) -> Path:
    return Path(_agentfile.agents_dir(env))


def test_the_only_agent_file_is_one_unit_and_pins_the_name(env, caplog):
    caplog.set_level(logging.INFO, logger="memvoy")
    write(agents(env), "support-bot.json", doc(tls_ca=PEM, access_enforce="required"))
    s = _config.resolve(env, {})
    assert s.enabled and s.endpoint == "https://memvoy.example:8443" and s.token == TOKEN
    assert s.agent == "support-bot" and s.agent_pinned and s.access_enforce
    assert s.tls_ca_pem == PEM and s.tls_ca is None
    assert "support-bot" in caplog.text and TOKEN not in caplog.text and "CANARY" not in caplog.text


def test_a_token_in_env_or_configure_wins_and_the_file_is_not_read(env):
    write(agents(env), "support-bot.json", doc(), mode=0o644)  # would be refused if read
    base = {**env, "MEMVOY_ENDPOINT": "https://other.example", "MEMVOY_HMAC_KEY": KEY}
    s = _config.resolve({**base, "MEMVOY_TOKEN": "env-token"}, {})
    assert s.enabled and s.token == "env-token" and not s.agent_pinned
    s = _config.resolve(base, {"token": "configured"})
    assert s.enabled and s.token == "configured" and not s.agent_pinned


def test_a_token_in_env_says_once_that_the_agent_file_is_ignored(env, caplog):
    base = {**env, "MEMVOY_ENDPOINT": "https://m.example", "MEMVOY_HMAC_KEY": KEY, "MEMVOY_TOKEN": "CANARY-t"}
    _config.resolve(base, {})
    assert "ignoring the agent file" not in caplog.text  # no file: nothing to say
    write(agents(env), "support-bot.json", doc(access_enforce="required"))
    s = _config.resolve(base, {})
    assert s.enabled and not s.agent_pinned and not s.access_enforce
    warnings = [r.getMessage() for r in caplog.records if r.levelno == logging.WARNING]
    assert len(warnings) == 1 and "ignoring the agent file" in warnings[0] and "CANARY" not in caplog.text


def test_env_values_the_file_supplies_are_ignored_with_one_warning(env, caplog):
    write(agents(env), "support-bot.json", doc())
    noisy = {
        **env,
        "MEMVOY_ENDPOINT": "https://elsewhere.example",
        "MEMVOY_HMAC_KEY": "CANARY-env-key",
        "MEMVOY_TLS_CA": "/tmp/ca.pem",
        "MEMVOY_AGENT": "support-bot",
    }
    s = _config.resolve(noisy, {"hmac_keys_old": "CANARY-old"})
    assert s.enabled and s.endpoint == "https://memvoy.example:8443" and s.tls_ca is None
    assert s.old_hash_keys == ()
    warnings = [r.getMessage() for r in caplog.records if r.levelno == logging.WARNING]
    assert warnings == [
        "memvoy: agent file in use; ignoring MEMVOY_ENDPOINT, MEMVOY_HMAC_KEY, MEMVOY_HMAC_KEYS_OLD, "
        "MEMVOY_TLS_CA"
    ]
    assert "CANARY" not in caplog.text


@pytest.mark.parametrize(
    ("content", "mode", "reason"),
    [
        (doc(), 0o640, "agent_file_permissions"),
        (doc(), 0o604, "agent_file_permissions"),
        (b'{"v":1,"v":1}', 0o600, "agent_file_malformed"),
        (doc(extra="x"), 0o600, "agent_file_malformed"),
        (doc(token=None), 0o600, "agent_file_malformed"),
        (doc(v=2), 0o600, "agent_file_version"),
        (doc(v=True), 0o600, "agent_file_version"),
        (doc(token=7), 0o600, "agent_file_malformed"),
        (doc(access_enforce="Required"), 0o600, "agent_file_malformed"),
        (doc(access_enforce=True), 0o600, "agent_file_malformed"),
        (doc(tls_ca="/etc/ssl/ca.pem"), 0o600, "agent_file_malformed"),
        (doc(tls_ca=BAD_PEM), 0o600, "agent_file_malformed"),
        (doc(endpoint="http://memvoy.example"), 0o600, "malformed_endpoint"),
        (doc(hmac_key="CANARY-not-a-key"), 0o600, "malformed_hmac_key"),
        (b"\xff", 0o600, "agent_file_malformed"),
        (b"x" * (_agentfile.MAX_BYTES + 1), 0o600, "agent_file_malformed"),
    ],
)
def test_a_refused_file_disables_and_never_falls_back_to_env(env, caplog, content, mode, reason):
    write(agents(env), "support-bot.json", content, mode)
    s = _config.resolve({**env, "MEMVOY_ENDPOINT": "https://other.example", "MEMVOY_HMAC_KEY": KEY}, {})
    assert not s.enabled and s.disabled_reason == reason and s.token is None
    assert "CANARY" not in caplog.text


def test_the_file_name_must_be_the_agent_name(env):
    write(agents(env), "other.json", doc())
    s = _config.resolve(env, {})
    assert s.disabled_reason == "agent_file_name_mismatch"


@pytest.mark.parametrize("name", ["-x", ".hidden", "a/b", "x" * 129, ""])
def test_agent_names_that_cannot_be_file_names_are_refused(name):
    with pytest.raises(_agentfile.AgentFileError):
        _agentfile.parse(json.dumps(doc(agent=name)).encode())


def test_a_symlink_or_another_owner_is_refused(env, tmp_path, monkeypatch):
    real = write(tmp_path / "elsewhere", "support-bot.json", doc())
    agents(env).mkdir(parents=True, mode=0o700)
    (agents(env) / "support-bot.json").symlink_to(real)
    assert _config.resolve(env, {}).disabled_reason == "agent_file_unreadable"
    os.unlink(agents(env) / "support-bot.json")
    write(agents(env), "support-bot.json", doc())
    monkeypatch.setattr(os, "getuid", lambda: os.stat(agents(env)).st_uid + 1)
    assert _config.resolve(env, {}).disabled_reason == "agent_file_owner"


def test_choosing_among_several_files(env):
    """Several files are all used (test_sdk_multitoken); MEMVOY_AGENT picks the default."""
    write(agents(env), "support-bot.json", doc())
    write(agents(env), "triage.json", doc(agent="triage"))
    write(agents(env), ".hidden.json", doc(agent="x"), mode=0o644)  # skipped
    assert _config.resolve(env, {}).disabled_reason == "agent_file_no_default"
    s = _config.resolve({**env, "MEMVOY_AGENT": "triage"}, {})
    assert s.enabled and s.agent == "triage" and s.agent_pinned
    assert s.routing is not None and set(s.routing.agents) == {"support-bot", "triage"}
    s = _config.resolve({**env, "MEMVOY_AGENT": "nobody"}, {})  # no such file: the environment
    assert s.disabled_reason == "missing_endpoint"


def test_no_agent_file_keeps_the_environment(env):
    s = _config.resolve(env, {})
    assert s.disabled_reason == "missing_endpoint" and not s.agent_pinned


def test_memvoy_agent_file_names_any_path(env, tmp_path):
    path = write(tmp_path / "secrets", "agent", doc())
    s = _config.resolve({**env, "MEMVOY_AGENT_FILE": str(path)}, {})
    assert s.enabled and s.agent == "support-bot" and s.agent_pinned
    s = _config.resolve({**env, "MEMVOY_AGENT_FILE": str(tmp_path / "missing")}, {})
    assert s.disabled_reason == "agent_file_unreadable"


def test_access_enforce_from_env(env, caplog):
    base = {**env, "MEMVOY_ENDPOINT": "https://m.example", "MEMVOY_TOKEN": "t", "MEMVOY_HMAC_KEY": KEY}
    assert _config.resolve({**base, "MEMVOY_ACCESS_ENFORCE": "required"}, {}).access_enforce
    assert not _config.resolve(base, {}).access_enforce
    assert not _config.resolve({**base, "MEMVOY_ACCESS_ENFORCE": "yes"}, {}).access_enforce
    assert "MEMVOY_ACCESS_ENFORCE" in caplog.text
    write(agents(env), "support-bot.json", doc(access_enforce="required"))
    assert _config.resolve({**env, "MEMVOY_ACCESS_ENFORCE": "off"}, {}).access_enforce  # cannot be undone


def test_a_pinned_name_wins_over_every_other_source_and_logs_only_the_source(caplog):
    _context._ignored_sources.clear()
    with _context.agent("CANARY-user.example.com"):
        assert _context.resolve_agent(None, "support-bot", pinned=True) == ("support-bot", "env")
        assert _context.resolve_agent(None, "support-bot", pinned=True) == ("support-bot", "env")
    assert _context.resolve_agent("CANARY-mem0-agent", "support-bot", pinned=True) == ("support-bot", "env")
    assert _context.resolve_agent("support-bot", "support-bot", pinned=True) == ("support-bot", "env")
    warnings = [r.getMessage() for r in caplog.records if r.levelno == logging.WARNING]
    assert len(warnings) == 2 and "context" in warnings[0] and "store_arg" in warnings[1]
    assert "CANARY" not in caplog.text
    with _context.agent("other"):  # not pinned: design 9.2 as before
        assert _context.resolve_agent(None, "support-bot") == ("other", "context")


def test_the_producer_trusts_the_agent_files_ca(env, monkeypatch):
    write(agents(env), "support-bot.json", doc(tls_ca=PEM))
    s = _config.resolve(env, {})
    seen: dict[str, object] = {}

    def fake(*args: object, **kwargs: object) -> ssl.SSLContext:
        seen.update(kwargs)
        raise OSError("stop")

    monkeypatch.setattr(ssl, "create_default_context", fake)
    transport = _producer.HttpTransport(s)
    with pytest.raises(OSError):
        transport._connect(0.1)
    assert seen == {"cafile": None, "cadata": PEM}
