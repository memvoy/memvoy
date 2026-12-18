"""`memvoy agent enroll` against a local enrol service (platform#87 contract) over real TLS."""

from __future__ import annotations

import datetime
import hashlib
import http.server
import ipaddress
import json
import ssl
import stat
import threading
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from memvoy import _agentfile, _cli

KEY = "mvk1.6f1c2a9e-1d7b-4c55-9a39-0d9c1e2f3a4b.1.vurKguqblMT9CPKZ9NBHJ7nyBhuA2pzbIOaCLf8mVBs="  # test-only
TOKEN = "CANARY-enrolled-token-5b1e"
CODE = "CANARY-K7Q2M-9XW4P"


def _cert(subject: str, issuer_key, issuer_name, key, san: str | None, ca: bool) -> x509.Certificate:
    now = datetime.datetime.now(datetime.timezone.utc)
    builder = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, subject)]))
        .issuer_name(issuer_name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=1))
        .not_valid_after(now + datetime.timedelta(hours=1))
        .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
    )
    if san is not None:
        names = [x509.DNSName(san), x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]
        builder = builder.add_extension(x509.SubjectAlternativeName(names), critical=False)
    return builder.sign(issuer_key, hashes.SHA256())


@pytest.fixture(scope="module")
def pki(tmp_path_factory):
    d = tmp_path_factory.mktemp("pki")
    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "memvoy test install CA")])
    ca = _cert("memvoy test install CA", ca_key, ca_name, ca_key, None, ca=True)
    out = {"ca_pem": ca.public_bytes(serialization.Encoding.PEM).decode()}
    out["ca_sha256"] = hashlib.sha256(ca.public_bytes(serialization.Encoding.DER)).hexdigest()
    for label, san in (("good", "localhost"), ("wrong_host", "other.example")):
        key = ec.generate_private_key(ec.SECP256R1())
        cert = _cert(san, ca_key, ca_name, key, san, ca=False)
        (d / f"{label}.pem").write_bytes(
            cert.public_bytes(serialization.Encoding.PEM)
            + key.private_bytes(
                serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
            )
        )
        out[label] = str(d / f"{label}.pem")
    return out


def agent_body(**over: object) -> bytes:
    doc = {
        "v": 1,
        "agent": "support-bot",
        "endpoint": "https://localhost:8443",
        "token": TOKEN,
        "hmac_key": KEY,
    }
    doc.update(over)
    return json.dumps(doc).encode()


class Enrol:
    """The enrol service: GET /v1/enroll/ca and POST /v1/enroll (scripted reply)."""

    def __init__(self, pki: dict[str, str], cert: str = "good", ca_pem: str | None = None) -> None:
        self.reply: tuple[int, dict[str, str], bytes] = (200, {}, agent_body())
        self.posts: list[dict] = []
        self.ca_gets = 0
        ca = ca_pem if ca_pem is not None else pki["ca_pem"]
        svc = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802
                svc.ca_gets += 1
                self._send(200, {"Content-Type": "application/x-pem-file"}, ca.encode())

            def do_POST(self) -> None:  # noqa: N802
                svc.posts.append(json.loads(self.rfile.read(int(self.headers["Content-Length"]))))
                self._send(*svc.reply)

            def _send(self, status: int, headers: dict[str, str], body: bytes) -> None:
                self.send_response(status)
                for k, v in headers.items():
                    self.send_header(k, v)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args: object) -> None:
                pass

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        ctx = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
        ctx.load_cert_chain(pki[cert])
        self.server.socket = ctx.wrap_socket(self.server.socket, server_side=True)
        self.url = f"https://localhost:{self.server.server_address[1]}"
        threading.Thread(target=self.server.serve_forever, args=(0.01,), daemon=True).start()

    def close(self) -> None:
        self.server.shutdown()


@pytest.fixture
def enrol(pki):
    svc = Enrol(pki)
    yield svc
    svc.close()


def run(capsys, *args: str) -> tuple[int, str]:
    status = _cli.main(["agent", "enroll", *args])
    out = capsys.readouterr()
    return status, out.out + out.err


def test_enrol_with_the_pinned_ca_writes_the_file_0600(enrol, pki, tmp_path, capsys):
    d = tmp_path / "agents"
    status, out = run(
        capsys, CODE, "--server", enrol.url, "--ca-sha256", pki["ca_sha256"].upper(), "--dir", str(d)
    )
    assert status == 0, out
    path = d / "support-bot.json"
    assert path.read_bytes() == agent_body()  # the server's answer, as is
    assert stat.S_IMODE(path.stat().st_mode) == 0o600 and stat.S_IMODE(d.stat().st_mode) == 0o700
    assert enrol.posts == [{"code": CODE}] and enrol.ca_gets == 1
    assert "support-bot" in out and "CANARY" not in out  # neither the code nor the token
    assert [p.name for p in d.iterdir()] == ["support-bot.json"]  # no temporary file left
    assert _agentfile.load(str(path), pinned_name=True).agent == "support-bot"


def test_a_ca_that_does_not_match_the_pin_sends_nothing(pki, tmp_path, capsys):
    other = Enrol(pki, ca_pem=Enrol.__init__.__doc__ or "")  # not a certificate at all
    try:
        status, out = run(
            capsys, CODE, "--server", other.url, "--ca-sha256", "0" * 64, "--dir", str(tmp_path)
        )
        assert status == 3 and other.posts == []
    finally:
        other.close()
    status, out = run(
        capsys, CODE, "--server", Enrol(pki).url, "--ca-sha256", "ab" * 32, "--dir", str(tmp_path)
    )
    assert status == 3 and "does not match" in out and not list(tmp_path.iterdir())


def test_the_pinned_ca_still_needs_the_right_host_name(pki, tmp_path, capsys):
    svc = Enrol(pki, cert="wrong_host")
    try:
        status, out = run(
            capsys, CODE, "--server", svc.url, "--ca-sha256", pki["ca_sha256"], "--dir", str(tmp_path)
        )
        assert status == 3 and svc.posts == [] and "TLS" in out
    finally:
        svc.close()


def test_without_a_pin_the_system_roots_must_trust_the_server(enrol, tmp_path, capsys):
    status, out = run(capsys, CODE, "--server", enrol.url, "--dir", str(tmp_path))
    assert status == 3 and enrol.posts == [] and enrol.ca_gets == 0


@pytest.mark.parametrize(
    ("reply", "text"),
    [
        ((404, {}, b'{"error":"invalid_code"}'), "unknown, expired or already used"),
        ((429, {"Retry-After": "30"}, b'{"error":"rate_limited"}'), "try again in 30 s"),
        ((429, {"Retry-After": "soon"}, b""), "try again later"),
        ((400, {}, b'{"error":"invalid_request"}'), "invalid_request"),
        ((503, {}, b'{"error":"unavailable"}'), "unavailable"),
        ((200, {}, agent_body(extra="x")), "not a valid agent file"),
        ((200, {}, agent_body(access_enforce="maybe")), "not a valid agent file"),
    ],
)
def test_refusals_write_nothing_and_are_not_retried(enrol, pki, tmp_path, capsys, reply, text):
    enrol.reply = reply
    status, out = run(
        capsys, CODE, "--server", enrol.url, "--ca-sha256", pki["ca_sha256"], "--dir", str(tmp_path)
    )
    assert status == 1 and text in out and len(enrol.posts) == 1 and not list(tmp_path.iterdir())
    assert "CANARY" not in out


def test_an_existing_agent_file_is_kept_unless_force(enrol, pki, tmp_path, capsys):
    d = tmp_path / "agents"
    d.mkdir(mode=0o755)
    (d / "support-bot.json").write_text("old")
    args = (CODE, "--server", enrol.url, "--ca-sha256", pki["ca_sha256"], "--dir", str(d))
    status, out = run(capsys, *args)
    assert status == 2 and "--force" in out and (d / "support-bot.json").read_text() == "old"
    status, out = run(capsys, *args, "--force")
    assert status == 0 and (d / "support-bot.json").read_bytes() == agent_body()
    assert stat.S_IMODE(d.stat().st_mode) == 0o700  # tightened
    assert sorted(p.name for p in d.iterdir()) == ["support-bot.json"]


def test_access_enforce_from_the_server_is_kept(enrol, pki, tmp_path, capsys):
    enrol.reply = (200, {}, agent_body(access_enforce="required"))
    status, _ = run(
        capsys, CODE, "--server", enrol.url, "--ca-sha256", pki["ca_sha256"], "--dir", str(tmp_path)
    )
    assert status == 0
    assert _agentfile.load(str(tmp_path / "support-bot.json"), pinned_name=True).access_enforce


def test_the_code_is_prompted_for_when_left_out(enrol, pki, tmp_path, capsys, monkeypatch):
    monkeypatch.setattr(_cli.getpass, "getpass", lambda prompt: f"  {CODE}\n")
    status, _ = run(capsys, "--server", enrol.url, "--ca-sha256", pki["ca_sha256"], "--dir", str(tmp_path))
    assert status == 0 and enrol.posts == [{"code": CODE}]


@pytest.mark.parametrize(
    "args",
    [
        ("--server", "http://enrol.example:8444"),
        ("--server", "https://user:pw@enrol.example"),
        ("--server", "https://enrol.example/v1"),
        ("--server", "https://enrol.example", "--ca-sha256", "xyz"),
        ("--server", "http://localhost:1", "--ca-sha256", "0" * 64),
    ],
)
def test_bad_arguments_fail_before_any_request(capsys, tmp_path, args):
    status, _ = run(capsys, CODE, *args, "--dir", str(tmp_path))
    assert status == 2


def test_a_malformed_code_is_refused(capsys, tmp_path):
    status, out = run(capsys, "x" * 65, "--server", "https://enrol.example", "--dir", str(tmp_path))
    assert status == 2 and "malformed" in out


def test_der_hash_needs_exactly_one_certificate(pki):
    assert _cli._der_sha256(pki["ca_pem"]) == pki["ca_sha256"]
    with pytest.raises(_cli._Fail):
        _cli._der_sha256(pki["ca_pem"] * 2)
    with pytest.raises(_cli._Fail):
        _cli._der_sha256("-----BEGIN CERTIFICATE-----\n!!!\n-----END CERTIFICATE-----\n")


def test_the_entry_point_is_installed():
    text = (Path(__file__).resolve().parents[1] / "pyproject.toml").read_text("utf-8")
    assert 'memvoy = "memvoy._cli:main"' in text


def test_a_file_written_meanwhile_is_not_replaced(enrol, pki, tmp_path, capsys, monkeypatch):
    """Another enrol writes the file between the existence check and the write: still kept."""
    d = tmp_path / "agents"
    d.mkdir(mode=0o700)
    (d / "support-bot.json").write_text("other")
    monkeypatch.setattr(_cli.os.path, "lexists", lambda p: False)
    status, out = run(capsys, CODE, "--server", enrol.url, "--ca-sha256", pki["ca_sha256"], "--dir", str(d))
    assert status == 2 and (d / "support-bot.json").read_text() == "other"
    assert sorted(p.name for p in d.iterdir()) == ["support-bot.json"]


def test_a_symlinked_agent_directory_is_refused(enrol, pki, tmp_path, capsys):
    target = tmp_path / "elsewhere"
    target.mkdir()
    target.chmod(0o755)  # explicit: the umask may be 077
    (tmp_path / "agents").symlink_to(target)
    status, out = run(
        capsys,
        CODE,
        "--server",
        enrol.url,
        "--ca-sha256",
        pki["ca_sha256"],
        "--dir",
        str(tmp_path / "agents"),
    )
    assert status == 2 and "not a directory" in out
    assert not list(target.iterdir()) and stat.S_IMODE(target.stat().st_mode) == 0o755
