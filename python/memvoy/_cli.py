"""`memvoy` command line. One command for now:

    memvoy agent enroll [CODE] --server https://HOST:8444 [--ca-sha256 HEX] [--dir DIR] [--force]

Trades a one-time enrolment code (printed by `memvoy-control agents add <name>`) at the enrol service
for this agent's file, and writes it to `<dir>/<agent>.json` (default `~/.config/memvoy/agents/`), mode
0600 in a 0700 directory (DECISIONS 2026-12-16, ask 809d3066; route: platform#86/#87/#91).

Trust for the enrol call: with `--ca-sha256` (what `agents add` prints), the install CA is fetched
from `GET /v1/enroll/ca` without verification, its SHA-256 (of the DER certificate) must equal the pin,
and the enrol request then trusts that CA only, with normal hostname checks. Without it, the system's
roots are used. Python 3.10 cannot read a server's chain during the handshake, hence the separate fetch.

The code is read from the argument or, when left out, from a hidden prompt; it is never printed or
logged, and neither is the token. A code is single-use and attempts are capped server-side, so there
is no automatic retry (a 429 prints its Retry-After). An existing agent file is never replaced unless
`--force`. Exit status: 0 written, 1 refused by the server, 2 usage or local error, 3 trust failure.
"""

from __future__ import annotations

import argparse
import base64
import getpass
import hashlib
import hmac
import http.client
import json
import os
import re
import ssl
import stat
import sys
from contextlib import suppress
from urllib.parse import urlsplit

from . import _agentfile
from ._spill import _fsync_dir

ENROLL_PATH = "/v1/enroll"
CA_PATH = "/v1/enroll/ca"
TIMEOUT_S = 10.0
MAX_CA_BYTES = 64 * 1024
_HEX64 = re.compile(r"[0-9a-f]{64}")
_CODE = re.compile(r"[\x21-\x7e ]{1,64}")
_LOOPBACK = frozenset({"localhost", "127.0.0.1", "::1"})


class _Fail(Exception):
    def __init__(self, status: int, message: str) -> None:
        super().__init__(message)
        self.status = status


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="memvoy")
    sub = parser.add_subparsers(dest="group", required=True)
    agent = sub.add_parser("agent", help="this host's agent identity").add_subparsers(
        dest="cmd", required=True
    )
    enroll = agent.add_parser("enroll", help="trade an enrolment code for this agent's file")
    enroll.add_argument("code", nargs="?", help="the one-time code (prompted for when left out)")
    enroll.add_argument("--server", required=True, help="enrol service URL, https://HOST:8444")
    enroll.add_argument("--ca-sha256", help="SHA-256 of the install CA certificate (hex)")
    enroll.add_argument("--dir", help="where to write the agent file (default ~/.config/memvoy/agents)")
    enroll.add_argument("--force", action="store_true", help="replace an existing agent file")
    args = parser.parse_args(argv)
    try:
        path, name = enroll_agent(args.server, args.code, args.ca_sha256, args.dir, args.force)
    except _Fail as exc:
        sys.stderr.write(f"memvoy: {exc}\n")
        return exc.status
    sys.stdout.write(f"memvoy: enrolled agent {name}; wrote {path}\n")
    return 0


def enroll_agent(
    server: str, code: str | None, ca_sha256: str | None, directory: str | None, force: bool
) -> tuple[str, str]:
    """Enrol and write the agent file. Returns (path, agent name); raises _Fail."""
    host, port, https = _server(server)
    pin = None if ca_sha256 is None else ca_sha256.strip().lower().replace(":", "")
    if pin is not None and not _HEX64.fullmatch(pin):
        raise _Fail(2, "--ca-sha256 must be 64 hex digits")
    if pin is not None and not https:
        raise _Fail(2, "--ca-sha256 needs an https --server")
    directory = directory or _agentfile.agents_dir(os.environ)
    if code is None:
        code = getpass.getpass("Enrolment code: ")
    code = code.strip()
    if not _CODE.fullmatch(code):
        raise _Fail(2, "the enrolment code is malformed")

    context: ssl.SSLContext | None = None
    if https:
        context = ssl.create_default_context()
        if pin is not None:
            der = _pem_to_der(_fetch_ca(host, port))
            if not hmac.compare_digest(hashlib.sha256(der).hexdigest(), pin):
                raise _Fail(3, "the server's CA does not match --ca-sha256; nothing was sent")
            try:
                context = ssl.create_default_context(cadata=der)  # exactly the bytes that were hashed
            except ssl.SSLError:
                raise _Fail(3, "the install CA is not a usable certificate") from None

    status, body, retry_after = _post(host, port, context, json.dumps({"code": code}).encode())
    if status != 200:
        raise _Fail(1, _refusal(status, retry_after))
    try:
        agent_file = _agentfile.parse(body)
    except _agentfile.AgentFileError as exc:
        raise _Fail(1, f"the server's answer is not a valid agent file ({exc})") from None
    path = os.path.join(directory, agent_file.agent + _agentfile.SUFFIX)
    _write(directory, path, body, force)
    return path, agent_file.agent


def _server(url: str) -> tuple[str, int, bool]:
    try:
        parts = urlsplit(url)
        host, port = parts.hostname, parts.port
    except ValueError:
        raise _Fail(2, "--server is not a valid URL") from None
    if not host or parts.username or parts.password or parts.query or parts.fragment:
        raise _Fail(2, "--server must be https://HOST[:PORT]")
    if parts.path not in ("", "/"):
        raise _Fail(2, "--server must have no path")
    if parts.scheme == "https":
        return host, port or 443, True
    if parts.scheme == "http" and host in _LOOPBACK:  # local tests only
        return host, port or 80, False
    raise _Fail(2, "--server must use https")


def _connection(host: str, port: int, context: ssl.SSLContext | None) -> http.client.HTTPConnection:
    if context is None:
        return http.client.HTTPConnection(host, port, timeout=TIMEOUT_S)
    return http.client.HTTPSConnection(host, port, timeout=TIMEOUT_S, context=context)


def _fetch_ca(host: str, port: int) -> str:
    """The install CA, fetched without verification: it is only trusted once its hash matches the pin."""
    unverified = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    unverified.check_hostname = False
    unverified.verify_mode = ssl.CERT_NONE
    conn = _connection(host, port, unverified)
    try:
        conn.request("GET", CA_PATH, headers={"Accept": "application/x-pem-file"})
        resp = conn.getresponse()
        data = resp.read(MAX_CA_BYTES + 1)
        status = resp.status
    except (OSError, http.client.HTTPException) as exc:
        raise _Fail(3, f"could not fetch the install CA ({type(exc).__name__})") from None
    finally:
        conn.close()
    if status != 200 or len(data) > MAX_CA_BYTES:
        raise _Fail(3, f"could not fetch the install CA (status {status})")
    try:
        return data.decode("ascii")
    except UnicodeDecodeError:
        raise _Fail(3, "the install CA is not PEM") from None


def _pem_to_der(pem: str) -> bytes:
    """The DER bytes of the one certificate in `pem`, decoded strictly. Anything else fails."""
    lines = [line.strip() for line in pem.strip().splitlines()]
    if (
        len(lines) < 3
        or lines[0] != "-----BEGIN CERTIFICATE-----"
        or lines[-1] != "-----END CERTIFICATE-----"
        or any(line.startswith("-----") for line in lines[1:-1])
    ):
        raise _Fail(3, "the install CA is not exactly one PEM certificate")
    try:
        der = base64.b64decode("".join(lines[1:-1]), validate=True)
    except ValueError:
        raise _Fail(3, "the install CA is not PEM") from None
    if len(der) < 2 or der[0] != 0x30:  # a DER SEQUENCE
        raise _Fail(3, "the install CA is not PEM")
    return der


def _der_sha256(pem: str) -> str:
    """SHA-256 (hex) of the DER certificate in `pem`."""
    return hashlib.sha256(_pem_to_der(pem)).hexdigest()


def _post(host: str, port: int, context: ssl.SSLContext | None, body: bytes) -> tuple[int, bytes, str | None]:
    conn = _connection(host, port, context)
    try:
        conn.request("POST", ENROLL_PATH, body=body, headers={"Content-Type": "application/json"})
        resp = conn.getresponse()
        return resp.status, resp.read(_agentfile.MAX_BYTES + 1), resp.getheader("Retry-After")
    except ssl.SSLError as exc:
        raise _Fail(3, f"TLS failed talking to the enrol service ({type(exc).__name__})") from None
    except (OSError, http.client.HTTPException) as exc:
        raise _Fail(2, f"could not reach the enrol service ({type(exc).__name__})") from None
    finally:
        conn.close()


def _refusal(status: int, retry_after: str | None) -> str:
    if status == 404:
        return "the code is unknown, expired or already used; ask for a new one (agents add)"
    if status == 429:
        if retry_after is not None and retry_after.isdigit() and len(retry_after) <= 6:
            return f"too many attempts; try again in {retry_after} s"
        return "too many attempts; try again later"
    if status == 400:
        return "the enrol service refused the request (invalid_request)"
    if status == 503:
        return "the enrol service is unavailable; try again later"
    return f"the enrol service answered {status}"


def _write(directory: str, path: str, body: bytes, force: bool) -> None:
    """The file as the server sent it: 0600, fsynced, then linked (never replacing) or, with
    --force, renamed into place. The directory is created or tightened to 0700."""
    try:
        os.makedirs(directory, mode=0o700, exist_ok=True)
        st = os.lstat(directory)
        if not stat.S_ISDIR(st.st_mode):  # a symlink too: never chmod or write through it
            raise _Fail(2, "the agent directory is not a directory")
        if hasattr(os, "getuid") and st.st_uid != os.getuid():
            raise _Fail(2, "the agent directory is owned by another user")
        if st.st_mode & 0o077:
            os.chmod(directory, 0o700)
        if os.path.lexists(path) and not force:
            raise _Fail(2, f"{path} exists; use --force to replace it")
        tmp = f"{path}.{os.urandom(6).hex()}.tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
        try:
            view = memoryview(body)
            while view:
                view = view[os.write(fd, view) :]
            os.fsync(fd)
        finally:
            os.close(fd)
        try:
            if force:
                os.replace(tmp, path)
            else:
                os.link(tmp, path)  # fails if another enrol wrote the file meanwhile
        finally:
            with suppress(FileNotFoundError):
                os.unlink(tmp)
        _fsync_dir(directory)
    except FileExistsError:
        raise _Fail(2, f"{path} exists; use --force to replace it") from None
    except OSError as exc:
        raise _Fail(2, f"could not write the agent file ({type(exc).__name__})") from None


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
