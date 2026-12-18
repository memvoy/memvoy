"""Agent files: one JSON file per agent holding everything the SDK needs to send (agent identity step 1;
briefs/agent-identity-step1-note.md §2 A with the SDK amendments, DECISIONS 2026-12-16).

    {"v": 1, "agent": <name>, "endpoint": <ingest base URL>, "token": <agent token>,
     "hmac_key": <mvk1 key>, "tls_ca"?: <PEM text>, "access_enforce"?: "required"}

`memvoy agent enroll` writes it (the server's answer, as is). Where the SDK looks:
- `MEMVOY_AGENT_FILE`: that file (any name; containers mount it);
- else every `*.json` in `$XDG_CONFIG_HOME/memvoy/agents/` (default `~/.config/memvoy/agents/`), at most
  MAX_FILES: one producer per file (DECISIONS 2026-12-16 Identity Q3). The default file, for names
  without a file of their own, is `<MEMVOY_AGENT>.json` when MEMVOY_AGENT is set, else the only file;
  several files and no MEMVOY_AGENT: no default. MEMVOY_AGENT naming a file that is not there (or not
  a valid name) means no agent file: the environment is used.
No file found: the environment is used as before.

Strict like ssh's keys (P6): a regular file (no symlink), owned by this user, not readable or writable
by group or others, at most MAX_BYTES; one JSON object, no duplicate keys, exactly the keys above;
`v` is 1; `agent` is a schema agent_name not starting with "." or "-" and, for a file found in the
directory, equal to the file's name; `access_enforce`, when present, is exactly "required" (any other
value is refused, so a typo can never switch blocking off). Problems are constant reason codes; no
value from the file is ever logged.
"""

from __future__ import annotations

import json
import os
import re
import ssl
import stat
from collections.abc import Mapping
from dataclasses import dataclass, field

AGENT_NAME = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.:-]{0,127}")  # defs.json agent_name, no leading . or -
VERSION = 1
MAX_BYTES = 64 * 1024
MAX_FILES = 32  # agent files in the directory: one producer (sender thread, spill file) each
SUFFIX = ".json"
_REQUIRED = ("v", "agent", "endpoint", "token", "hmac_key")
_OPTIONAL = ("tls_ca", "access_enforce")
_PEM_CERT = "-----BEGIN CERTIFICATE-----"
_FLAGS = (
    os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NONBLOCK", 0)
)


class AgentFileError(Exception):
    """A constant reason code (the message), safe to log."""


@dataclass(frozen=True)
class AgentFile:
    agent: str
    endpoint: str
    token: str = field(repr=False)
    hmac_key: str = field(repr=False)
    tls_ca: str | None = field(default=None, repr=False)  # PEM text
    access_enforce: bool = False


def agents_dir(env: Mapping[str, str]) -> str:
    base = env.get("XDG_CONFIG_HOME") or os.path.join(os.path.expanduser("~"), ".config")
    return os.path.join(base, "memvoy", "agents")


@dataclass(frozen=True)
class Found:
    paths: tuple[str, ...]  # the files to load, in name order
    default: str | None  # the path of the default file (one of `paths`), or None
    in_dir: bool  # found in the directory: each file's name must be `<agent>.json`


def find(env: Mapping[str, str]) -> Found | None:
    """The agent files to use, or None when there is none. Raises AgentFileError("agent_file_unreadable")
    when the directory cannot be listed, "agent_file_too_many" above MAX_FILES."""
    explicit = env.get("MEMVOY_AGENT_FILE")
    if explicit:
        return Found((explicit,), explicit, False)
    directory = agents_dir(env)
    wanted = env.get("MEMVOY_AGENT")
    if wanted and not AGENT_NAME.fullmatch(wanted):
        return None
    try:
        names = sorted(n for n in os.listdir(directory) if n.endswith(SUFFIX) and not n.startswith("."))
    except (FileNotFoundError, NotADirectoryError):
        return None
    except OSError as exc:
        raise AgentFileError("agent_file_unreadable") from exc
    if not names or (wanted and wanted + SUFFIX not in names):
        return None  # none, or MEMVOY_AGENT names a file that is not there: use the environment
    if len(names) > MAX_FILES:
        raise AgentFileError("agent_file_too_many")
    paths = tuple(os.path.join(directory, n) for n in names)
    if wanted:
        default: str | None = os.path.join(directory, wanted + SUFFIX)
    else:
        default = paths[0] if len(paths) == 1 else None
    return Found(paths, default, True)


def load(path: str, pinned_name: bool) -> AgentFile:
    """Read and check one agent file. `pinned_name`: the file's name must be `<agent>.json`."""
    try:
        fd = os.open(path, _FLAGS)
    except OSError as exc:
        raise AgentFileError("agent_file_unreadable") from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise AgentFileError("agent_file_unreadable")
        if hasattr(os, "getuid") and st.st_uid != os.getuid():
            raise AgentFileError("agent_file_owner")
        if st.st_mode & 0o077:
            raise AgentFileError("agent_file_permissions")
        if st.st_size > MAX_BYTES:
            raise AgentFileError("agent_file_malformed")
        data = os.read(fd, MAX_BYTES + 1)
    except OSError as exc:
        raise AgentFileError("agent_file_unreadable") from exc
    finally:
        os.close(fd)
    agent_file = parse(data)
    if pinned_name and os.path.basename(path) != agent_file.agent + SUFFIX:
        raise AgentFileError("agent_file_name_mismatch")
    return agent_file


def parse(data: bytes) -> AgentFile:
    """Strict parse of an agent file's bytes (also the enrolment answer)."""

    def no_duplicates(pairs: list[tuple[str, object]]) -> dict[str, object]:
        d = dict(pairs)
        if len(d) != len(pairs):
            raise ValueError("duplicate key")
        return d

    if len(data) > MAX_BYTES:
        raise AgentFileError("agent_file_malformed")
    try:
        doc = json.loads(data.decode("utf-8"), object_pairs_hook=no_duplicates)
    except ValueError as exc:  # UnicodeDecodeError, JSONDecodeError, a duplicate key
        raise AgentFileError("agent_file_malformed") from exc
    if not isinstance(doc, dict) or not set(_REQUIRED) <= doc.keys() <= set(_REQUIRED + _OPTIONAL):
        raise AgentFileError("agent_file_malformed")
    if type(doc["v"]) is not int or doc["v"] != VERSION:
        raise AgentFileError("agent_file_version")
    if not all(isinstance(doc[k], str) and doc[k] for k in ("agent", "endpoint", "token", "hmac_key")):
        raise AgentFileError("agent_file_malformed")
    if not AGENT_NAME.fullmatch(doc["agent"]):
        raise AgentFileError("agent_file_malformed")
    tls_ca = doc.get("tls_ca")
    if tls_ca is not None and not (isinstance(tls_ca, str) and _PEM_CERT in tls_ca):
        raise AgentFileError("agent_file_malformed")
    if tls_ca is not None:
        try:  # caught here, not as a transport error on every send (held and retried forever)
            ssl.create_default_context(cadata=tls_ca)
        except (ssl.SSLError, ValueError) as exc:
            raise AgentFileError("agent_file_malformed") from exc
    if "access_enforce" in doc and doc["access_enforce"] != "required":
        raise AgentFileError("agent_file_malformed")
    return AgentFile(
        agent=doc["agent"],
        endpoint=doc["endpoint"],
        token=doc["token"],
        hmac_key=doc["hmac_key"],
        tls_ca=tls_ca,
        access_enforce="access_enforce" in doc,
    )
