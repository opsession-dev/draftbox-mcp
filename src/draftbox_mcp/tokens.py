"""Bearer tokens with per-client scopes (least privilege).

Each client gets its own token and a scope. A component that only imports mail
gets a ``read`` token and never sees the draft or organize tools.

Scopes:

- ``read``: ``list_mailboxes``, ``list_messages``, ``read_message``, ``read_attachment``
- ``draft``: ``read`` plus ``create_reply_draft`` and ``create_draft``
- ``organize``: ``read`` plus ``create_mailbox``, ``move_messages`` and ``set_keyword``
- ``all``: everything the server has enabled

A scope only *limits* a token. Tools that are disabled in the server
configuration (e.g. organizing) stay disabled for every token.
"""

from __future__ import annotations

import hmac
import re
from collections.abc import Iterable, Mapping
from contextvars import ContextVar
from dataclasses import dataclass
from pathlib import Path

READ = "read"
DRAFT = "draft"
ORGANIZE = "organize"

SCOPES: Mapping[str, frozenset[str]] = {
    "read": frozenset({READ}),
    "draft": frozenset({READ, DRAFT}),
    "organize": frozenset({READ, ORGANIZE}),
    "all": frozenset({READ, DRAFT, ORGANIZE}),
}

# Every tool must be listed here. create_server() refuses to start if a tool is
# missing, so a new tool cannot silently become available to read-only tokens.
TOOL_SCOPES: Mapping[str, str] = {
    "list_mailboxes": READ,
    "list_messages": READ,
    "read_message": READ,
    "read_attachment": READ,
    "create_reply_draft": DRAFT,
    "create_draft": DRAFT,
    "create_mailbox": ORGANIZE,
    "move_messages": ORGANIZE,
    "set_keyword": ORGANIZE,
}

# Name of the client that holds the single DRAFTBOX_AUTH_TOKEN_FILE token.
LEGACY_CLIENT = "default"

_TOKEN_FILE = re.compile(r"^(?P<client>[a-z0-9][a-z0-9_-]{0,31})\.(?P<scope>[a-z]+)$")


class TokenConfigError(ValueError):
    """Invalid token directory or token file."""


@dataclass(frozen=True)
class Client:
    """An authenticated caller. Holds no secret, so it is safe to log."""

    name: str
    scopes: frozenset[str]

    def may_use(self, tool: str) -> bool:
        scope = TOOL_SCOPES.get(tool)
        return scope is not None and scope in self.scopes


# The client of the MCP request being handled. Set by the server's scope
# middleware, read by the audit log. None for in-process use without HTTP.
current_client: ContextVar[Client | None] = ContextVar("draftbox_current_client", default=None)


class TokenRegistry:
    """Maps bearer tokens to clients. Never exposes a token in ``repr``."""

    def __init__(self, entries: Iterable[tuple[str, Client]]) -> None:
        self._entries: list[tuple[bytes, Client]] = []
        seen_tokens: set[str] = set()
        seen_names: set[str] = set()
        for token, client in entries:
            if token in seen_tokens:
                raise TokenConfigError(f"token of client {client.name!r} is also used by another client")
            if client.name in seen_names:
                raise TokenConfigError(f"client {client.name!r} is configured twice")
            seen_tokens.add(token)
            seen_names.add(client.name)
            self._entries.append((f"Bearer {token}".encode(), client))
        if not self._entries:
            raise TokenConfigError("no bearer token configured")

    @property
    def clients(self) -> tuple[Client, ...]:
        return tuple(client for _, client in self._entries)

    def lookup(self, authorization: bytes | str | None) -> Client | None:
        """Return the client for an ``Authorization`` header value, or ``None``.

        Compares against every token in constant time, so the response time
        does not reveal which token (or how much of it) matched.
        """
        if authorization is None:
            return None
        provided = authorization.encode() if isinstance(authorization, str) else authorization
        found: Client | None = None
        for expected, client in self._entries:
            if hmac.compare_digest(provided, expected):
                found = client
        return found

    def describe(self) -> str:
        return ", ".join(f"{c.name} ({'+'.join(sorted(c.scopes))})" for c in self.clients)

    def __repr__(self) -> str:
        return f"TokenRegistry({self.describe()})"


def check_token(token: str, where: str, min_length: int) -> str:
    if len(token) < min_length:
        raise TokenConfigError(f"{where}: token must be at least {min_length} characters (use: openssl rand -hex 32)")
    if any(ch.isspace() for ch in token):
        raise TokenConfigError(f"{where}: token must not contain whitespace")
    return token


def load_tokens_dir(path: str, min_length: int) -> list[tuple[str, Client]]:
    """Read one token per file named ``<client>.<scope>``, e.g. ``importer.read``.

    Hidden files (Kubernetes secret mounts add ``..data``) are ignored. Any other
    file that does not match the naming scheme is an error, so a typo cannot
    silently drop a token or grant the wrong scope.
    """
    directory = Path(path)
    if not directory.is_dir():
        raise TokenConfigError(f"token directory not found: {path}")
    entries: list[tuple[str, Client]] = []
    for item in sorted(directory.iterdir()):
        if item.name.startswith("."):
            continue
        match = _TOKEN_FILE.match(item.name)
        if not match or match["scope"] not in SCOPES:
            raise TokenConfigError(
                f"unexpected file in token directory: {item.name!r} "
                f"(expected <client>.<scope>, scope one of {', '.join(SCOPES)})"
            )
        if not item.is_file():
            raise TokenConfigError(f"not a regular file in token directory: {item.name!r}")
        try:
            token = item.read_text(encoding="utf-8").rstrip("\r\n")
        except OSError as exc:
            raise TokenConfigError(f"cannot read token file {item.name!r}: {exc.strerror}") from exc
        check_token(token, item.name, min_length)
        entries.append((token, Client(match["client"], SCOPES[match["scope"]])))
    if not entries:
        raise TokenConfigError(f"token directory contains no token files: {path}")
    return entries
