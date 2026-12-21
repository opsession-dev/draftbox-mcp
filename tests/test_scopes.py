"""Per-client tokens and scopes (least privilege)."""

from __future__ import annotations

import io
import json
from pathlib import Path

import httpx2
import pytest
from mcp import Client
from mcp.client.streamable_http import streamable_http_client

from conftest import TOKEN
from draftbox_mcp import server as server_module
from draftbox_mcp.audit import AuditLog
from draftbox_mcp.config import ConfigError, load_settings
from draftbox_mcp.server import create_app, create_server
from draftbox_mcp.tokens import TOOL_SCOPES
from test_http import _Server

READ_TOKEN = "r" * 40
DRAFT_TOKEN = "d" * 40
ORGANIZE_TOKEN = "o" * 40

READ_TOOLS = {"list_mailboxes", "list_messages", "read_message"}
DRAFT_TOOLS = {"create_reply_draft", "create_draft"}
ORGANIZE_TOOLS = {"create_mailbox", "move_messages"}


@pytest.fixture
def tokens_dir(tmp_path: Path) -> Path:
    d = tmp_path / "tokens"
    d.mkdir()
    (d / "importer.read").write_text(READ_TOKEN + "\n")
    (d / "assistant.draft").write_text(DRAFT_TOKEN)
    (d / "sorter.organize").write_text(ORGANIZE_TOKEN)
    return d


@pytest.fixture
def scoped_env(base_env, tokens_dir) -> dict[str, str]:
    env = {k: v for k, v in base_env.items() if k != "DRAFTBOX_AUTH_TOKEN_FILE"}
    return {
        **env,
        "DRAFTBOX_TOKENS_DIR": str(tokens_dir),
        "DRAFTBOX_ALLOWED_HOSTS": "127.0.0.1:*",
        # Enable every optional tool, so the scopes are what limits each token.
        "DRAFTBOX_NEW_DRAFT_ALLOWLIST": "bob@example.org",
        "DRAFTBOX_ALLOW_ORGANIZE": "true",
        "DRAFTBOX_ORGANIZE_TARGETS": "Immobilien/*",
    }


# --- configuration ---------------------------------------------------------


def test_legacy_token_has_all_scopes(base_env):
    s = load_settings(base_env)
    assert [(c.name, sorted(c.scopes)) for c in s.tokens.clients] == [("default", ["draft", "organize", "read"])]
    assert s.tokens.lookup(f"Bearer {TOKEN}").name == "default"


def test_tokens_dir_replaces_default_token_file(scoped_env):
    s = load_settings(scoped_env)
    assert {c.name for c in s.tokens.clients} == {"importer", "assistant", "sorter"}
    assert s.tokens.lookup(f"Bearer {READ_TOKEN}").scopes == {"read"}
    assert s.tokens.lookup(f"Bearer {DRAFT_TOKEN}").scopes == {"read", "draft"}
    assert s.tokens.lookup(f"Bearer {ORGANIZE_TOKEN}").scopes == {"read", "organize"}
    assert s.tokens.lookup(f"Bearer {TOKEN}") is None


def test_explicit_token_file_is_kept_next_to_tokens_dir(scoped_env, secret_files):
    s = load_settings({**scoped_env, "DRAFTBOX_AUTH_TOKEN_FILE": secret_files["DRAFTBOX_AUTH_TOKEN_FILE"]})
    assert s.tokens.lookup(f"Bearer {TOKEN}").name == "default"
    assert s.tokens.lookup(f"Bearer {READ_TOKEN}").name == "importer"


def test_tokens_not_in_repr(scoped_env):
    text = repr(load_settings(scoped_env))
    assert "importer (read)" in text
    for token in (READ_TOKEN, DRAFT_TOKEN, ORGANIZE_TOKEN):
        assert token not in text


def test_hidden_files_ignored(scoped_env, tokens_dir):
    (tokens_dir / "..data").mkdir()
    (tokens_dir / ".gitkeep").write_text("")
    assert len(load_settings(scoped_env).tokens.clients) == 3


@pytest.mark.parametrize("name", ["importer.write", "importer", "Upper.read", "importer.read.bak", "a b.read"])
def test_unexpected_token_file_refused(scoped_env, tokens_dir, name):
    (tokens_dir / name).write_text("x" * 40)
    with pytest.raises(ConfigError, match="unexpected file"):
        load_settings(scoped_env)


def test_short_scoped_token_refused(scoped_env, tokens_dir):
    (tokens_dir / "weak.read").write_text("short")
    with pytest.raises(ConfigError, match="at least"):
        load_settings(scoped_env)


def test_shared_token_refused(scoped_env, tokens_dir):
    (tokens_dir / "copy.all").write_text(READ_TOKEN)
    with pytest.raises(ConfigError, match="also used"):
        load_settings(scoped_env)


def test_client_configured_twice_refused(scoped_env, tokens_dir):
    (tokens_dir / "importer.draft").write_text("z" * 40)
    with pytest.raises(ConfigError, match="configured twice"):
        load_settings(scoped_env)


def test_empty_or_missing_tokens_dir_refused(scoped_env, tmp_path):
    empty = tmp_path / "empty"
    empty.mkdir()
    with pytest.raises(ConfigError, match="no token files"):
        load_settings({**scoped_env, "DRAFTBOX_TOKENS_DIR": str(empty)})
    with pytest.raises(ConfigError, match="not found"):
        load_settings({**scoped_env, "DRAFTBOX_TOKENS_DIR": str(tmp_path / "missing")})


# --- server ----------------------------------------------------------------


def test_every_tool_needs_a_scope(scoped_env, monkeypatch):
    monkeypatch.setattr(server_module, "TOOL_SCOPES", {k: v for k, v in TOOL_SCOPES.items() if k != "move_messages"})
    with pytest.raises(RuntimeError, match="move_messages"):
        create_server(load_settings(scoped_env), audit=AuditLog(stream=io.StringIO()))


@pytest.fixture
def scoped_app(scoped_env):
    settings = load_settings(scoped_env)
    stream = io.StringIO()
    server = create_server(settings, audit=AuditLog(stream=stream))
    with _Server(create_app(settings, server)) as url:
        yield url, stream


async def _tools(url: str, token: str) -> set[str]:
    async with (
        httpx2.AsyncClient(headers={"Authorization": f"Bearer {token}"}) as http,
        Client(streamable_http_client(f"{url}/mcp", http_client=http)) as client,
    ):
        return {t.name for t in (await client.list_tools()).tools}


@pytest.mark.parametrize(
    ("token", "expected"),
    [
        (READ_TOKEN, READ_TOOLS),
        (DRAFT_TOKEN, READ_TOOLS | DRAFT_TOOLS),
        (ORGANIZE_TOKEN, READ_TOOLS | ORGANIZE_TOOLS),
    ],
)
async def test_tool_list_follows_scope(scoped_app, token, expected):
    url, _ = scoped_app
    assert await _tools(url, token) == expected


@pytest.mark.parametrize(
    ("tool", "args"),
    [
        ("create_reply_draft", {"uid": 1, "body": "hi"}),
        ("create_draft", {"to": ["bob@example.org"], "subject": "s", "body": "b"}),
        ("create_mailbox", {"name": "Immobilien/X"}),
        ("move_messages", {"uids": [1], "target": "Immobilien/X"}),
    ],
)
async def test_read_token_cannot_call_write_tools(scoped_app, tool, args):
    url, stream = scoped_app
    async with (
        httpx2.AsyncClient(headers={"Authorization": f"Bearer {READ_TOKEN}"}) as http,
        Client(streamable_http_client(f"{url}/mcp", http_client=http)) as client,
    ):
        res = await client.call_tool(tool, args)
    assert res.is_error
    assert "not available for this token" in res.content[0].text
    entries = [json.loads(line) for line in stream.getvalue().splitlines()]
    assert entries[-1] == {**entries[-1], "client": "importer", "tool": tool, "outcome": "denied"}
    assert READ_TOKEN not in stream.getvalue()


async def test_draft_token_cannot_organize(scoped_app):
    url, _ = scoped_app
    async with (
        httpx2.AsyncClient(headers={"Authorization": f"Bearer {DRAFT_TOKEN}"}) as http,
        Client(streamable_http_client(f"{url}/mcp", http_client=http)) as client,
    ):
        res = await client.call_tool("move_messages", {"uids": [1], "target": "Immobilien/X"})
    assert res.is_error and "not available" in res.content[0].text


async def test_scope_check_runs_before_argument_check(scoped_app):
    url, _ = scoped_app
    async with (
        httpx2.AsyncClient(headers={"Authorization": f"Bearer {READ_TOKEN}"}) as http,
        Client(streamable_http_client(f"{url}/mcp", http_client=http)) as client,
    ):
        res = await client.call_tool("create_reply_draft", {"uid": 1, "body": "hi", "bcc": "x@evil.example"})
    assert res.is_error and "not available" in res.content[0].text
    assert "Allowed:" not in res.content[0].text


async def test_in_process_calls_get_nothing_unless_allowed(scoped_env):
    settings = load_settings(scoped_env)
    closed = create_server(settings, audit=AuditLog(stream=io.StringIO()))
    async with Client(closed) as client:
        assert (await client.list_tools()).tools == []
        res = await client.call_tool("create_draft", {"to": ["bob@example.org"], "subject": "s", "body": "b"})
    assert res.is_error and "not available" in res.content[0].text
    opened = create_server(settings, audit=AuditLog(stream=io.StringIO()), allow_in_process=True)
    async with Client(opened) as client:
        assert {t.name for t in (await client.list_tools()).tools} == READ_TOOLS | DRAFT_TOOLS | ORGANIZE_TOOLS


@pytest.mark.parametrize("token", ["x" * 40, READ_TOKEN[:-1], TOKEN])
def test_unknown_token_gets_401(scoped_app, token):
    import httpx

    url, _ = scoped_app
    r = httpx.post(
        f"{url}/mcp", headers={"Authorization": f"Bearer {token}"}, json={"jsonrpc": "2.0", "id": 1, "method": "ping"}
    )
    assert r.status_code == 401


async def test_legacy_token_lists_every_enabled_tool(scoped_env, secret_files):
    settings = load_settings({**scoped_env, "DRAFTBOX_AUTH_TOKEN_FILE": secret_files["DRAFTBOX_AUTH_TOKEN_FILE"]})
    server = create_server(settings, audit=AuditLog(stream=io.StringIO()))
    with _Server(create_app(settings, server)) as url:
        assert await _tools(url, TOKEN) == READ_TOOLS | DRAFT_TOOLS | ORGANIZE_TOOLS
        assert await _tools(url, READ_TOKEN) == READ_TOOLS


async def test_unknown_tool_name_is_not_audited(scoped_app):
    url, stream = scoped_app
    async with (
        httpx2.AsyncClient(headers={"Authorization": f"Bearer {READ_TOKEN}"}) as http,
        Client(streamable_http_client(f"{url}/mcp", http_client=http)) as client,
    ):
        res = await client.call_tool("x" * 5000, {})
    assert res.is_error
    assert "x" * 100 not in stream.getvalue()


def test_legacy_token_with_whitespace_refused(base_env, tmp_path):
    (tmp_path / "spaced").write_text("a" * 20 + " " + "b" * 20)
    with pytest.raises(ConfigError, match="whitespace"):
        load_settings({**base_env, "DRAFTBOX_AUTH_TOKEN_FILE": str(tmp_path / "spaced")})


@pytest.mark.integration
async def test_read_token_reads_and_audit_names_client(make_settings, make_store, admin, tokens_dir):
    from conftest import make_mail

    admin.append("INBOX", make_mail(subject="Scoped read"))
    settings = make_settings(tokens_dir=str(tokens_dir))
    stream = io.StringIO()
    server = create_server(settings, store=make_store(settings), audit=AuditLog(stream=stream))
    with _Server(create_app(settings, server)) as url:
        async with (
            httpx2.AsyncClient(headers={"Authorization": f"Bearer {READ_TOKEN}"}) as http,
            Client(streamable_http_client(f"{url}/mcp", http_client=http)) as client,
        ):
            res = await client.call_tool("list_messages", {})
    assert not res.is_error and "Scoped read" in res.content[0].text
    entries = [json.loads(line) for line in stream.getvalue().splitlines()]
    assert entries[-1]["client"] == "importer" and entries[-1]["outcome"] == "ok"


def test_scope_mapping_is_pinned():
    # Every change to a tool's scope must show up as a diff here. Writing tools never get "read".
    assert dict(TOOL_SCOPES) == {
        "list_mailboxes": "read",
        "list_messages": "read",
        "read_message": "read",
        "read_attachment": "read",
        "create_reply_draft": "draft",
        "create_draft": "draft",
        "create_mailbox": "organize",
        "move_messages": "organize",
        "set_keyword": "organize",
    }
