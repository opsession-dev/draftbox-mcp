"""Opt-in attachments and link targets (issue #13)."""

from __future__ import annotations

import ast
import io
from email.message import EmailMessage
from pathlib import Path

import pytest
from mcp import Client

from draftbox_mcp.audit import AuditLog
from draftbox_mcp.config import load_settings
from draftbox_mcp.content import extract_attachment, extract_links
from draftbox_mcp.imap import MailStore
from draftbox_mcp.server import create_server

SRC = Path(__file__).parent.parent / "src" / "draftbox_mcp"


def mail_with(content_type: str, payload: bytes, html: str = "<p>hi</p>") -> bytes:
    msg = EmailMessage()
    msg["From"], msg["To"], msg["Subject"] = "a@example.org", "me@example.com", "Doc"
    msg.set_content("text")
    msg.add_alternative(html, subtype="html")
    maintype, subtype = content_type.split("/")
    msg.add_attachment(payload, maintype=maintype, subtype=subtype, filename="file")
    return bytes(msg)


@pytest.mark.parametrize("content_type", ["application/pdf", "image/png", "image/jpeg", "image/gif", "image/webp"])
def test_allowed_types(content_type):
    _, kind, payload = extract_attachment(mail_with(content_type, b"data"), 1, 100)
    assert (kind, payload) == (content_type, b"data")


@pytest.mark.parametrize("content_type", ["image/svg+xml", "text/html", "application/zip", "application/x-msdownload"])
def test_disallowed_types(content_type):
    with pytest.raises(ValueError, match="not allowed"):
        extract_attachment(mail_with(content_type, b"<svg/>"), 1, 100)


def test_size_limit_and_index():
    raw = mail_with("application/pdf", b"x" * 101)
    with pytest.raises(ValueError, match="size limit"):
        extract_attachment(raw, 1, 100)
    with pytest.raises(ValueError, match="not found"):
        extract_attachment(raw, 2, 1000)


def test_links_are_cleaned_and_limited_to_http():
    html = '<a href="https://ex\u200bample.org/a">x</a><a href="javascript:alert(1)">y</a><a href="mailto:a@b">z</a>'
    assert extract_links(mail_with("application/pdf", b"x", html)) == ["https://example.org/a"]


@pytest.fixture
def make(base_env):
    def factory(raw, truncated=False, **env):
        settings = load_settings({**base_env, **{f"DRAFTBOX_{k.upper()}": v for k, v in env.items()}})
        store = MailStore(
            settings.imap, readable_patterns=("*",), drafts_mailbox=None, max_fetch_bytes=10**6, max_results=50
        )
        store.fetch_raw = lambda mailbox, uid: (raw, truncated)
        return create_server(settings, store=store, audit=AuditLog(stream=io.StringIO()), allow_in_process=True)

    return factory


async def test_tool_only_with_opt_in(make):
    raw = mail_with("application/pdf", b"%PDF")
    async with Client(make(raw)) as client:
        assert "read_attachment" not in {t.name for t in (await client.list_tools()).tools}
    async with Client(make(raw, allow_attachments="true")) as client:
        res = await client.call_tool("read_attachment", {"uid": 1, "index": 1})
    assert not res.is_error and "JVBERg==" in res.content[0].text


async def test_truncated_message_gives_no_partial_attachment(make):
    async with Client(make(mail_with("application/pdf", b"%PDF"), truncated=True, allow_attachments="true")) as client:
        res = await client.call_tool("read_attachment", {"uid": 1, "index": 1})
    assert res.is_error and "fetch limit" in res.content[0].text


async def test_read_message_links(make):
    raw = mail_with("application/pdf", b"x", '<a href="https://example.org/expose">E</a>')
    async with Client(make(raw)) as client:
        plain = await client.call_tool("read_message", {"uid": 1})
        linked = await client.call_tool("read_message", {"uid": 1, "include_links": True})
    assert "example.org/expose" not in plain.content[0].text and plain.structured_content["links"] == []
    assert linked.structured_content["links"] == ["https://example.org/expose"]
    assert linked.structured_content["links_complete"] is True
    assert "UNTRUSTED" in linked.content[0].text


def test_attachment_and_link_paths_are_read_only():
    # Extends the no-send guard: these paths must not write, flag, move or append.
    writes = {
        "append",
        "append_draft",
        "add_flags",
        "remove_flags",
        "set_flags",
        "move",
        "copy",
        "store",
        "create_folder",
        "delete_messages",
        "expunge",
        "uid_expunge",
        "send_message",
    }
    names = {"read_attachment", "extract_attachment", "extract_links", "read_message"}
    for path in (SRC / "server.py", SRC / "content.py"):
        for node in ast.walk(ast.parse(path.read_text())):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name in names:
                calls = {
                    n.func.attr
                    for n in ast.walk(node)
                    if isinstance(n, ast.Call)
                    and isinstance(n.func, ast.Attribute)
                    and isinstance(n.func.value, ast.Name)
                    and n.func.value.id in {"store", "client", "imap"}
                }
                assert not calls & writes, (node.name, calls & writes)
    assert "BODY.PEEK[" in (SRC / "imap.py").read_text()
