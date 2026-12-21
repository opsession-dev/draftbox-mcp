"""Structured content for the read tools (issue #11)."""

from __future__ import annotations

import contextlib
import io

import jsonschema
import pytest
from mcp import Client

from conftest import make_mail
from draftbox_mcp.audit import AuditLog
from draftbox_mcp.config import load_settings
from draftbox_mcp.imap import MailboxInfo, MailStore
from draftbox_mcp.server import create_server
from test_paging import FakeClient

ZWSP = "\u200b"


@pytest.fixture
def store(base_env):
    settings = load_settings(base_env)
    return MailStore(
        settings.imap, readable_patterns=("*",), drafts_mailbox=None, max_fetch_bytes=10**6, max_results=50
    )


@pytest.fixture
def server(base_env, store):
    return create_server(
        load_settings(base_env), store=store, audit=AuditLog(stream=io.StringIO()), allow_in_process=True
    )


async def call(server, tool, args=None):
    async with Client(server) as client:
        schemas = {t.name: t.output_schema for t in (await client.list_tools()).tools}
        result = await client.call_tool(tool, args or {})
    assert not result.is_error, result.content
    jsonschema.validate(result.structured_content, schemas[tool])
    data = result.structured_content
    assert data["schema_version"] == 1 and data["untrusted"] is True
    return result.content[0].text, data


async def test_list_mailboxes(server, store, monkeypatch):
    monkeypatch.setattr(store, "list_mailboxes", lambda: [MailboxInfo(f"Sha{ZWSP}red\x07", ("\\Sent",))])
    text, data = await call(server, "list_mailboxes")
    assert "UNTRUSTED" in text
    assert data["mailboxes"] == [{"name": "Shared", "flags": ["\\Sent"]}]


async def test_list_messages_text_unchanged_and_fields_clean(server, store, monkeypatch):
    client = FakeClient([5], {b"UIDVALIDITY": 7, b"UIDNEXT": 6})
    header = b"BODY[HEADER.FIELDS (FROM TO SUBJECT DATE)]"
    client.fetch = lambda uids, fields: {
        5: {
            header: f"From: Al{ZWSP}ice <a@example.org>\r\nTo: me@example.com\r\nSubject: Hi{ZWSP}!\r\n"
            "Date: Wed, 09 Dec 2026 10:00:00 +0100\r\n\r\n".encode(),
            b"FLAGS": (),
        }
    }
    monkeypatch.setattr(store, "_connect", lambda: contextlib.nullcontext(client))
    text, data = await call(server, "list_messages")
    first, second, rest = text.split("\n", 2)
    assert first == "1 of 1 matching messages in 'INBOX' (newest first)."
    assert second == "UIDVALIDITY 7; UIDNEXT 6."
    assert "UNTRUSTED" in rest
    (message,) = data["messages"]
    assert message["subject"] == "Hi!" and message["from_name"] == "Alice" and message["from_addr"] == "a@example.org"
    assert message["date_iso"] == "2026-12-09T10:00:00+01:00"
    assert (data["uidvalidity"], data["uidnext"], data["total"], data["order"]) == (7, 6, 1, "newest")


async def test_list_messages_unknown_status(server, store, monkeypatch):
    monkeypatch.setattr(store, "_connect", lambda: contextlib.nullcontext(FakeClient([], {})))
    text, data = await call(server, "list_messages")
    assert text == "No matching messages in 'INBOX'.\nUIDVALIDITY unknown; UIDNEXT unknown."
    assert data["uidvalidity"] is None and data["messages"] == []


async def test_read_message(server, store, monkeypatch):
    raw = make_mail(subject=f"Sub{ZWSP}ject", body="Hello\x07\n")
    monkeypatch.setattr(store, "fetch_raw", lambda mailbox, uid: (raw, False))
    text, data = await call(server, "read_message", {"uid": 3})
    from draftbox_mcp.content import extract_readable, render_message

    expected = render_message(3, "INBOX", extract_readable(raw, 50000), False)
    assert expected in text and text != expected  # unchanged rendering, fenced as a whole
    assert data["headers"]["Subject"] == "Subject" and data["body"].startswith("Hello")
    assert data["uid"] == 3 and data["attachments"] == [] and data["truncated"] is False


@pytest.mark.parametrize(
    ("value", "expected"),
    [("Wed, 09 Dec 2026 10:00:00 -0000", "2026-12-09T10:00:00"), ("not a date", None), ("", None)],
)
def test_iso_date(value, expected):
    from draftbox_mcp.server import _iso_date

    assert _iso_date(value) == expected
