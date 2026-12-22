"""Opt-in attachments and link targets (issue #13)."""

from __future__ import annotations

import base64
import io
from email.message import EmailMessage

import jsonschema
import pytest
from mcp import Client

from draftbox_mcp.audit import AuditLog
from draftbox_mcp.config import load_settings
from draftbox_mcp.content import extract_attachment, extract_links
from draftbox_mcp.imap import MailStore
from draftbox_mcp.server import create_server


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
    html = (
        '<a href=" https://ex\u200bample.org/a\t ">x</a><a href="javascript:alert(1)">y</a>'
        '<a href="mailto:a@b">z</a><a href="https://example.org/with space">s</a>'
    )
    links, complete = extract_links(mail_with("application/pdf", b"x", html))
    assert links == ["https://example.org/a", "https://example.org/with space"] and complete


def test_links_incomplete_when_capped_or_unparsable():
    html = "".join(f'<a href="https://example.org/{i}">x</a>' for i in range(201))
    links, complete = extract_links(mail_with("application/pdf", b"x", html))
    assert len(links) == 200 and not complete
    assert extract_links(b"\xff" * 10) in (([], True), ([], False))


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


@pytest.mark.parametrize("kind", ["application/pdf", "image/png"])
async def test_attachment_structured_content_matches_text_and_schema(make, kind):
    payload = b"\x00binary\xff"
    async with Client(make(mail_with(kind, payload), allow_attachments="true")) as client:
        tool = next(t for t in (await client.list_tools()).tools if t.name == "read_attachment")
        result = await client.call_tool("read_attachment", {"uid": 42, "index": 1})
    assert not result.is_error
    data = result.structured_content
    jsonschema.validate(data, tool.output_schema)
    encoded = base64.b64encode(payload).decode("ascii")
    assert data == {
        "schema_version": 1,
        "untrusted": True,
        "uid": 42,
        "mailbox": "INBOX",
        "index": 1,
        "filename": "file",
        "content_type": kind,
        "size": len(payload),
        "base64": encoded,
    }
    text = result.content[0].text
    assert "UNTRUSTED" in text
    assert text.endswith(f"Content-Type: {kind}\nSize: {len(payload)}\nBase64 (untrusted content): {encoded}")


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


@pytest.mark.integration
async def test_attachment_matches_message_over_imap(admin, make_settings, make_store):
    payload = b"%PDF-1.7\nSynthetic\n%%EOF"
    admin.append("INBOX", mail_with("application/pdf", payload))
    admin.select_folder("INBOX")
    uid = admin.search("ALL")[0]
    settings = make_settings(allow_attachments="true")
    server = create_server(
        settings, store=make_store(settings), audit=AuditLog(stream=io.StringIO()), allow_in_process=True
    )
    async with Client(server) as client:
        schemas = {tool.name: tool.output_schema for tool in (await client.list_tools()).tools}
        message = await client.call_tool("read_message", {"uid": uid})
        record = message.structured_content["attachments"][0]
        attachment = await client.call_tool("read_attachment", {"uid": uid, "index": record["index"]})
    data = attachment.structured_content
    jsonschema.validate(data, schemas["read_attachment"])
    assert data["untrusted"] is True and data["schema_version"] == 1
    assert (data["mailbox"], data["uid"]) == ("INBOX", uid)
    assert all(data[key] == value for key, value in record.items())
    assert base64.b64decode(data["base64"], validate=True) == payload
    assert b"\\Seen" not in admin.get_flags([uid])[uid]
