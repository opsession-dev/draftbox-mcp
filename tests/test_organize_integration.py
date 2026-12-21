"""Opt-in organize tools (create_mailbox, move_messages) against a real dovecot."""

from __future__ import annotations

import io
import json

import pytest
from imapclient import IMAPClient
from mcp import Client

from conftest import make_mail
from draftbox_mcp.audit import AuditLog
from draftbox_mcp.server import create_server

pytestmark = pytest.mark.integration

ORGANIZE = {"allow_organize": "true", "organize_targets": "Immobilien/*"}
# Since 0.3.0 only INBOX is readable by default. The move tests exercise the
# organize rules, so they make every mailbox readable to reach those checks.
MOVE = {**ORGANIZE, "readable_mailboxes": "*"}
KEYWORDS = {"allow_keywords": "true", "keyword_allowlist": "processed,follow-up"}


def text_of(result) -> str:
    return "\n".join(c.text for c in result.content if getattr(c, "type", "") == "text")


@pytest.fixture
def setup(make_settings, make_store, admin):
    def factory(**overrides):
        settings = make_settings(**overrides)
        stream = io.StringIO()
        return create_server(
            settings, store=make_store(settings), audit=AuditLog(stream=stream), allow_in_process=True
        ), stream

    return factory


def uids_in(admin, mailbox):
    admin.select_folder(mailbox, readonly=True)
    return admin.search("ALL")


async def test_tools_only_when_enabled(setup):
    server, _ = setup()
    async with Client(server) as client:
        names = {t.name for t in (await client.list_tools()).tools}
    assert "create_mailbox" not in names and "move_messages" not in names
    server, _ = setup(**ORGANIZE)
    async with Client(server) as client:
        names = {t.name for t in (await client.list_tools()).tools}
    assert {"create_mailbox", "move_messages"} <= names
    assert not any(w in n for n in names for w in ("send", "delete", "rename"))


async def test_keywords_write_only_user_keyword_and_preserve_seen(setup, admin):
    admin.append("INBOX", make_mail(subject="keyword test"))
    uid = uids_in(admin, "INBOX")[0]
    server, audit = setup(**KEYWORDS)
    async with Client(server) as client:
        assert "set_keyword" in {t.name for t in (await client.list_tools()).tools}
        result = await client.call_tool("set_keyword", {"uid": uid, "keyword": "processed"})
        assert not result.is_error, text_of(result)
        admin.select_folder("INBOX", readonly=True)
        flags = admin.fetch([uid], [b"FLAGS"])[uid][b"FLAGS"]
        assert b"processed" in flags and b"\\Seen" not in flags  # the write really happened
        result = await client.call_tool("set_keyword", {"uid": uid, "keyword": "processed", "enabled": False})
        assert not result.is_error, text_of(result)
        rejected = [
            await client.call_tool("set_keyword", {"uid": uid, "keyword": "urgent"}),
            await client.call_tool("set_keyword", {"uid": uid, "keyword": "processed", "mailbox": "Drafts"}),
        ]
        assert all(r.is_error for r in rejected)
    admin.select_folder("INBOX", readonly=True)
    flags = admin.fetch([uid], [b"FLAGS"])[uid][b"FLAGS"]
    assert b"\\Seen" not in flags and b"processed" not in flags and b"urgent" not in flags
    entries = [json.loads(line) for line in audit.getvalue().splitlines()]
    assert [e["outcome"] for e in entries] == ["ok", "ok", "rejected", "rejected"]
    assert all(e["tool"] == "set_keyword" for e in entries)


async def test_create_mailbox_rules(setup, admin):
    server, audit = setup(**ORGANIZE)
    async with Client(server) as client:
        ok = await client.call_tool("create_mailbox", {"name": "Immobilien/Makler"})
        assert not ok.is_error, text_of(ok)
        for bad, reason in [
            ("Privat", "outside"),
            ("Immobilien/Papierkorb", "protected"),
            ("Immobilien/Spam", "protected"),
            ("INBOX", "INBOX"),
            ("Immobilien/Makler", "already exists"),
            ("Immobilien/*", "invalid"),
        ]:
            res = await client.call_tool("create_mailbox", {"name": bad})
            assert res.is_error and reason in text_of(res), (bad, text_of(res))
    names = {n for _f, _d, n in admin.list_folders()}
    assert "Immobilien/Makler" in names and "Privat" not in names
    outcomes = [json.loads(line)["outcome"] for line in audit.getvalue().splitlines()]
    assert outcomes[0] == "ok" and set(outcomes[1:]) == {"rejected"}


async def test_move_preserves_flags(setup, admin):
    admin.create_folder("Immobilien/Makler")
    admin.append("INBOX", make_mail(subject="unread one", message_id="<a@x>"))
    admin.append("INBOX", make_mail(subject="read one", message_id="<b@x>"), flags=[b"\\Seen"])
    admin.append("INBOX", make_mail(subject="stays", message_id="<c@x>"))
    first, second, third = uids_in(admin, "INBOX")
    server, audit = setup(**MOVE)
    async with Client(server) as client:
        res = await client.call_tool("move_messages", {"uids": [first, second], "target": "Immobilien/Makler"})
    assert not res.is_error, text_of(res)
    assert uids_in(admin, "INBOX") == [third]
    moved = admin.fetch(uids_in(admin, "Immobilien/Makler"), ["FLAGS", "BODY.PEEK[HEADER.FIELDS (SUBJECT)]"])
    seen = {v[b"BODY[HEADER.FIELDS (SUBJECT)]"].decode().strip(): b"\\Seen" in v[b"FLAGS"] for v in moved.values()}
    assert seen == {"Subject: unread one": False, "Subject: read one": True}
    entry = json.loads(audit.getvalue().splitlines()[-1])
    assert entry["tool"] == "move_messages" and entry["uids"] == [first, second]


async def test_move_rejections_move_nothing(setup, admin):
    admin.create_folder("Immobilien/Makler")
    admin.create_folder("Immobilien/Spam")
    admin.create_folder("Privat")
    admin.append("INBOX", make_mail())
    [uid] = uids_in(admin, "INBOX")
    server, _ = setup(**MOVE)
    async with Client(server) as client:
        cases = [
            ({"uids": [uid], "target": "Privat"}, "outside"),
            ({"uids": [uid], "target": "Immobilien/Spam"}, "protected"),
            ({"uids": [uid], "target": "Drafts"}, "protected"),
            ({"uids": [uid], "target": "Immobilien/Neu"}, "does not exist"),
            ({"uids": [uid, 9999], "target": "Immobilien/Makler"}, "not found"),
            ({"uids": [uid, uid], "target": "Immobilien/Makler"}, "distinct"),
            ({"uids": [uid], "target": "INBOX"}, "same mailbox"),
        ]
        for args, reason in cases:
            res = await client.call_tool("move_messages", args)
            assert res.is_error and reason in text_of(res), (args, text_of(res))
    assert uids_in(admin, "INBOX") == [uid]


async def test_move_target_must_be_readable(setup, admin):
    admin.create_folder("Immobilien/Makler")
    admin.append("INBOX", make_mail())
    [uid] = uids_in(admin, "INBOX")
    server, _ = setup(**ORGANIZE, readable_mailboxes="INBOX")
    async with Client(server) as client:
        res = await client.call_tool("move_messages", {"uids": [uid], "target": "Immobilien/Makler"})
    assert res.is_error and "not readable" in text_of(res)


async def test_move_fallback_without_move_extension(setup, admin, monkeypatch):
    admin.create_folder("Immobilien/Makler")
    admin.append("INBOX", make_mail(message_id="<a@x>"))
    admin.append("INBOX", make_mail(message_id="<b@x>"))
    keep, move = uids_in(admin, "INBOX")
    original = IMAPClient.has_capability
    monkeypatch.setattr(IMAPClient, "has_capability", lambda self, cap: cap != "MOVE" and original(self, cap))
    server, _ = setup(**MOVE)
    async with Client(server) as client:
        res = await client.call_tool("move_messages", {"uids": [move], "target": "Immobilien/Makler"})
    assert not res.is_error, text_of(res)
    assert uids_in(admin, "INBOX") == [keep]
    assert len(uids_in(admin, "Immobilien/Makler")) == 1


async def test_move_refused_without_move_and_uidplus(setup, admin, monkeypatch):
    admin.create_folder("Immobilien/Makler")
    admin.append("INBOX", make_mail())
    [uid] = uids_in(admin, "INBOX")
    original = IMAPClient.has_capability
    monkeypatch.setattr(
        IMAPClient, "has_capability", lambda self, cap: cap not in ("MOVE", "UIDPLUS") and original(self, cap)
    )
    server, _ = setup(**MOVE)
    async with Client(server) as client:
        res = await client.call_tool("move_messages", {"uids": [uid], "target": "Immobilien/Makler"})
    assert res.is_error and "refusing" in text_of(res)
    assert uids_in(admin, "INBOX") == [uid]
    assert uids_in(admin, "Immobilien/Makler") == []
