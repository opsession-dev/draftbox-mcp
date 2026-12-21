"""UID range paging for list_messages (issue #12)."""

from __future__ import annotations

import contextlib
import io

import pytest
from mcp import Client

from conftest import make_mail
from draftbox_mcp.audit import AuditLog
from draftbox_mcp.config import load_settings
from draftbox_mcp.imap import MailStore, MailStoreError, SearchFilter
from draftbox_mcp.server import create_server


class FakeClient:
    def __init__(self, uids, status):
        self.uids, self.status, self.criteria = uids, status, None

    def select_folder(self, mailbox, readonly):
        assert readonly
        return self.status

    def search(self, criteria, charset=None):
        self.criteria = criteria
        return list(self.uids)

    def fetch(self, uids, fields):
        header = b"BODY[HEADER.FIELDS (FROM TO SUBJECT DATE)]"
        return {u: {header: b"Subject: m\r\n\r\n", b"FLAGS": ()} for u in uids}


@pytest.fixture
def store(base_env):
    settings = load_settings(base_env)
    return MailStore(
        settings.imap, readable_patterns=("*",), drafts_mailbox=None, max_fetch_bytes=10**6, max_results=50
    )


def fake(store, monkeypatch, uids, status=None):
    client = FakeClient(uids, {b"UIDVALIDITY": 7, b"UIDNEXT": 101} if status is None else status)
    monkeypatch.setattr(store, "_connect", lambda: contextlib.nullcontext(client))
    return client


@pytest.mark.parametrize(
    ("kwargs", "match"),
    [
        ({"uid_min": 0}, "uid_min"),
        ({"uid_max": 0}, "uid_max"),
        ({"uid_min": True}, "uid_min"),
        ({"uid_min": 5, "uid_max": 4}, "less than or equal"),
        ({"order": "random"}, "order"),
    ],
)
def test_invalid_paging_arguments(store, kwargs, match):
    with pytest.raises(MailStoreError, match=match):
        store.list_messages("INBOX", SearchFilter(), 10, **kwargs)


def test_uid_min_above_highest_uid_returns_nothing(store, monkeypatch):
    # Servers answer "UID 101:*" with the highest UID (100) even though it is below 101.
    client = fake(store, monkeypatch, [100])
    page = store.list_messages("INBOX", SearchFilter(), 10, uid_min=101)
    assert page.messages == [] and page.total == 0
    assert client.criteria[-2:] == ["UID", "101:*"]
    assert (page.uidvalidity, page.uidnext) == (7, 101)


def test_range_and_order(store, monkeypatch):
    fake(store, monkeypatch, [3, 9, 5, 7, 1, 11])
    newest = store.list_messages("INBOX", SearchFilter(), 2, uid_min=3, uid_max=9)
    assert [m.uid for m in newest.messages] == [9, 7] and newest.total == 4
    oldest = store.list_messages("INBOX", SearchFilter(), 2, uid_min=3, uid_max=9, order="oldest")
    assert [m.uid for m in oldest.messages] == [3, 5]


def test_missing_status_is_none(store, monkeypatch):
    fake(store, monkeypatch, [], status={})
    page = store.list_messages("INBOX", SearchFilter(), 10)
    assert page.uidvalidity is None and page.uidnext is None


async def test_text_keeps_first_line_and_reports_unknown(store, monkeypatch, base_env):
    fake(store, monkeypatch, [], status={})
    server = create_server(
        load_settings(base_env), store=store, audit=AuditLog(stream=io.StringIO()), allow_in_process=True
    )
    async with Client(server) as client:
        res = await client.call_tool("list_messages", {"uid_min": 5})
    assert res.content[0].text == "No matching messages in 'INBOX'.\nUIDVALIDITY unknown; UIDNEXT unknown."


@pytest.mark.integration
async def test_walk_250_messages_in_pages_of_50(make_settings, make_store, admin):
    for i in range(250):
        admin.append("INBOX", make_mail(subject=f"m{i}", message_id=f"<p{i}@example.org>"))
    settings = make_settings()
    store = make_store(settings)
    seen, uid_max = [], None
    while True:
        page = store.list_messages("INBOX", SearchFilter(), 50, uid_max=uid_max)
        if not page.messages:
            break
        uids = [m.uid for m in page.messages]
        assert len(uids) <= 50 and uids == sorted(uids, reverse=True)
        seen += uids
        uid_max = min(uids) - 1
        if uid_max < 1:
            break
    assert len(seen) == 250 and len(set(seen)) == 250
    first = store.list_messages("INBOX", SearchFilter(), 50)
    assert first.uidvalidity and first.uidnext == max(seen) + 1
    assert store.list_messages("INBOX", SearchFilter(), 50, uid_min=first.uidnext).messages == []
