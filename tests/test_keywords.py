from contextlib import contextmanager

import pytest

from draftbox_mcp.config import ImapSettings
from draftbox_mcp.imap import MailStore, MailStoreError


class FakeClient:
    def __init__(self, permanent=(b"\\*",), special=()):
        self.permanent = permanent
        self.special = special
        self.writes = []

    def list_folders(self, _directory, pattern):
        return [(self.special, b"/", pattern)]

    def select_folder(self, _mailbox, readonly):
        assert readonly is False
        return {b"PERMANENTFLAGS": self.permanent}

    def fetch(self, uids, _fields):
        return {uid: {} for uid in uids if uid == 12}

    def add_flags(self, uids, flags, silent):
        self.writes.append(("add", uids, flags, silent))

    def remove_flags(self, uids, flags, silent):
        self.writes.append(("remove", uids, flags, silent))


def store_with(client):
    store = MailStore(
        ImapSettings("imap.example", 993, "user", "secret", "ssl", 10),
        readable_patterns=("INBOX",),
        drafts_mailbox=None,
        max_fetch_bytes=1000,
        max_results=50,
        keyword_allowlist=("processed",),
    )

    @contextmanager
    def connection():
        yield client

    store._connect = connection
    return store


def test_keyword_set_and_remove_are_allowlisted():
    client = FakeClient()
    store = store_with(client)
    store.set_keyword("INBOX", 12, "processed")
    store.set_keyword("INBOX", 12, "processed", enabled=False)
    assert client.writes == [
        ("add", [12], [b"processed"], True),
        ("remove", [12], [b"processed"], True),
    ]


@pytest.mark.parametrize("uid,keyword", [(0, "processed"), (12, "\\Seen"), (12, "unknown")])
def test_keyword_rejects_bad_uid_or_flag(uid, keyword):
    store = store_with(FakeClient())
    with pytest.raises(MailStoreError):
        store.set_keyword("INBOX", uid, keyword)


def test_keyword_requires_permanent_keyword_support():
    store = store_with(FakeClient(permanent=(b"\\Seen",)))
    with pytest.raises(MailStoreError, match="permanent keywords"):
        store.set_keyword("INBOX", 12, "processed")


@pytest.mark.parametrize("mailbox", ["Trash", "INBOX.Spam", "Drafts", "Sent"])
def test_keyword_refuses_protected_mailboxes(mailbox):
    store = store_with(FakeClient())
    with pytest.raises(MailStoreError, match="protected"):
        store.set_keyword(mailbox, 12, "processed")


def test_constructor_rejects_system_flags():
    with pytest.raises(ValueError, match="lowercase keyword atoms"):
        MailStore(
            ImapSettings("imap.example", 993, "user", "secret", "ssl", 10),
            readable_patterns=("*",),
            drafts_mailbox=None,
            max_fetch_bytes=1000,
            max_results=50,
            keyword_allowlist=("\\Deleted",),
        )


def test_keyword_requires_existing_message():
    store = store_with(FakeClient())
    with pytest.raises(MailStoreError, match="not found"):
        store.set_keyword("INBOX", 99, "processed")


@pytest.mark.parametrize("special", [b"\\Trash", b"\\Junk", b"\\Sent", b"\\All", b"\\Flagged"])
def test_keyword_refuses_special_use_folders_with_other_names(special):
    client = FakeClient(special=(b"\\HasNoChildren", special))
    store = store_with(client)
    store._patterns = ("*",)
    with pytest.raises(MailStoreError, match="protected"):
        store.set_keyword("Corbeille", 12, "processed")
    assert client.writes == []
