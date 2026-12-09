"""IMAP access.

Design rules enforced here:

* Mailboxes are only ever opened read-only (``EXAMINE``) and bodies are fetched
  with ``BODY.PEEK``, so reading never changes flags (no implicit ``\\Seen``).
* The only write operation that exists is ``APPEND`` of a draft into the drafts
  mailbox. There is no code path for STORE, COPY, MOVE, EXPUNGE, DELETE, CREATE
  or RENAME.
* There is no SMTP code at all.
"""

from __future__ import annotations

import contextlib
import fnmatch
import logging
import ssl
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import date
from email import policy
from email.parser import BytesHeaderParser

from imapclient import IMAPClient
from imapclient.exceptions import IMAPClientError, LoginError
from imapclient.imapclient import DRAFTS

from .config import ImapSettings

log = logging.getLogger(__name__)

DRAFT_FLAG = rb"\Draft"
SEEN_FLAG = rb"\Seen"
FALLBACK_DRAFT_NAMES = ("Drafts", "Entwürfe", "INBOX.Drafts", "INBOX.Entwürfe", "Draft", "INBOX/Drafts")
MAX_SEARCH_TERM = 200
_LIST_HEADER_FIELDS = b"BODY.PEEK[HEADER.FIELDS (FROM TO SUBJECT DATE)]"


class MailStoreError(Exception):
    """An expected failure with a message that is safe to show to the agent."""


@dataclass(frozen=True)
class MailboxInfo:
    name: str
    flags: tuple[str, ...]


@dataclass(frozen=True)
class MessageSummary:
    uid: int
    date: str
    sender: str
    to: str
    subject: str
    seen: bool
    size: int


@dataclass(frozen=True)
class SearchFilter:
    unread_only: bool = False
    since: date | None = None
    before: date | None = None
    from_contains: str | None = None
    subject_contains: str | None = None
    text_contains: str | None = None


def _check_term(name: str, value: str | None) -> str | None:
    if value is None:
        return None
    value = value.strip()
    if not value:
        return None
    if len(value) > MAX_SEARCH_TERM:
        raise MailStoreError(f"{name} is too long (max {MAX_SEARCH_TERM} characters)")
    if any(c in value for c in "\r\n\x00"):
        raise MailStoreError(f"{name} must not contain line breaks")
    return value


def build_search_criteria(f: SearchFilter) -> tuple[list, str | None]:
    criteria: list = ["NOT", "DELETED"]
    if f.unread_only:
        criteria.append("UNSEEN")
    if f.since:
        criteria += ["SINCE", f.since]
    if f.before:
        criteria += ["BEFORE", f.before]
    needs_utf8 = False
    for key, name, value in (
        ("FROM", "from_contains", f.from_contains),
        ("SUBJECT", "subject_contains", f.subject_contains),
        ("TEXT", "text_contains", f.text_contains),
    ):
        term = _check_term(name, value)
        if term is not None:
            criteria += [key, term]
            needs_utf8 = needs_utf8 or not term.isascii()
    return criteria, ("UTF-8" if needs_utf8 else None)


def _flag_str(flag: bytes | str) -> str:
    return flag.decode("ascii", "replace") if isinstance(flag, bytes) else str(flag)


def _find_key(data: dict, prefix: bytes) -> bytes | None:
    for key in data:
        if isinstance(key, bytes) and key.startswith(prefix):
            return data[key]
    return None


class MailStore:
    def __init__(
        self,
        settings: ImapSettings,
        *,
        readable_patterns: Sequence[str],
        drafts_mailbox: str | None,
        max_fetch_bytes: int,
        max_results: int,
        ssl_context: ssl.SSLContext | None = None,
    ) -> None:
        self._settings = settings
        self._patterns = tuple(readable_patterns)
        self._drafts_override = drafts_mailbox
        self._max_fetch = max_fetch_bytes
        self.max_results = max_results
        self._ssl_context = ssl_context or ssl.create_default_context()

    # -- connection -------------------------------------------------------

    @contextmanager
    def _connect(self) -> Iterator[IMAPClient]:
        s = self._settings
        try:
            client = IMAPClient(
                s.host,
                port=s.port,
                ssl=s.security == "ssl",
                ssl_context=self._ssl_context,
                timeout=s.timeout,
            )
        except (OSError, IMAPClientError) as exc:
            log.warning("IMAP connect failed: %s", exc)
            raise MailStoreError("cannot connect to the IMAP server") from exc
        try:
            if s.security == "starttls":
                client.starttls(self._ssl_context)
            client.login(s.user, s.password)
        except LoginError as exc:
            log.warning("IMAP login failed for configured user")
            _safe_logout(client)
            raise MailStoreError("IMAP login failed") from exc
        except (OSError, IMAPClientError, ssl.SSLError) as exc:
            log.warning("IMAP session setup failed: %s", exc)
            _safe_logout(client)
            raise MailStoreError("IMAP session setup failed") from exc
        try:
            yield client
        except (IMAPClientError, OSError) as exc:
            log.warning("IMAP command failed: %s", exc)
            raise MailStoreError("IMAP command failed") from exc
        finally:
            _safe_logout(client)

    # -- access control ---------------------------------------------------

    def is_readable(self, mailbox: str) -> bool:
        return any(fnmatch.fnmatchcase(mailbox, p) for p in self._patterns)

    def _require_readable(self, mailbox: str) -> None:
        if not mailbox or any(c in mailbox for c in "\r\n\x00"):
            raise MailStoreError("invalid mailbox name")
        if not self.is_readable(mailbox):
            raise MailStoreError(f"mailbox {mailbox!r} is not readable (see DRAFTBOX_READABLE_MAILBOXES)")

    def _examine(self, client: IMAPClient, mailbox: str) -> None:
        self._require_readable(mailbox)
        try:
            client.select_folder(mailbox, readonly=True)
        except IMAPClientError as exc:
            raise MailStoreError(f"mailbox {mailbox!r} does not exist or cannot be opened") from exc

    # -- read operations --------------------------------------------------

    def list_mailboxes(self) -> list[MailboxInfo]:
        with self._connect() as client:
            folders = client.list_folders()
        result = []
        for flags, _delim, name in folders:
            name = str(name)
            if self.is_readable(name):
                result.append(MailboxInfo(name, tuple(_flag_str(f) for f in flags)))
        return sorted(result, key=lambda m: (m.name != "INBOX", m.name.lower()))

    def list_messages(self, mailbox: str, flt: SearchFilter, limit: int) -> tuple[list[MessageSummary], int]:
        """Return the newest matching messages (newest first) and the total match count."""
        limit = max(1, min(limit, self.max_results))
        criteria, charset = build_search_criteria(flt)
        with self._connect() as client:
            self._examine(client, mailbox)
            uids = sorted(client.search(criteria, charset=charset), reverse=True)
            total = len(uids)
            selected = uids[:limit]
            if not selected:
                return [], total
            data = client.fetch(selected, [_LIST_HEADER_FIELDS, b"FLAGS", b"RFC822.SIZE"])
        parser = BytesHeaderParser(policy=policy.default)
        out = []
        for uid in selected:
            item = data.get(uid)
            if not item:
                continue
            headers = _parse_list_headers(parser, _find_key(item, b"BODY[HEADER") or b"")
            flags = item.get(b"FLAGS", ())
            out.append(
                MessageSummary(
                    uid=uid,
                    date=headers.get("Date", ""),
                    sender=headers.get("From", ""),
                    to=headers.get("To", ""),
                    subject=headers.get("Subject", ""),
                    seen=SEEN_FLAG in flags,
                    size=int(item.get(b"RFC822.SIZE", 0) or 0),
                )
            )
        return out, total

    def fetch_raw(self, mailbox: str, uid: int) -> tuple[bytes, bool]:
        """Fetch a full message without marking it as read.

        Returns ``(raw_bytes, truncated)``; messages larger than ``max_fetch_bytes``
        are fetched partially.
        """
        if not isinstance(uid, int) or uid <= 0:
            raise MailStoreError("uid must be a positive integer")
        with self._connect() as client:
            self._examine(client, mailbox)
            meta = client.fetch([uid], [b"RFC822.SIZE"])
            if uid not in meta:
                raise MailStoreError(f"message {uid} not found in {mailbox!r}")
            size = int(meta[uid].get(b"RFC822.SIZE", 0) or 0)
            truncated = size > self._max_fetch
            item_name = f"BODY.PEEK[]<0.{self._max_fetch}>" if truncated else "BODY.PEEK[]"
            data = client.fetch([uid], [item_name.encode()])
        raw = _find_key(data.get(uid, {}), b"BODY[]")
        if raw is None:
            raise MailStoreError(f"message {uid} could not be fetched")
        return bytes(raw), truncated

    # -- the single write operation ---------------------------------------

    def _resolve_drafts(self, client: IMAPClient) -> str:
        names = {str(name) for _f, _d, name in client.list_folders()}
        if self._drafts_override:
            if self._drafts_override not in names:
                raise MailStoreError(f"configured drafts mailbox {self._drafts_override!r} does not exist")
            return self._drafts_override
        special = client.find_special_folder(DRAFTS)
        if special:
            return str(special)
        for candidate in FALLBACK_DRAFT_NAMES:
            if candidate in names:
                return candidate
        raise MailStoreError("no drafts mailbox found; set DRAFTBOX_DRAFTS_MAILBOX")

    def append_draft(self, raw: bytes) -> str:
        """Store a draft in the drafts mailbox. Returns the mailbox name."""
        with self._connect() as client:
            mailbox = self._resolve_drafts(client)
            client.append(mailbox, raw, flags=(DRAFT_FLAG, SEEN_FLAG))
        return mailbox


def _parse_list_headers(parser: BytesHeaderParser, raw: bytes) -> dict[str, str]:
    out: dict[str, str] = {}
    try:
        msg = parser.parsebytes(raw)
    except Exception:
        return out
    for name in ("Date", "From", "To", "Subject"):
        try:
            value = msg.get(name)
        except Exception:
            value = None
        if value is not None:
            out[name] = " ".join(str(value).split())
    return out


def _safe_logout(client: IMAPClient) -> None:
    try:
        client.logout()
    except Exception:
        with contextlib.suppress(Exception):
            client.shutdown()
