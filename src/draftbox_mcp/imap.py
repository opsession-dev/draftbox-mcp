"""IMAP access.

Design rules enforced here:

* Mailboxes are opened read-only (``EXAMINE``) and bodies are fetched with
  ``BODY.PEEK``, so reading never changes flags (no implicit ``\\Seen``).
* Writes are limited to: ``APPEND`` of a draft into the drafts mailbox, and -
  only when organizing is enabled - ``CREATE`` of a mailbox and ``MOVE`` of
  messages into mailboxes matching the configured organize patterns. Moving is
  the only place a mailbox is selected read-write.
* There is no code path for deleting messages or mailboxes, RENAME, or flag
  changes (the ``\\Deleted`` flag is only used as part of a MOVE fallback).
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
from imapclient.imapclient import DELETED, DRAFTS

from .config import KEYWORD_RE, ImapSettings

log = logging.getLogger(__name__)

DRAFT_FLAG = rb"\Draft"
SEEN_FLAG = rb"\Seen"
FALLBACK_DRAFT_NAMES = ("Drafts", "Entwürfe", "INBOX.Drafts", "INBOX.Entwürfe", "Draft", "INBOX/Drafts")
MAX_SEARCH_TERM = 200
MAX_MOVE_UIDS = 50
MAX_MAILBOX_NAME = 200
# Never valid as an organize target, whatever the patterns say.
PROTECTED_SPECIAL_USE = frozenset({"\\trash", "\\junk", "\\drafts", "\\sent", "\\all", "\\flagged"})
PROTECTED_NAMES = frozenset(
    {
        "trash",
        "papierkorb",
        "spam",
        "junk",
        "junk e-mail",
        "gelöscht",
        "gelöschte elemente",
        "gelöschte objekte",
        "deleted items",
        "deleted messages",
        "drafts",
        "entwürfe",
        "sent",
        "sent items",
        "sent messages",
        "gesendet",
        "gesendete elemente",
        "gesendete objekte",
    }
)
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
class MessageList:
    """One page of ``list_messages``.

    ``uidvalidity``/``uidnext`` are ``None`` if the server did not report them.
    A changed ``uidvalidity`` means all previously seen UIDs of the mailbox are void.
    """

    messages: list[MessageSummary]
    total: int
    uidvalidity: int | None
    uidnext: int | None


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
        organize_patterns: Sequence[str] = (),
        keyword_allowlist: Sequence[str] = (),
        ssl_context: ssl.SSLContext | None = None,
    ) -> None:
        self._settings = settings
        self._patterns = tuple(readable_patterns)
        self._organize_patterns = tuple(organize_patterns)
        if any(not isinstance(word, str) or not KEYWORD_RE.fullmatch(word) for word in keyword_allowlist):
            raise ValueError("keyword_allowlist must contain lowercase keyword atoms")
        self._keyword_allowlist = frozenset(keyword_allowlist)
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

    def _examine(self, client: IMAPClient, mailbox: str) -> dict:
        self._require_readable(mailbox)
        try:
            return client.select_folder(mailbox, readonly=True)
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

    def list_messages(
        self,
        mailbox: str,
        flt: SearchFilter,
        limit: int,
        *,
        uid_min: int | None = None,
        uid_max: int | None = None,
        order: str = "newest",
    ) -> MessageList:
        """Return up to ``limit`` matching messages in ``order`` and the total match count.

        ``uid_min``/``uid_max`` restrict the result to that UID range (both inclusive).
        Page through a mailbox with ``uid_max = min(uid) - 1`` (newest first) or poll
        for new mail with ``uid_min = uidnext`` of the previous call.
        """
        if uid_min is not None and (not isinstance(uid_min, int) or isinstance(uid_min, bool) or uid_min < 1):
            raise MailStoreError("uid_min must be a positive integer")
        if uid_max is not None and (not isinstance(uid_max, int) or isinstance(uid_max, bool) or uid_max < 1):
            raise MailStoreError("uid_max must be a positive integer")
        if uid_min is not None and uid_max is not None and uid_min > uid_max:
            raise MailStoreError("uid_min must be less than or equal to uid_max")
        if order not in {"newest", "oldest"}:
            raise MailStoreError("order must be newest or oldest")
        limit = max(1, min(limit, self.max_results))
        criteria, charset = build_search_criteria(flt)
        with self._connect() as client:
            status = self._examine(client, mailbox)
            validity = _status_int(status, b"UIDVALIDITY")
            next_uid = _status_int(status, b"UIDNEXT")
            lowest, highest = uid_min or 1, uid_max
            if uid_min is not None or uid_max is not None:
                criteria += ["UID", f"{lowest}:{highest or '*'}"]
            uids = client.search(criteria, charset=charset)
            # "n:*" always includes the highest UID, even if it is below n (RFC 3501 6.4.8).
            uids = [u for u in uids if u >= lowest and (highest is None or u <= highest)]
            uids.sort(reverse=order == "newest")
            total = len(uids)
            selected = uids[:limit]
            if not selected:
                return MessageList([], total, validity, next_uid)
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
        return MessageList(out, total, validity, next_uid)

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

    # -- opt-in organize operations ----------------------------------------

    @property
    def organize_enabled(self) -> bool:
        return bool(self._organize_patterns)

    def _check_organize_target(self, name: str, flags: Sequence[bytes | str] = ()) -> None:
        if not self.organize_enabled:
            raise MailStoreError("organizing is disabled (DRAFTBOX_ALLOW_ORGANIZE)")
        if not name or len(name) > MAX_MAILBOX_NAME or any(c in name for c in "\r\n\x00*%"):
            raise MailStoreError("invalid mailbox name")
        if name.upper() == "INBOX":
            raise MailStoreError("INBOX is not a valid organize target")
        special = {_flag_str(f).lower() for f in flags}
        if special & PROTECTED_SPECIAL_USE or _last_segment(name) in PROTECTED_NAMES:
            raise MailStoreError(f"{name!r} is a protected mailbox (trash, spam, drafts, sent, ...)")
        if not any(fnmatch.fnmatchcase(name, p) for p in self._organize_patterns):
            raise MailStoreError(
                f"{name!r} is outside the allowed organize area ({', '.join(self._organize_patterns)})"
            )

    def create_mailbox(self, name: str) -> str:
        """Create (and subscribe) a mailbox inside the allowed organize area."""
        name = name.strip() if isinstance(name, str) else ""
        self._check_organize_target(name)
        with self._connect() as client:
            existing = {str(n) for _f, _d, n in client.list_folders()}
            if name in existing:
                raise MailStoreError(f"mailbox {name!r} already exists")
            client.create_folder(name)
            with contextlib.suppress(IMAPClientError):
                client.subscribe_folder(name)
        return name

    def move_messages(self, mailbox: str, uids: Sequence[int], target: str) -> int:
        """Move messages into an existing mailbox inside the allowed organize area.

        Flags (including \\Seen) are preserved. Nothing is ever deleted: without
        the MOVE extension the fallback is COPY + \\Deleted + UID EXPUNGE of exactly
        these UIDs, and servers without UIDPLUS are refused.
        """
        clean = sorted({u for u in uids if isinstance(u, int) and not isinstance(u, bool) and u > 0})
        if not clean or len(clean) != len(list(uids)):
            raise MailStoreError("uids must be distinct positive integers")
        if len(clean) > MAX_MOVE_UIDS:
            raise MailStoreError(f"at most {MAX_MOVE_UIDS} messages per call")
        if target == mailbox:
            raise MailStoreError("source and target are the same mailbox")
        self._require_readable(mailbox)
        if not self.is_readable(target):
            raise MailStoreError(f"target {target!r} is not readable (see DRAFTBOX_READABLE_MAILBOXES)")
        with self._connect() as client:
            folders = {str(n): flags for flags, _d, n in client.list_folders()}
            if target not in folders:
                raise MailStoreError(f"target mailbox {target!r} does not exist (create it first)")
            self._check_organize_target(target, folders[target])
            if mailbox not in folders:
                raise MailStoreError(f"mailbox {mailbox!r} does not exist")
            # The only read-write select in this module.
            client.select_folder(mailbox, readonly=False)
            found = set(client.fetch(clean, [b"FLAGS"]))
            missing = [u for u in clean if u not in found]
            if missing:
                raise MailStoreError(f"message(s) not found in {mailbox!r}: {missing}")
            if client.has_capability("MOVE"):
                client.move(clean, target)
            elif client.has_capability("UIDPLUS"):
                client.copy(clean, target)
                client.add_flags(clean, [DELETED], silent=True)
                client.uid_expunge(clean)
            else:
                raise MailStoreError("server supports neither MOVE nor UIDPLUS; refusing to move safely")
        return len(clean)

    @property
    def keywords_enabled(self) -> bool:
        return bool(self._keyword_allowlist)

    def set_keyword(self, mailbox: str, uid: int, keyword: str, *, enabled: bool = True) -> None:
        """Set or remove one configured IMAP keyword, leaving system flags alone."""
        if not self.keywords_enabled:
            raise MailStoreError("keyword tagging is disabled (DRAFTBOX_ALLOW_KEYWORDS)")
        if keyword not in self._keyword_allowlist:
            raise MailStoreError("keyword is not in DRAFTBOX_KEYWORD_ALLOWLIST")
        if not isinstance(uid, int) or isinstance(uid, bool) or uid <= 0:
            raise MailStoreError("uid must be a positive integer")
        if _last_segment(mailbox) in PROTECTED_NAMES:
            raise MailStoreError("keyword tagging is not allowed in protected mailboxes")
        with self._connect() as client:
            self._require_readable(mailbox)
            # Same protection as organize: also refuse folders the server marks as
            # \Trash, \Junk, \Sent, \Drafts, \All or \Flagged, whatever their name.
            listed = [f for f, _d, name in client.list_folders("", mailbox) if str(name) == mailbox]
            if not listed:
                raise MailStoreError(f"mailbox {mailbox!r} does not exist")
            if {_flag_str(f).lower() for f in listed[0]} & PROTECTED_SPECIAL_USE:
                raise MailStoreError("keyword tagging is not allowed in protected mailboxes")
            flags = client.select_folder(mailbox, readonly=False).get(b"PERMANENTFLAGS", ())
            if b"\\*" not in flags and "\\*" not in flags:
                raise MailStoreError("server does not allow permanent keywords")
            if uid not in client.fetch([uid], [b"UID"]):
                raise MailStoreError(f"message {uid} not found in {mailbox!r}")
            if enabled:
                client.add_flags([uid], [keyword.encode("ascii")], silent=True)
            else:
                client.remove_flags([uid], [keyword.encode("ascii")], silent=True)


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


def _last_segment(name: str) -> str:
    for sep in ("/", "."):
        name = name.rsplit(sep, 1)[-1]
    return name.strip().lower()


def _safe_logout(client: IMAPClient) -> None:
    try:
        client.logout()
    except Exception:
        with contextlib.suppress(Exception):
            client.shutdown()


def _status_int(status: dict, key: bytes) -> int | None:
    value = status.get(key, status.get(key.decode()))
    try:
        number = int(value)
    except (TypeError, ValueError):
        return None
    return number if number > 0 else None
