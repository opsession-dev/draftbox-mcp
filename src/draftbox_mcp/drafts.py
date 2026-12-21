"""Building draft messages.

The agent never chooses raw headers. For replies the recipients are derived
from the original message; for new drafts every recipient must be on the
configured allowlist. A Bcc header is never written.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from email import policy
from email.message import EmailMessage
from email.utils import format_datetime, localtime, make_msgid

from .addresses import (
    AddressAllowlist,
    AddressError,
    addresses_from_headers,
    extract_address,
    validate_address,
)
from .content import extract_readable, parse_message, strip_invisible

DRAFT_MARKER_HEADER = "X-Draftbox"
DRAFT_MARKER_VALUE = "ai-generated-draft"

_REPLY_PREFIX_RE = re.compile(r"^\s*(re|aw|antw|sv|vs|wg|fwd?)\s*(\[\d+\])?\s*:", re.IGNORECASE)
_CONTROL_RE = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")
_MSGID_RE = re.compile(r"<[^<>\s]{1,250}>")
MAX_SUBJECT_CHARS = 250
MAX_REFERENCES = 20


class DraftError(ValueError):
    """Raised when a draft cannot be built from the given input."""


@dataclass(frozen=True)
class DraftPolicy:
    from_address: str
    own_addresses: frozenset[str]
    subject_prefix: str
    max_body_chars: int
    max_recipients: int
    allowlist: AddressAllowlist
    marker_header: bool = True


@dataclass
class BuiltDraft:
    message: EmailMessage
    to: list[str]
    cc: list[str]

    def to_bytes(self) -> bytes:
        return self.message.as_bytes(policy=policy.SMTP)


def clean_subject(subject: str) -> str:
    subject = strip_invisible(_CONTROL_RE.sub(" ", subject.replace("\r", " ").replace("\n", " ")))
    subject = re.sub(r"\s+", " ", subject).strip()
    return subject[:MAX_SUBJECT_CHARS]


def clean_body(body: str, max_chars: int) -> str:
    if not isinstance(body, str):
        raise DraftError("body must be a string")
    body = body.replace("\r\n", "\n").replace("\r", "\n")
    body = strip_invisible(body.replace("\x00", ""))
    if not body.strip():
        raise DraftError("body must not be empty")
    if len(body) > max_chars:
        raise DraftError(f"body too long ({len(body)} > {max_chars} characters)")
    return body


def _apply_prefix(subject: str, prefix: str) -> str:
    if prefix and not subject.startswith(prefix):
        subject = prefix + subject
    return subject[:MAX_SUBJECT_CHARS]


def _base_message(pol: DraftPolicy, to: list[str], cc: list[str], subject: str, body: str) -> EmailMessage:
    msg = EmailMessage(policy=policy.default)
    msg["From"] = pol.from_address
    msg["To"] = ", ".join(to)
    if cc:
        msg["Cc"] = ", ".join(cc)
    msg["Subject"] = subject
    msg["Date"] = format_datetime(localtime())
    domain = (extract_address(pol.from_address) or "draftbox.invalid").rpartition("@")[2]
    msg["Message-ID"] = make_msgid(domain=domain)
    if pol.marker_header:
        # Lets the user (and filters) recognise AI drafts. Deliberately no version
        # or other details, since mail clients may keep the header when sending.
        msg[DRAFT_MARKER_HEADER] = DRAFT_MARKER_VALUE
    msg.set_content(body, charset="utf-8")
    return msg


def _check_count(pol: DraftPolicy, to: list[str], cc: list[str]) -> None:
    if not to:
        raise DraftError("draft has no recipient")
    if len(to) + len(cc) > pol.max_recipients:
        raise DraftError(f"too many recipients ({len(to) + len(cc)} > {pol.max_recipients})")


def _quote(original_text: str, date: str, sender: str) -> str:
    header = f"On {date}, {sender} wrote:" if date else f"{sender} wrote:"
    quoted = "\n".join("> " + line if line else ">" for line in original_text.splitlines())
    return f"\n\n{header}\n{quoted}"


def reply_to_mismatch(original_raw: bytes) -> bool:
    """True if a reply would go somewhere the From domain doesn't explain.

    Uses the same parsing as ``build_reply``: every Reply-To address counts (a
    hostile second address must not hide behind a matching first one), and a
    Reply-To without a usable From is a mismatch too.
    """
    orig = parse_message(original_raw)

    def hdr(name: str) -> str | None:
        try:
            value = orig.get(name)
        except Exception:
            return None
        return str(value) if value is not None else None

    reply_to = addresses_from_headers([hdr("Reply-To")])
    if not reply_to:
        return False
    sender_domains = {a.rsplit("@", 1)[-1] for a in addresses_from_headers([hdr("From")])}
    return not sender_domains or any(a.rsplit("@", 1)[-1] not in sender_domains for a in reply_to)


def build_reply(
    original_raw: bytes,
    body: str,
    pol: DraftPolicy,
    *,
    reply_all: bool = False,
    quote_original: bool = True,
    reply_to_policy: str = "reply-to",
) -> BuiltDraft:
    """Build a reply draft whose recipients come only from the original message."""
    body = clean_body(body, pol.max_body_chars)
    original = extract_readable(original_raw, max_chars=pol.max_body_chars)
    orig = parse_message(original_raw)

    def hdr(name: str) -> str | None:
        try:
            value = orig.get(name)
        except Exception:
            return None
        return str(value) if value is not None else None

    own = pol.own_addresses
    reply_to = addresses_from_headers([hdr("Reply-To")]) if reply_to_policy != "from-only" else []
    sender = addresses_from_headers([hdr("From")])
    to = reply_to or sender
    orig_to = addresses_from_headers([hdr("To")])
    orig_cc = addresses_from_headers([hdr("Cc")])

    # Replying to a message we sent ourselves (e.g. from the Sent folder):
    # address the original recipients instead, like mail clients do.
    if to and all(a in own for a in to):
        to = [a for a in orig_to if a not in own]

    to = [a for a in to if a not in own]
    if not to:
        raise DraftError("could not determine a valid reply recipient from the original message")

    cc: list[str] = []
    if reply_all:
        for addr in orig_to + orig_cc:
            if addr not in own and addr not in to and addr not in cc:
                cc.append(addr)
    _check_count(pol, to, cc)

    subject = clean_subject(hdr("Subject") or "")
    if not _REPLY_PREFIX_RE.match(subject):
        subject = f"Re: {subject}" if subject else "Re:"
    subject = _apply_prefix(subject, pol.subject_prefix)

    if quote_original and original.body:
        quote = _quote(original.body, original.headers.get("Date", ""), original.headers.get("From", ""))
        # Limit the quote, never the agent's own text.
        body = body.rstrip("\n") + quote[: pol.max_body_chars]

    msg = _base_message(pol, to, cc, subject, body)

    orig_id_match = _MSGID_RE.search(hdr("Message-ID") or "")
    if orig_id_match:
        orig_id = orig_id_match.group(0)
        refs = _MSGID_RE.findall(hdr("References") or "")
        refs = [*[r for r in refs if r != orig_id][-(MAX_REFERENCES - 1) :], orig_id]
        msg["In-Reply-To"] = orig_id
        msg["References"] = " ".join(refs)

    return BuiltDraft(msg, to, cc)


def build_new(to: list[str], cc: list[str], subject: str, body: str, pol: DraftPolicy) -> BuiltDraft:
    """Build a new draft. Every recipient must be on the allowlist."""
    if not pol.allowlist.enabled:
        raise DraftError("new drafts are disabled (no allowlist configured)")
    body = clean_body(body, pol.max_body_chars)
    try:
        to_clean = list(dict.fromkeys(validate_address(a) for a in to))
        cc_clean = [a for a in dict.fromkeys(validate_address(a) for a in cc) if a not in to_clean]
    except AddressError as exc:
        raise DraftError(str(exc)) from exc
    _check_count(pol, to_clean, cc_clean)
    denied = [a for a in to_clean + cc_clean if not pol.allowlist.allows(a)]
    if denied:
        raise DraftError(
            "recipient(s) not on the allowlist: " + ", ".join(denied) + f". Allowed: {pol.allowlist.describe()}"
        )
    subject = clean_subject(subject)
    if not subject:
        raise DraftError("subject must not be empty")
    subject = _apply_prefix(subject, pol.subject_prefix)
    return BuiltDraft(_base_message(pol, to_clean, cc_clean, subject, body), to_clean, cc_clean)
