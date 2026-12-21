import pytest

from conftest import make_mail
from draftbox_mcp.addresses import AddressAllowlist
from draftbox_mcp.drafts import DraftError, DraftPolicy, build_new, build_reply


def policy(**kw):
    defaults = dict(
        from_address="Me <me@example.com>",
        own_addresses=frozenset({"me@example.com", "alias@example.com"}),
        subject_prefix="",
        max_body_chars=1000,
        max_recipients=5,
        allowlist=AddressAllowlist.parse(["bob@example.org", "@partner.example"]),
    )
    defaults.update(kw)
    return DraftPolicy(**defaults)


def test_reply_uses_from_without_reply_to():
    d = build_reply(make_mail(sender="Alice <alice@example.org>"), "hi", policy())
    assert d.to == ["alice@example.org"] and d.cc == []
    raw = d.to_bytes()
    assert b"\r\n" in raw
    assert b"Bcc" not in raw
    assert d.message["From"] == "Me <me@example.com>"


def test_reply_prefers_reply_to():
    d = build_reply(make_mail(reply_to="list@example.org"), "hi", policy())
    assert d.to == ["list@example.org"]


def test_from_only_reply_policy_ignores_reply_to():
    d = build_reply(make_mail(reply_to="list@example.org"), "hi", policy(), reply_to_policy="from-only")
    assert d.to == ["alice@example.org"]


def test_reply_all_excludes_own_and_duplicates():
    raw = make_mail(
        sender="alice@example.org",
        to="me@example.com, bob@example.org, Alice <alice@example.org>",
        cc="ALIAS@example.com, carol@example.org, bob@example.org",
    )
    d = build_reply(raw, "hi", policy(), reply_all=True)
    assert d.to == ["alice@example.org"]
    assert d.cc == ["bob@example.org", "carol@example.org"]


def test_reply_to_own_sent_message_goes_to_original_recipients():
    raw = make_mail(sender="Me <me@example.com>", to="customer@example.org")
    d = build_reply(raw, "follow-up", policy())
    assert d.to == ["customer@example.org"]


def test_reply_without_valid_sender_fails():
    with pytest.raises(DraftError, match="recipient"):
        build_reply(make_mail(sender="undisclosed-recipients:;"), "hi", policy())


def test_too_many_recipients():
    raw = make_mail(cc=", ".join(f"u{i}@example.org" for i in range(10)))
    with pytest.raises(DraftError, match="too many"):
        build_reply(raw, "hi", policy(), reply_all=True)


def test_reply_subject_and_threading():
    raw = make_mail(subject="AW: Angebot", references="<a@x> <b@x>", message_id="<c@x>")
    d = build_reply(raw, "hi", policy(subject_prefix="[KI] "))
    assert d.message["Subject"] == "[KI] AW: Angebot"
    assert d.message["In-Reply-To"] == "<c@x>"
    assert d.message["References"] == "<a@x> <b@x> <c@x>"


def test_reply_subject_header_injection_neutralised():
    raw = (
        b"From: alice@example.org\r\n"
        b"Subject: =?utf-8?q?Hi=0D=0ABcc=3A_eve=40evil.example?=\r\n"
        b"Message-ID: <x@y>\r\n\r\nbody\r\n"
    )
    d = build_reply(raw, "hi", policy())
    out = d.to_bytes()
    assert b"\r\nBcc:" not in out
    assert "\n" not in d.message["Subject"]


def test_quote_original_and_no_quote():
    d = build_reply(make_mail(body="line1\nline2"), "answer", policy())
    body = d.message.get_content()
    assert body.startswith("answer")
    assert "> line1\n> line2" in body
    d2 = build_reply(make_mail(body="line1"), "answer", policy(), quote_original=False)
    assert "line1" not in d2.message.get_content()


@pytest.mark.parametrize("body", ["", "   \n", "x" * 1001])
def test_body_validation(body):
    with pytest.raises(DraftError):
        build_reply(make_mail(), body, policy())


def test_body_invisible_chars_removed():
    d = build_reply(make_mail(), "a​b‮", policy(), quote_original=False)
    assert d.message.get_content().strip() == "ab"


def test_new_draft_ok():
    d = build_new(["Bob@example.org"], ["x@partner.example", "bob@example.org"], "Termin", "Hallo", policy())
    assert d.to == ["bob@example.org"]
    assert d.cc == ["x@partner.example"]
    assert d.message["X-Draftbox"] == "ai-generated-draft"


@pytest.mark.parametrize(
    "to",
    [
        ["eve@evil.example"],
        ["bob@example.org", "eve@evil.example"],
        ["bob@example.org, eve@evil.example"],
        ["Bob <eve@evil.example>"],
        ["bob@example.org\r\nBcc: eve@evil.example"],
        ["x@sub.partner.example"],
        [],
    ],
)
def test_new_draft_rejections(to):
    with pytest.raises(DraftError):
        build_new(to, [], "s", "b", policy())


def test_marker_header_optional_and_no_version_header():
    on = build_new(["bob@example.org"], [], "s", "b", policy())
    off = build_new(["bob@example.org"], [], "s", "b", policy(marker_header=False))
    assert on.message["X-Draftbox"] == "ai-generated-draft"
    assert off.message["X-Draftbox"] is None
    for d in (on, off):
        assert b"X-Draftbox-Version" not in d.to_bytes()


def test_new_draft_disabled_without_allowlist():
    with pytest.raises(DraftError, match="disabled"):
        build_new(["bob@example.org"], [], "s", "b", policy(allowlist=AddressAllowlist()))


def test_new_draft_subject_cleaned():
    d = build_new(["bob@example.org"], [], "Hi\r\nBcc: eve@evil.example", "b", policy())
    assert d.message["Subject"] == "Hi Bcc: eve@evil.example"
    assert b"\r\nBcc:" not in d.to_bytes()


def _raw(**headers):
    from email.message import EmailMessage

    msg = EmailMessage()
    for name, value in headers.items():
        msg[name.replace("_", "-")] = value
    msg.set_content("hi")
    return bytes(msg)


import pytest  # noqa: E402

from draftbox_mcp.drafts import reply_to_mismatch  # noqa: E402


@pytest.mark.parametrize(
    ("headers", "expected"),
    [
        ({"From": "a@example.org"}, False),
        ({"From": "a@example.org", "Reply_To": "b@example.org"}, False),
        ({"From": "a@example.org", "Reply_To": "b@evil.example"}, True),
        ({"From": "a@example.org", "Reply_To": "b@example.org, c@evil.example"}, True),
        ({"Reply_To": "b@example.org"}, True),
        ({"From": "a@Example.ORG", "Reply_To": "b@example.org"}, False),
    ],
)
def test_reply_to_mismatch(headers, expected):
    assert reply_to_mismatch(_raw(**headers)) is expected


def test_draft_summary_warning_only_when_flagged():
    from types import SimpleNamespace

    from draftbox_mcp.server import _draft_summary

    draft = SimpleNamespace(to=["b@evil.example"], cc=[], message={"Subject": "Re: x"})
    assert "Warning: Reply-To" in _draft_summary("Drafts", draft, True)
    assert "Warning" not in _draft_summary("Drafts", draft, False)
