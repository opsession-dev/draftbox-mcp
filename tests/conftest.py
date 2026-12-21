from __future__ import annotations

import os
import shutil
import ssl
import sys
import tempfile
from collections.abc import Callable, Iterator
from email.message import EmailMessage
from pathlib import Path

import pytest
from imapclient import IMAPClient

sys.path.insert(0, str(Path(__file__).parent))

import dovecot
from draftbox_mcp.config import Settings, load_settings
from draftbox_mcp.imap import MailStore

TOKEN = "t" * 48


@pytest.fixture
def secret_files(tmp_path: Path) -> dict[str, str]:
    pw = tmp_path / "imap_password"
    pw.write_text("secret-password\n")
    tok = tmp_path / "token"
    tok.write_text(TOKEN + "\n")
    return {"DRAFTBOX_IMAP_PASSWORD_FILE": str(pw), "DRAFTBOX_AUTH_TOKEN_FILE": str(tok)}


@pytest.fixture
def base_env(secret_files: dict[str, str]) -> dict[str, str]:
    return {
        "DRAFTBOX_IMAP_HOST": "imap.example.com",
        "DRAFTBOX_IMAP_USER": "me@example.com",
        **secret_files,
    }


@pytest.fixture(scope="session")
def imap_server(tmp_path_factory: pytest.TempPathFactory) -> Iterator[dovecot.Dovecot]:
    reason = dovecot.unavailable_reason()
    if reason:
        if os.environ.get("DRAFTBOX_REQUIRE_INTEGRATION"):
            pytest.fail(f"integration tests required but unavailable: {reason}")
        pytest.skip(reason)
    if os.geteuid() == 0:
        # pytest's tmp dirs are 0700; dovecot's unprivileged processes need +x.
        base = Path(tempfile.mkdtemp(prefix="draftbox-dovecot-"))
        base.chmod(0o755)
    else:
        base = tmp_path_factory.mktemp("dovecot")
    server = dovecot.start(base)
    try:
        yield server
    finally:
        server.stop()
        if os.geteuid() == 0:
            shutil.rmtree(base, ignore_errors=True)


@pytest.fixture
def admin(imap_server: dovecot.Dovecot) -> Iterator[IMAPClient]:
    """Unrestricted IMAP client used by tests to seed and inspect the mailbox.

    Every test starts with empty mailboxes.
    """
    ctx = ssl.create_default_context(cafile=str(imap_server.cafile))
    client = IMAPClient("localhost", port=imap_server.port_ssl, ssl=True, ssl_context=ctx)
    client.login(imap_server.user, imap_server.password)
    # Children before parents, so nested test folders can be deleted.
    for flags, _delim, name in sorted(client.list_folders(), key=lambda f: -len(f[2])):
        if name in ("INBOX", "Drafts", "Sent"):
            client.select_folder(name)
            uids = client.search("ALL")
            if uids:
                client.delete_messages(uids)
                client.expunge()
        elif not {b"\\NonExistent", b"\\Noselect"} & set(flags):
            client.delete_folder(name)
    yield client
    client.logout()


@pytest.fixture
def make_settings(imap_server: dovecot.Dovecot, tmp_path: Path) -> Callable[..., Settings]:
    def factory(**overrides: str) -> Settings:
        pw = tmp_path / "pw"
        pw.write_text(imap_server.password)
        tok = tmp_path / "tok"
        tok.write_text(TOKEN)
        env = {
            "DRAFTBOX_IMAP_HOST": "localhost",
            "DRAFTBOX_IMAP_PORT": str(imap_server.port_ssl),
            "DRAFTBOX_IMAP_USER": imap_server.user,
            "DRAFTBOX_IMAP_PASSWORD_FILE": str(pw),
            "DRAFTBOX_AUTH_TOKEN_FILE": str(tok),
            "DRAFTBOX_FROM": f"Agent Test <{imap_server.user}>",
            # Test servers listen on a random port; the default only trusts LISTEN_PORT.
            "DRAFTBOX_ALLOWED_HOSTS": "127.0.0.1:*",
        }
        env.update({f"DRAFTBOX_{k.upper()}": v for k, v in overrides.items()})
        return load_settings(env)

    return factory


@pytest.fixture
def make_store(imap_server: dovecot.Dovecot) -> Callable[[Settings], MailStore]:
    def factory(settings: Settings) -> MailStore:
        return MailStore(
            settings.imap,
            readable_patterns=settings.readable_mailboxes,
            drafts_mailbox=settings.drafts_mailbox,
            max_fetch_bytes=settings.max_fetch_bytes,
            max_results=settings.max_results,
            organize_patterns=settings.organize_targets,
            keyword_allowlist=settings.keyword_allowlist,
            ssl_context=ssl.create_default_context(cafile=str(imap_server.cafile)),
        )

    return factory


def make_mail(
    *,
    sender: str = "Alice <alice@example.org>",
    to: str = "agent@example.com",
    cc: str | None = None,
    reply_to: str | None = None,
    subject: str = "Hello",
    body: str | None = "Hi there,\nhow are you?\n",
    html: str | None = None,
    message_id: str = "<orig-1@example.org>",
    references: str | None = None,
) -> bytes:
    msg = EmailMessage()
    msg["From"] = sender
    msg["To"] = to
    if cc:
        msg["Cc"] = cc
    if reply_to:
        msg["Reply-To"] = reply_to
    msg["Subject"] = subject
    msg["Date"] = "Wed, 09 Dec 2026 10:00:00 +0100"
    msg["Message-ID"] = message_id
    if references:
        msg["References"] = references
    if body is not None:
        msg.set_content(body)
        if html is not None:
            msg.add_alternative(html, subtype="html")
    elif html is not None:
        msg.set_content(html, subtype="html")
    return bytes(msg)
