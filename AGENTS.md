# Notes for AI coding agents

draftbox-mcp is a security boundary. These invariants are non-negotiable:

- Never add a way to send mail (no SMTP, no "send" tool, no sendmail, no HTTP mail APIs).
- Never add tools that modify, move, flag or delete existing messages or folders.
  The only write operation is `MailStore.append_draft`.
- Never accept recipients for replies from tool arguments. Recipients of new
  drafts must pass `AddressAllowlist`.
- Never read secrets from environment variables. Never log message bodies or subjects.
- Mail content returned to the agent must go through `fence_untrusted`.

`tests/test_no_send_guard.py` enforces part of this. Don't weaken it.

Run `ruff check . && ruff format --check . && pytest` before committing
(integration tests need `dovecot-imapd`).
