# Notes for AI coding agents

draftbox-mcp is a security boundary. These invariants are non-negotiable:

- Never add a way to send mail (no SMTP, no "send" tool, no sendmail, no HTTP mail APIs).
- Never add tools that delete messages or folders, rename folders or change flags.
  Writes are limited to `MailStore.append_draft` and the opt-in organize operations
  `MailStore.create_mailbox` / `MailStore.move_messages`, which must stay restricted
  to `DRAFTBOX_ORGANIZE_TARGETS` and must never target INBOX, trash, spam, drafts or sent.
- Never accept recipients for replies from tool arguments. Recipients of new
  drafts must pass `AddressAllowlist`.
- Never read secrets from environment variables. Never log message bodies or subjects.
- Mail content returned to the agent must go through `fence_untrusted`.
- Every tool needs an entry in `tokens.TOOL_SCOPES` (`create_server` refuses to start
  otherwise). Writing tools must never get the `read` scope.

`tests/test_no_send_guard.py` enforces part of this. Don't weaken it.

Run `ruff check . && ruff format --check . && pytest` before committing
(integration tests need `dovecot-imapd`).
