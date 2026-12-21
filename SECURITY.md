# Security policy

draftbox-mcp is a security boundary between an AI agent and a mailbox. Please
report anything that lets an agent (or the content of an e-mail) do one of these things:

- send e-mail or cause e-mail to be sent,
- obtain the IMAP credentials,
- add, change or hide draft recipients beyond what is documented,
- modify message bodies or recipients, delete existing messages or folders, or move messages outside the configured organize area,
- bypass the bearer-token authentication,
- use a tool outside its token's scope (for example, a `read` token that writes a draft or moves mail).

Note: `read_attachment` (opt-in) returns attachment bytes as base64. Only the
filename is fenced; PDFs and images can carry injected instructions too.

Note: the structured copy of read results (`structuredContent`) is marked
`untrusted: true` but is not wrapped in the untrusted-content fence. Clients must
handle it as third-party input.

Opt-in allowlisted keyword changes are documented behavior. They are limited to readable mailboxes that are neither named nor marked (special-use) as trash, junk, drafts, sent, all or flagged. System flags and
unlisted keywords must remain unavailable.

**Do not open a public issue.** Use GitHub's
[private vulnerability reporting](https://github.com/opsession-dev/draftbox-mcp/security/advisories/new).

Only the latest release is supported.

The 0.3.0 defaults intentionally expose only INBOX and trust only localhost Host
headers. Remote deployments must set `DRAFTBOX_ALLOWED_HOSTS` explicitly. Keyword
changes are opt-in and limited to an allowlist. Attachment reading is opt-in and
size-limited.
