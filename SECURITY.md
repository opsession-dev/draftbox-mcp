# Security policy

draftbox-mcp is a security boundary between an AI agent and a mailbox. Please
report anything that lets an agent (or the content of an e-mail) do one of these things:

- send e-mail or cause e-mail to be sent,
- obtain the IMAP credentials,
- add, change or hide draft recipients beyond what is documented,
- modify message bodies or recipients, delete existing messages or folders, or move messages outside the configured organize area,
- bypass the bearer-token authentication.

Opt-in allowlisted keyword changes are documented behavior. System flags and
unlisted keywords must remain unavailable.

**Do not open a public issue.** Use GitHub's
[private vulnerability reporting](https://github.com/opsession-dev/draftbox-mcp/security/advisories/new).

Only the latest release is supported.
