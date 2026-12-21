# Changelog

## 0.3.0 (breaking configuration defaults)

New:

- Per-client tokens with scopes (`DRAFTBOX_TOKENS_DIR`, #15).
- UID range paging and `UIDVALIDITY`/`UIDNEXT` for `list_messages` (#12).
- Structured content for the read tools (#11).
- Opt-in attachment and link reading (#13).
- Reply-To policy (`DRAFTBOX_REPLY_TO_POLICY`); with `warn`, the draft summary flags a Reply-To whose domain the From header doesn't explain, including any address of a multi-address Reply-To.

Not in this release: a lock file for Python dependencies (the base image is digest-pinned).

Breaking:

- `DRAFTBOX_READABLE_MAILBOXES` now defaults to `INBOX` instead of `*`.
- DNS-rebinding protection now defaults to `localhost:<port>`, `127.0.0.1:<port>` and `[::1]:<port>`.
- Remote deployments must explicitly set `DRAFTBOX_ALLOWED_HOSTS` to their trusted request hostnames.
