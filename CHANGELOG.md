# Changelog

## 0.3.0 (breaking configuration defaults)

- `DRAFTBOX_READABLE_MAILBOXES` now defaults to `INBOX` instead of `*`.
- DNS-rebinding protection now defaults to `localhost:<port>` and `127.0.0.1:<port>`.
- Remote deployments must explicitly set `DRAFTBOX_ALLOWED_HOSTS` to their trusted request hostnames.
