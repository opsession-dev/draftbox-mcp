"""Configuration loading.

All configuration comes from environment variables. Secrets (the IMAP password
and the bearer token) are *only* read from files, never from environment
variables: environment variables leak via ``docker inspect``, ``/proc/<pid>/environ``
and child processes, which is exactly what this project is meant to prevent.
"""

from __future__ import annotations

import os
import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path

from .addresses import AddressAllowlist, extract_address, normalize_address
from .tokens import LEGACY_CLIENT, SCOPES, Client, TokenConfigError, TokenRegistry, check_token, load_tokens_dir

ENV_PREFIX = "DRAFTBOX_"

# Environment variables that must never be used. If any of them is set we refuse
# to start, so a misconfiguration cannot silently put a secret into the env.
FORBIDDEN_SECRET_ENV_VARS = (
    "DRAFTBOX_IMAP_PASSWORD",
    "DRAFTBOX_AUTH_TOKEN",
    "IMAP_PASSWORD",
)

MIN_TOKEN_LENGTH = 32
KEYWORD_RE = re.compile(r"[a-z0-9][a-z0-9._-]{0,63}")


class ConfigError(ValueError):
    """Raised for invalid or missing configuration."""


@dataclass(frozen=True)
class ImapSettings:
    host: str
    port: int
    user: str
    password: str = field(repr=False)
    security: str  # "ssl" or "starttls"
    timeout: float


@dataclass(frozen=True)
class Settings:
    imap: ImapSettings
    tokens: TokenRegistry
    listen_host: str
    listen_port: int
    allowed_hosts: tuple[str, ...]
    readable_mailboxes: tuple[str, ...]
    organize_targets: tuple[str, ...]
    keyword_allowlist: tuple[str, ...]
    drafts_mailbox: str | None
    from_address: str
    own_addresses: frozenset[str]
    new_draft_allowlist: AddressAllowlist
    subject_prefix: str
    marker_header: bool
    max_body_chars: int
    max_message_chars: int
    max_fetch_bytes: int
    max_results: int
    max_recipients: int
    reply_to_policy: str
    allow_attachments: bool
    max_attachment_bytes: int
    audit_log_file: str | None


def _get(env: Mapping[str, str], name: str, default: str | None = None) -> str | None:
    value = env.get(ENV_PREFIX + name)
    if value is None:
        return default
    value = value.strip()
    return value if value else default


def _require(env: Mapping[str, str], name: str) -> str:
    value = _get(env, name)
    if value is None:
        raise ConfigError(f"{ENV_PREFIX}{name} is required")
    return value


def _int(env: Mapping[str, str], name: str, default: int, minimum: int = 1) -> int:
    raw = _get(env, name)
    if raw is None:
        return default
    try:
        value = int(raw)
    except ValueError as exc:
        raise ConfigError(f"{ENV_PREFIX}{name} must be an integer, got {raw!r}") from exc
    if value < minimum:
        raise ConfigError(f"{ENV_PREFIX}{name} must be >= {minimum}")
    return value


def _bool(env: Mapping[str, str], name: str, default: bool) -> bool:
    raw = _get(env, name)
    if raw is None:
        return default
    value = raw.lower()
    if value in ("1", "true", "yes", "on"):
        return True
    if value in ("0", "false", "no", "off"):
        return False
    raise ConfigError(f"{ENV_PREFIX}{name} must be true or false, got {raw!r}")


def _choice(env: Mapping[str, str], name: str, default: str, choices: set[str]) -> str:
    value = (_get(env, name, default) or default).lower()
    if value not in choices:
        raise ConfigError(f"{ENV_PREFIX}{name} must be one of {', '.join(sorted(choices))}")
    return value


def _list(env: Mapping[str, str], name: str, default: str = "") -> tuple[str, ...]:
    raw = _get(env, name, default) or ""
    return tuple(item.strip() for item in raw.split(",") if item.strip())


def read_secret_file(path: str, what: str) -> str:
    p = Path(path)
    try:
        value = p.read_text(encoding="utf-8")
    except FileNotFoundError as exc:
        raise ConfigError(f"{what} file not found: {path}") from exc
    except OSError as exc:
        raise ConfigError(f"cannot read {what} file {path}: {exc.strerror}") from exc
    # Strip a single trailing newline (editors add one), nothing else.
    value = value.rstrip("\r\n")
    if not value:
        raise ConfigError(f"{what} file is empty: {path}")
    return value


def _load_tokens(env: Mapping[str, str]) -> TokenRegistry:
    """Bearer tokens: one per client from DRAFTBOX_TOKENS_DIR, plus the legacy single token.

    Without DRAFTBOX_TOKENS_DIR the single token file is required (as before) and
    grants all scopes. With it, the single token file is only used when
    DRAFTBOX_AUTH_TOKEN_FILE is set explicitly.
    """
    entries: list[tuple[str, Client]] = []
    tokens_dir = _get(env, "TOKENS_DIR")
    legacy_file = _get(env, "AUTH_TOKEN_FILE")
    try:
        if tokens_dir is None or legacy_file is not None:
            token = read_secret_file(legacy_file or "/run/secrets/draftbox_token", "auth token")
            entries.append((check_token(token, "auth token", MIN_TOKEN_LENGTH), Client(LEGACY_CLIENT, SCOPES["all"])))
        if tokens_dir is not None:
            entries += load_tokens_dir(tokens_dir, MIN_TOKEN_LENGTH)
        return TokenRegistry(entries)
    except TokenConfigError as exc:
        raise ConfigError(str(exc)) from exc


def load_settings(env: Mapping[str, str] | None = None) -> Settings:
    env = os.environ if env is None else env

    leaked = [name for name in FORBIDDEN_SECRET_ENV_VARS if env.get(name)]
    if leaked:
        raise ConfigError(
            "refusing to start: secrets must not be passed as environment variables "
            f"({', '.join(leaked)}). Use DRAFTBOX_IMAP_PASSWORD_FILE / "
            "DRAFTBOX_AUTH_TOKEN_FILE (e.g. Docker secrets) instead."
        )

    security = (_get(env, "IMAP_SECURITY", "ssl") or "ssl").lower()
    if security not in ("ssl", "starttls"):
        raise ConfigError("DRAFTBOX_IMAP_SECURITY must be 'ssl' or 'starttls' (plaintext is not supported)")

    imap_user = _require(env, "IMAP_USER")
    imap = ImapSettings(
        host=_require(env, "IMAP_HOST"),
        port=_int(env, "IMAP_PORT", 993 if security == "ssl" else 143),
        user=imap_user,
        password=read_secret_file(_get(env, "IMAP_PASSWORD_FILE", "/run/secrets/imap_password"), "IMAP password"),
        security=security,
        timeout=float(_int(env, "IMAP_TIMEOUT", 30)),
    )

    tokens = _load_tokens(env)

    from_address = _get(env, "FROM", imap_user)
    if "\r" in from_address or "\n" in from_address:
        raise ConfigError("DRAFTBOX_FROM must not contain line breaks")

    own = {normalize_address(a) for a in _list(env, "OWN_ADDRESSES")}
    own.add(normalize_address(imap_user))
    from_addr_only = extract_address(from_address)
    if from_addr_only:
        own.add(from_addr_only)
    own.discard("")

    organize_targets: tuple[str, ...] = ()
    if _bool(env, "ALLOW_ORGANIZE", False):
        organize_targets = _list(env, "ORGANIZE_TARGETS")
        if not organize_targets:
            raise ConfigError("DRAFTBOX_ALLOW_ORGANIZE=true requires DRAFTBOX_ORGANIZE_TARGETS (e.g. 'Immobilien/*')")
        if any(p.strip() in ("*", "**") for p in organize_targets):
            raise ConfigError("DRAFTBOX_ORGANIZE_TARGETS must not be '*'; name the allowed area explicitly")

    keyword_allowlist: tuple[str, ...] = ()
    if _bool(env, "ALLOW_KEYWORDS", False):
        keyword_allowlist = _list(env, "KEYWORD_ALLOWLIST")
        if not keyword_allowlist:
            raise ConfigError("DRAFTBOX_ALLOW_KEYWORDS=true requires DRAFTBOX_KEYWORD_ALLOWLIST")
        if any(not KEYWORD_RE.fullmatch(word) for word in keyword_allowlist):
            raise ConfigError("DRAFTBOX_KEYWORD_ALLOWLIST entries must be lowercase atoms")
        if len(set(keyword_allowlist)) != len(keyword_allowlist):
            raise ConfigError("DRAFTBOX_KEYWORD_ALLOWLIST entries must be unique")

    subject_prefix = _get(env, "SUBJECT_PREFIX", "") or ""
    if re.search(r"[\x00-\x1f\x7f]", subject_prefix):
        raise ConfigError("DRAFTBOX_SUBJECT_PREFIX must not contain control characters")
    if subject_prefix and not subject_prefix.endswith(" "):
        subject_prefix += " "

    listen_port = _int(env, "LISTEN_PORT", 8765)
    local_hosts = f"127.0.0.1:{listen_port},localhost:{listen_port},[::1]:{listen_port}"
    return Settings(
        imap=imap,
        tokens=tokens,
        listen_host=_get(env, "LISTEN_HOST", "127.0.0.1"),
        listen_port=listen_port,
        allowed_hosts=_list(env, "ALLOWED_HOSTS", local_hosts),
        readable_mailboxes=_list(env, "READABLE_MAILBOXES", "INBOX"),
        organize_targets=organize_targets,
        keyword_allowlist=keyword_allowlist,
        drafts_mailbox=_get(env, "DRAFTS_MAILBOX"),
        from_address=from_address,
        own_addresses=frozenset(own),
        new_draft_allowlist=AddressAllowlist.parse(_list(env, "NEW_DRAFT_ALLOWLIST")),
        subject_prefix=subject_prefix,
        marker_header=_bool(env, "MARKER_HEADER", True),
        max_body_chars=_int(env, "MAX_BODY_CHARS", 20_000),
        max_message_chars=_int(env, "MAX_MESSAGE_CHARS", 50_000),
        max_fetch_bytes=_int(env, "MAX_FETCH_BYTES", 10 * 1024 * 1024),
        max_results=_int(env, "MAX_RESULTS", 50),
        max_recipients=_int(env, "MAX_RECIPIENTS", 20),
        reply_to_policy=_choice(env, "REPLY_TO_POLICY", "warn", {"from-only", "warn", "reply-to"}),
        allow_attachments=_bool(env, "ALLOW_ATTACHMENTS", False),
        max_attachment_bytes=_int(env, "MAX_ATTACHMENT_BYTES", 2 * 1024 * 1024),
        audit_log_file=_get(env, "AUDIT_LOG_FILE"),
    )
