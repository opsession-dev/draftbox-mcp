import pytest

from conftest import TOKEN
from draftbox_mcp.config import ConfigError, load_settings


def test_minimal_config(base_env):
    s = load_settings(base_env)
    assert s.imap.password == "secret-password"  # trailing newline stripped
    assert s.tokens.lookup(f"Bearer {TOKEN}").name == "default"
    assert s.imap.port == 993 and s.imap.security == "ssl"
    assert s.listen_host == "127.0.0.1"
    assert s.readable_mailboxes == ("INBOX",)
    assert s.allowed_hosts == ("127.0.0.1:8765", "localhost:8765", "[::1]:8765")
    assert "me@example.com" in s.own_addresses
    assert not s.new_draft_allowlist.enabled
    assert s.reply_to_policy == "warn"


def test_reply_to_policy_config(base_env):
    assert load_settings({**base_env, "DRAFTBOX_REPLY_TO_POLICY": "from-only"}).reply_to_policy == "from-only"
    with pytest.raises(ConfigError, match="REPLY_TO_POLICY"):
        load_settings({**base_env, "DRAFTBOX_REPLY_TO_POLICY": "unknown"})


def test_secrets_not_in_repr(base_env):
    s = load_settings(base_env)
    assert "secret-password" not in repr(s)
    assert TOKEN not in repr(s)


@pytest.mark.parametrize("var", ["DRAFTBOX_IMAP_PASSWORD", "DRAFTBOX_AUTH_TOKEN", "IMAP_PASSWORD"])
def test_secret_env_vars_refused(base_env, var):
    with pytest.raises(ConfigError, match="environment variables"):
        load_settings({**base_env, var: "x"})


def test_short_token_refused(base_env, tmp_path):
    (tmp_path / "short").write_text("tooshort")
    with pytest.raises(ConfigError, match="at least"):
        load_settings({**base_env, "DRAFTBOX_AUTH_TOKEN_FILE": str(tmp_path / "short")})


def test_missing_secret_file(base_env):
    with pytest.raises(ConfigError, match="not found"):
        load_settings({**base_env, "DRAFTBOX_IMAP_PASSWORD_FILE": "/nonexistent/pw"})


def test_plaintext_imap_refused(base_env):
    with pytest.raises(ConfigError, match="plaintext"):
        load_settings({**base_env, "DRAFTBOX_IMAP_SECURITY": "none"})


def test_starttls_default_port(base_env):
    assert load_settings({**base_env, "DRAFTBOX_IMAP_SECURITY": "starttls"}).imap.port == 143


def test_required(base_env):
    env = dict(base_env)
    del env["DRAFTBOX_IMAP_HOST"]
    with pytest.raises(ConfigError, match="IMAP_HOST"):
        load_settings(env)


def test_lists_and_prefix(base_env):
    s = load_settings(
        {
            **base_env,
            "DRAFTBOX_READABLE_MAILBOXES": "INBOX, Archiv/*",
            "DRAFTBOX_NEW_DRAFT_ALLOWLIST": "bob@example.org,@partner.example",
            "DRAFTBOX_SUBJECT_PREFIX": "[KI]",
            "DRAFTBOX_OWN_ADDRESSES": "Alias@Example.com",
            "DRAFTBOX_FROM": "Max Muster <max@example.com>",
        }
    )
    assert s.readable_mailboxes == ("INBOX", "Archiv/*")
    assert s.new_draft_allowlist.allows("x@partner.example")
    assert s.subject_prefix == "[KI] "
    assert {"alias@example.com", "max@example.com", "me@example.com"} <= s.own_addresses


@pytest.mark.parametrize(("raw", "expected"), [(None, True), ("false", False), ("0", False), ("TRUE", True)])
def test_marker_header_flag(base_env, raw, expected):
    env = dict(base_env)
    if raw is not None:
        env["DRAFTBOX_MARKER_HEADER"] = raw
    assert load_settings(env).marker_header is expected


def test_marker_header_flag_invalid(base_env):
    with pytest.raises(ConfigError, match="true or false"):
        load_settings({**base_env, "DRAFTBOX_MARKER_HEADER": "maybe"})


def test_organize_config(base_env):
    assert load_settings(base_env).organize_targets == ()
    # targets alone do nothing without the explicit opt-in
    assert load_settings({**base_env, "DRAFTBOX_ORGANIZE_TARGETS": "Immobilien/*"}).organize_targets == ()
    s = load_settings(
        {**base_env, "DRAFTBOX_ALLOW_ORGANIZE": "true", "DRAFTBOX_ORGANIZE_TARGETS": "Immobilien/*, Archiv/*"}
    )
    assert s.organize_targets == ("Immobilien/*", "Archiv/*")


@pytest.mark.parametrize("targets", ["", "*", "Immobilien/*,*"])
def test_organize_config_rejected(base_env, targets):
    with pytest.raises(ConfigError):
        load_settings({**base_env, "DRAFTBOX_ALLOW_ORGANIZE": "true", "DRAFTBOX_ORGANIZE_TARGETS": targets})


def test_keyword_config_disabled_by_default(base_env):
    assert load_settings(base_env).keyword_allowlist == ()


def test_keyword_config_enabled(base_env):
    settings = load_settings(
        {**base_env, "DRAFTBOX_ALLOW_KEYWORDS": "true", "DRAFTBOX_KEYWORD_ALLOWLIST": "processed,follow-up"}
    )
    assert settings.keyword_allowlist == ("processed", "follow-up")


@pytest.mark.parametrize("keywords", ["", "\\Seen", "processed,processed", "bad keyword"])
def test_keyword_config_rejected(base_env, keywords):
    with pytest.raises(ConfigError):
        load_settings({**base_env, "DRAFTBOX_ALLOW_KEYWORDS": "true", "DRAFTBOX_KEYWORD_ALLOWLIST": keywords})


def test_from_with_newline_refused(base_env):
    with pytest.raises(ConfigError):
        load_settings({**base_env, "DRAFTBOX_FROM": "a@b.de\nBcc: x@y.de"})
