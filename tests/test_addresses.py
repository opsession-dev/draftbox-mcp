import pytest

from draftbox_mcp.addresses import (
    AddressAllowlist,
    AddressError,
    addresses_from_headers,
    extract_address,
    validate_address,
)


@pytest.mark.parametrize("addr", ["bob@example.org", "Bob.Smith+tag@Sub.Example.ORG", "a_b-c@x-y.de"])
def test_valid_addresses(addr):
    assert validate_address(addr) == addr.lower()


@pytest.mark.parametrize(
    "addr",
    [
        "Bob <bob@example.org>",
        "bob@example.org, eve@evil.example",
        "bob@example.org\r\nBcc: eve@evil.example",
        "bob@example.org\nBcc: eve@evil.example",
        '"bob@example.org"@evil.example',
        "bob@localhost",
        "@example.org",
        "bob@",
        "bob@exam_ple.org",
        "bób@example.org",
        "group: a@b.de;",
        "bob@example.org (comment)",
        "",
        "a" * 250 + "@example.org",
    ],
)
def test_invalid_addresses_rejected(addr):
    with pytest.raises(AddressError):
        validate_address(addr)


def test_extract_address():
    assert extract_address("Alice Example <Alice@Example.org>") == "alice@example.org"
    assert extract_address("not an address") is None


def test_addresses_from_headers_dedup_and_skip_invalid():
    got = addresses_from_headers(["A <a@x.de>, b@y.de", "A@X.DE, broken@, undisclosed-recipients:;", None])
    assert got == ["a@x.de", "b@y.de"]


def test_allowlist():
    al = AddressAllowlist.parse(["bob@example.org", "@partner.example"])
    assert al.enabled
    assert al.allows("BOB@example.org")
    assert al.allows("anyone@partner.example")
    assert not al.allows("anyone@sub.partner.example")
    assert not al.allows("anyone@partner.example.evil.com")
    assert not al.allows("bob@example.org.evil.com")
    assert not AddressAllowlist.parse([]).enabled


def test_allowlist_rejects_garbage():
    with pytest.raises(ValueError):
        AddressAllowlist.parse(["@not a domain"])
    with pytest.raises(ValueError):
        AddressAllowlist.parse(["Bob <bob@example.org>"])
