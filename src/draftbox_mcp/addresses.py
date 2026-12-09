"""E-mail address parsing, validation and allowlisting.

Everything that ends up in a recipient header of a draft goes through
:func:`validate_address`, which only accepts plain ASCII ``local@domain``
addresses. Display names, comments, group syntax, quoted local parts and
anything else that could smuggle extra recipients or header content are
rejected.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass
from email.utils import getaddresses, parseaddr

_LOCAL = r"[A-Za-z0-9!#$%&'*+/=?^_`{|}~-]+(?:\.[A-Za-z0-9!#$%&'*+/=?^_`{|}~-]+)*"
_LABEL = r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
_DOMAIN = rf"{_LABEL}(?:\.{_LABEL})+"
_ADDRESS_RE = re.compile(rf"^{_LOCAL}@{_DOMAIN}$")
_DOMAIN_RE = re.compile(rf"^{_DOMAIN}$")

MAX_ADDRESS_LENGTH = 254


class AddressError(ValueError):
    """Raised for addresses that are not acceptable as draft recipients."""


def normalize_address(address: str) -> str:
    """Lower-case and strip an address for comparisons."""
    return address.strip().lower()


def is_valid_address(address: str) -> bool:
    return len(address) <= MAX_ADDRESS_LENGTH and bool(_ADDRESS_RE.match(address))


def validate_address(address: str) -> str:
    """Return the normalized address or raise :class:`AddressError`."""
    if not isinstance(address, str):
        raise AddressError("address must be a string")
    candidate = address.strip()
    if not is_valid_address(candidate):
        raise AddressError(f"not a plain e-mail address (expected local@domain): {address!r}")
    return normalize_address(candidate)


def extract_address(value: str) -> str | None:
    """Extract the bare address from a single ``Name <addr>`` value, if valid."""
    _, addr = parseaddr(value)
    addr = addr.strip()
    return normalize_address(addr) if is_valid_address(addr) else None


def addresses_from_headers(values: Iterable[str | None]) -> list[str]:
    """Extract valid, normalized, de-duplicated addresses from header values.

    Invalid entries (malformed addresses, group syntax, ...) are skipped.
    Order of first appearance is preserved.
    """
    seen: dict[str, None] = {}
    raw = [str(v) for v in values if v]
    for _, addr in getaddresses(raw):
        addr = addr.strip()
        if is_valid_address(addr):
            seen.setdefault(normalize_address(addr), None)
    return list(seen)


@dataclass(frozen=True)
class AddressAllowlist:
    """Allowlist of exact addresses and whole domains (``@example.com``)."""

    addresses: frozenset[str] = frozenset()
    domains: frozenset[str] = frozenset()

    @classmethod
    def parse(cls, entries: Iterable[str]) -> AddressAllowlist:
        addresses: set[str] = set()
        domains: set[str] = set()
        for entry in entries:
            entry = entry.strip().lower()
            if not entry:
                continue
            if entry.startswith("@"):
                domain = entry[1:]
                if not _DOMAIN_RE.match(domain):
                    raise ValueError(f"invalid allowlist domain: {entry!r}")
                domains.add(domain)
            else:
                addresses.add(validate_address(entry))
        return cls(frozenset(addresses), frozenset(domains))

    @property
    def enabled(self) -> bool:
        return bool(self.addresses or self.domains)

    def allows(self, address: str) -> bool:
        address = normalize_address(address)
        if address in self.addresses:
            return True
        _, _, domain = address.rpartition("@")
        return domain in self.domains

    def describe(self) -> str:
        items = sorted(self.addresses) + sorted("@" + d for d in self.domains)
        return ", ".join(items) if items else "(empty)"
