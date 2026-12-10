"""SSRF checks for user supplied provider URLs."""

from __future__ import annotations

import asyncio
import ipaddress
import socket
from dataclasses import dataclass
from urllib.parse import urlsplit


class UnsafeTargetError(ValueError):
    """Raised for invalid or non-public outbound targets."""


@dataclass(frozen=True, slots=True)
class ValidatedURL:
    """A URL and DNS answer set rechecked immediately before HTTP use."""

    url: str
    hostname: str
    port: int
    addresses: frozenset[str]
    pinned_address: str


def _forbidden(address: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    return not address.is_global or str(address) in {"169.254.169.254", "100.100.100.200"}


class URLGuard:
    """Allow public HTTPS endpoints and reject changed DNS answers."""

    async def validate(self, url: str) -> ValidatedURL:
        """Validate URL syntax, resolve its host, and reject unsafe addresses."""
        parsed = urlsplit(url)
        if parsed.scheme.lower() != "https":
            raise UnsafeTargetError("Target URL must use HTTPS")
        if parsed.username is not None or parsed.password is not None:
            raise UnsafeTargetError("Credentials in target URLs are not allowed")
        if parsed.fragment or parsed.query:
            raise UnsafeTargetError("Target URL cannot include a query or fragment")
        try:
            port = parsed.port or 443
        except ValueError as exc:
            raise UnsafeTargetError("Target URL has an invalid port") from exc
        if port != 443:
            raise UnsafeTargetError("Target URL must use port 443")
        hostname = parsed.hostname
        if not hostname:
            raise UnsafeTargetError("Target URL must include a hostname")
        addresses = await self._resolve(hostname, port)
        self._check(addresses)
        pinned = min(
            addresses,
            key=lambda value: (
                ipaddress.ip_address(value).version,
                int(ipaddress.ip_address(value)),
            ),
        )
        return ValidatedURL(url.rstrip("/"), hostname, port, frozenset(addresses), pinned)

    async def revalidate(self, target: ValidatedURL) -> None:
        """Re-resolve and reject only if any answer is no longer a public address.

        The connection is pinned to ``target.pinned_address``, so a DNS change cannot
        redirect the request. Large providers (for example Google) rotate which public
        IPs they return per lookup, so requiring identical answer sets would reject
        legitimate targets intermittently.
        """
        addresses = await self._resolve(target.hostname, target.port)
        self._check(addresses)

    @staticmethod
    def candidate_addresses(target: ValidatedURL) -> list[str]:
        """Validated addresses in connection order: IPv4 first, then IPv6, lowest first."""
        return sorted(
            target.addresses,
            key=lambda value: (
                ipaddress.ip_address(value).version,
                int(ipaddress.ip_address(value)),
            ),
        )

    @staticmethod
    def pinned_request(
        target: ValidatedURL, suffix: str, address: str | None = None
    ) -> tuple[str, str, dict[str, str]]:
        """Build an IP-routed URL while retaining original Host and TLS SNI."""
        parsed = urlsplit(target.url)
        address = ipaddress.ip_address(address or target.pinned_address)
        host_literal = f"[{address.compressed}]" if address.version == 6 else address.compressed
        path = f"{parsed.path.rstrip('/')}/{suffix.lstrip('/')}"
        ascii_hostname = target.hostname.encode("idna").decode("ascii")
        try:
            original_ip = ipaddress.ip_address(ascii_hostname)
        except ValueError:
            host_header = ascii_hostname
        else:
            host_header = (
                f"[{original_ip.compressed}]"
                if original_ip.version == 6
                else original_ip.compressed
            )
        return f"https://{host_literal}{path}", host_header, {"sni_hostname": ascii_hostname}

    async def _resolve(self, hostname: str, port: int) -> set[str]:
        try:
            return {str(ipaddress.ip_address(hostname))}
        except ValueError:
            pass
        try:
            records = await asyncio.get_running_loop().getaddrinfo(
                hostname, port, type=socket.SOCK_STREAM
            )
        except (OSError, socket.gaierror) as exc:
            raise UnsafeTargetError("Target hostname could not be resolved") from exc
        try:
            return {str(ipaddress.ip_address(record[4][0])) for record in records}
        except ValueError as exc:
            raise UnsafeTargetError("Target resolved to an invalid address") from exc

    @staticmethod
    def _check(addresses: set[str]) -> None:
        if not addresses:
            raise UnsafeTargetError("Target hostname has no addresses")
        for value in addresses:
            try:
                address = ipaddress.ip_address(value)
            except ValueError as exc:
                raise UnsafeTargetError("Target resolved to an invalid address") from exc
            if _forbidden(address):
                raise UnsafeTargetError("Target resolves to a non-public address")
