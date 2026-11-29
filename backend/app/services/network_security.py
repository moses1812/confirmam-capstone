
import ipaddress
import re
import socket
from urllib.parse import urlsplit


ALLOWED_SCHEMES = {"http", "https"}


def validate_url(url: str) -> tuple[bool, str]:
    """
    Validate a URL before any outbound network request.

    Returns (True, hostname) when valid.
    Returns (False, reason) when rejected.
    """
    if not isinstance(url, str) or not url or len(url) > 2048:
        return False, "Invalid or excessively long URL"

    try:
        parsed = urlsplit(url.strip())

        if parsed.scheme.lower() not in ALLOWED_SCHEMES:
            return False, "Only HTTP and HTTPS URLs are allowed"

        if not parsed.hostname:
            return False, "URL has no hostname"

        if parsed.username or parsed.password:
            return False, "URLs containing credentials are not allowed"

        if parsed.port not in (None, 80, 443):
            return False, "Unsupported destination port"

        host = parsed.hostname.rstrip(".").lower()

        if not host or "%" in host:
            return False, "Invalid hostname"

        try:
            ipaddress.ip_address(host)
            return True, host
        except ValueError:
            pass

        if len(host) > 253:
            return False, "Hostname is too long"

        labels = host.split(".")
        if len(labels) < 2:
            return False, "Hostname must contain a public domain suffix"

        if any(
            not label
            or len(label) > 63
            or not re.fullmatch(r"[a-z0-9-]+", label)
            or label.startswith("-")
            or label.endswith("-")
            for label in labels
        ):
            return False, "Invalid hostname format"

        return True, host

    except ValueError:
        return False, "Malformed URL"


def is_public_ip(address: str) -> bool:
    """Return True only for globally routable IP addresses."""
    try:
        ip = ipaddress.ip_address(address)

        # Explicitly reject IPv4-mapped IPv6 addresses.
        if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
            return False

        return ip.is_global

    except ValueError:
        return False


def resolve_public_host(host: str) -> list[str]:
    """
    Resolve a hostname and reject it if any returned address
    is not globally routable.
    """
    try:
        results = socket.getaddrinfo(
            host,
            None,
            type=socket.SOCK_STREAM
        )
    except (socket.gaierror, OSError):
        raise ValueError("Hostname could not be resolved")

    addresses = {
        result[4][0].split("%")[0]
        for result in results
    }

    if not addresses:
        raise ValueError("Hostname has no usable IP addresses")

    if not all(is_public_ip(address) for address in addresses):
        raise ValueError("Hostname resolves to a non-public IP address")

    return sorted(addresses)


def validate_destination(url: str) -> tuple[str, list[str]]:
    """
    Validate a URL and return its hostname and approved IP addresses.

    These addresses must be pinned to the actual connection later.
    A separate DNS lookup by the HTTP client would reintroduce
    the DNS-rebinding risk.
    """
    valid, result = validate_url(url)

    if not valid:
        raise ValueError(result)

    host = result

    try:
        ipaddress.ip_address(host)
        if not is_public_ip(host):
            raise ValueError("Destination IP is not publicly routable")

        return host, [host]

    except ValueError as exc:
        if str(exc) == "Destination IP is not publicly routable":
            raise

    addresses = resolve_public_host(host)
    return host, addresses
