
"""Follow shortened links to their real destination.

Performs URL validation and public-address prechecks before each request.
Automatic redirects are disabled so every redirect is checked separately.

Note: DNS prechecks alone do not provide complete SSRF protection.
Connection-level IP pinning or controlled network egress is still required.
"""

import asyncio
import logging
from pathlib import Path
from urllib.parse import urljoin, urlsplit

import httpx

from .network_security import validate_destination


log = logging.getLogger("confirmam.redirects")

SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly",
    "is.gd", "buff.ly", "cutt.ly", "rb.gy", "shorturl.at",
    "tiny.cc", "rebrand.ly", "s.id", "t.ly", "v.gd",
    "lnkd.in", "linktr.ee", "linkurlpro.com",
}

_file = (
    Path(__file__).resolve().parent.parent.parent
    / "data"
    / "shorteners.txt"
)

if _file.exists():
    SHORTENERS |= {
        line.strip().lower()
        for line in _file.read_text(
            encoding="utf-8",
            errors="ignore",
        ).splitlines()
        if line.strip() and not line.startswith("#")
    }


def is_shortener(host: str) -> bool:
    """Check whether a hostname belongs to a known URL shortener."""
    host = host.lower().removeprefix("www.")
    return host in SHORTENERS


def _validate_redirect(url: str) -> bool:
    """Validate the URL and reject non-public destinations."""
    try:
        validate_destination(url)
        return True
    except ValueError:
        return False


async def expand(url: str, max_hops: int = 5) -> list[str]:
    """Return the redirect chain.

    A chain of length one means expansion was unavailable or rejected.
    """

    if not isinstance(url, str) or not url.strip():
        return [url]

    max_hops = max(0, min(max_hops, 5))

    chain = [url]
    current = url

    timeout = httpx.Timeout(
        connect=3.0,
        read=5.0,
        write=5.0,
        pool=3.0,
    )

    async with httpx.AsyncClient(
        timeout=timeout,
        follow_redirects=False,
        trust_env=False,
        headers={
            "User-Agent": "ConfirmAm/0.3"
        },
    ) as client:

        for _ in range(max_hops):
            if not _validate_redirect(current):
                log.warning(
                    "Rejected redirect destination during URL validation"
                )
                break

            try:
                async with client.stream(
                    "GET",
                    current,
                ) as response:

                    if response.status_code not in (
                        301, 302, 303, 307, 308
                    ):
                        break

                    location = response.headers.get("location")

                    if not location:
                        break

                    next_url = urljoin(current, location)

                    if len(next_url) > 2048:
                        break

                    try:
                        parsed = urlsplit(next_url)

                        if (
                            parsed.scheme.lower() not in ("http", "https")
                            or not parsed.hostname
                        ):
                            break

                    except ValueError:
                        break

                    if not _validate_redirect(next_url):
                        log.warning(
                            "Rejected redirect destination during URL validation"
                        )
                        break

                    current = next_url
                    chain.append(current)

            except httpx.HTTPError as exc:
                log.warning(
                    "URL expansion failed (%s)",
                    type(exc).__name__,
                )
                break

            except ValueError:
                break

    return chain
