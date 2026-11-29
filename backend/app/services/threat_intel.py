
"""Third-party threat-intelligence adapters.

Every provider is optional:
- Missing API key: provider is skipped.
- Network or provider error: provider is skipped.
- A failed provider never breaks the main scan.

All HTTP requests use fixed provider endpoints, explicit timeouts,
disabled environment proxy settings, and disabled redirects.
"""

import asyncio
import base64
import logging
from datetime import datetime, timezone
from urllib.parse import quote

import httpx

from ..config import settings
from .scoring import Signal
from .url_analyzer import domain_age_signal, registered_domain


logger = logging.getLogger("confirmam.threat_intel")


# ---------------------------------------------------------
# PROVIDER 1: GOOGLE SAFE BROWSING
# ---------------------------------------------------------

async def safe_browsing(
    c: httpx.AsyncClient,
    url: str,
):
    """Check a URL against Google Safe Browsing."""

    if not settings.google_safe_browsing_key:
        return None

    endpoint = (
        "https://safebrowsing.googleapis.com/v4/"
        "threatMatches:find"
    )

    body = {
        "client": {
            "clientId": "confirmam",
            "clientVersion": "0.1",
        },
        "threatInfo": {
            "threatTypes": [
                "MALWARE",
                "SOCIAL_ENGINEERING",
                "UNWANTED_SOFTWARE",
                "POTENTIALLY_HARMFUL_APPLICATION",
            ],
            "platformTypes": ["ANY_PLATFORM"],
            "threatEntryTypes": ["URL"],
            "threatEntries": [{"url": url}],
        },
    }

    response = await c.post(
        endpoint,
        params={"key": settings.google_safe_browsing_key},
        json=body,
    )

    response.raise_for_status()

    matches = response.json().get("matches", [])

    if not matches:
        return "google_safe_browsing", []

    threat_type = matches[0].get(
        "threatType",
        "UNKNOWN",
    )

    signal = Signal(
        "google_safe_browsing",
        80,
        f"Flagged by Google Safe Browsing: {threat_type}",
        "google_safe_browsing",
    )

    return "google_safe_browsing", [signal]


# ---------------------------------------------------------
# PROVIDER 2: VIRUSTOTAL
# ---------------------------------------------------------

async def virustotal(
    c: httpx.AsyncClient,
    url: str,
):
    """Look up an existing URL report in VirusTotal."""

    if not settings.virustotal_key:
        return None

    url_id = (
        base64.urlsafe_b64encode(url.encode())
        .decode()
        .strip("=")
    )

    endpoint = (
        "https://www.virustotal.com/api/v3/urls/"
        f"{url_id}"
    )

    response = await c.get(
        endpoint,
        headers={
            "x-apikey": settings.virustotal_key,
        },
    )

    # No existing report does NOT mean the URL is safe.
    if response.status_code == 404:
        return "virustotal", []

    response.raise_for_status()

    stats = response.json()["data"]["attributes"][
        "last_analysis_stats"
    ]

    bad = (
        stats.get("malicious", 0)
        + stats.get("suspicious", 0)
    )

    if bad >= 3:
        return "virustotal", [
            Signal(
                "virustotal",
                70,
                f"{bad} security engines flag this URL",
                "virustotal",
            )
        ]

    if bad >= 1:
        return "virustotal", [
            Signal(
                "virustotal_low",
                25,
                f"{bad} security engine(s) flag this URL",
                "virustotal",
            )
        ]

    return "virustotal", []


# ---------------------------------------------------------
# PROVIDER 3: URLHAUS
# ---------------------------------------------------------

async def urlhaus(
    c: httpx.AsyncClient,
    url: str,
):
    """Check a URL against the URLhaus database."""

    if not settings.urlhaus_auth_key:
        return None

    endpoint = "https://urlhaus-api.abuse.ch/v1/url/"

    response = await c.post(
        endpoint,
        data={"url": url},
        headers={
            "Auth-Key": settings.urlhaus_auth_key,
        },
    )

    response.raise_for_status()

    data = response.json()

    if data.get("query_status") == "ok":
        threat = data.get("threat", "malicious")

        return "urlhaus", [
            Signal(
                "urlhaus",
                75,
                f"Listed in URLhaus (abuse.ch) as {threat}",
                "urlhaus",
            )
        ]

    return "urlhaus", []


# ---------------------------------------------------------
# PROVIDER 4: IPQUALITYSCORE URL CHECK
# ---------------------------------------------------------

async def ipqs_url(
    c: httpx.AsyncClient,
    url: str,
):
    """Check URL reputation using IPQualityScore."""

    if not settings.ipqs_key:
        return None

    encoded_url = quote(url, safe="")

    endpoint = (
        "https://www.ipqualityscore.com/api/json/url/"
        f"{settings.ipqs_key}/{encoded_url}"
    )

    response = await c.get(endpoint)

    response.raise_for_status()

    data = response.json()

    signals = []

    if data.get("phishing"):
        signals.append(
            Signal(
                "ipqs_phishing",
                70,
                "IPQualityScore marks this as phishing",
                "ipqs",
            )
        )

    elif (
        data.get("suspicious")
        or data.get("risk_score", 0) >= 75
    ):
        signals.append(
            Signal(
                "ipqs_suspicious",
                35,
                (
                    "IPQualityScore risk score "
                    f"{data.get('risk_score')}"
                ),
                "ipqs",
            )
        )

    return "ipqs", signals


# ---------------------------------------------------------
# PROVIDER 5: IPQUALITYSCORE PHONE CHECK
# ---------------------------------------------------------

async def ipqs_phone(
    c: httpx.AsyncClient,
    phone: str,
):
    """Check phone-number reputation using IPQualityScore."""

    if not settings.ipqs_key:
        return None

    encoded_phone = quote(phone, safe="")

    endpoint = (
        "https://www.ipqualityscore.com/api/json/phone/"
        f"{settings.ipqs_key}/{encoded_phone}"
    )

    response = await c.get(endpoint)

    response.raise_for_status()

    data = response.json()

    signals = []

    if (
        data.get("fraud_score", 0) >= 75
        or data.get("recent_abuse")
    ):
        signals.append(
            Signal(
                "ipqs_phone_fraud",
                55,
                (
                    "Phone has high fraud score "
                    f"({data.get('fraud_score')})"
                ),
                "ipqs",
            )
        )

    if data.get("VOIP"):
        signals.append(
            Signal(
                "voip_number",
                10,
                "Number is VoIP (easy to spoof/disposable)",
                "ipqs",
            )
        )

    if data.get("valid") is False:
        signals.append(
            Signal(
                "invalid_number",
                15,
                "Number is not a valid phone number",
                "ipqs",
            )
        )

    return "ipqs", signals


# ---------------------------------------------------------
# PROVIDER 6: RDAP DOMAIN AGE LOOKUP
# ---------------------------------------------------------

async def domain_age(
    c: httpx.AsyncClient,
    domain: str,
):
    """Use the public RDAP service to check domain registration age."""

    if not domain:
        return "rdap", []

    encoded_domain = quote(domain, safe=".")

    endpoint = (
        f"https://rdap.org/domain/{encoded_domain}"
    )

    response = await c.get(endpoint)

    if response.status_code != 200:
        return "rdap", []

    events = response.json().get("events", [])

    for event in events:
        if event.get("eventAction") != "registration":
            continue

        event_date = event.get("eventDate")

        if not event_date:
            continue

        registration_date = datetime.fromisoformat(
            event_date.replace("Z", "+00:00")
        )

        age_days = (
            datetime.now(timezone.utc) - registration_date
        ).days

        signal = domain_age_signal(age_days)

        return "rdap", [signal] if signal else []

    return "rdap", []


# ---------------------------------------------------------
# PROVIDER EXECUTION AND ERROR HANDLING
# ---------------------------------------------------------

async def _run(providers) -> tuple[list[Signal], list[str]]:
    """Run providers independently.

    A provider failure must never interrupt the main scan.
    """

    signals = []
    used = []

    results = await asyncio.gather(
        *(
            coroutine
            for _, coroutine in providers
        ),
        return_exceptions=True,
    )

    for (provider, _), result in zip(providers, results):

        if result is None:
            logger.info(
                "%s skipped: not configured",
                provider,
            )
            continue

        if isinstance(result, BaseException):
            logger.warning(
                "%s lookup failed (%s)",
                provider,
                type(result).__name__,
            )
            continue

        name, provider_signals = result

        used.append(name)
        signals.extend(provider_signals)

    return signals, used


# ---------------------------------------------------------
# SHARED HTTP CLIENT
# ---------------------------------------------------------

def _create_client() -> httpx.AsyncClient:
    """Create a consistently configured HTTP client."""

    return httpx.AsyncClient(
        timeout=httpx.Timeout(
            settings.http_timeout,
            connect=5.0,
        ),
        trust_env=False,
        follow_redirects=False,
    )


# ---------------------------------------------------------
# PUBLIC LOOKUP FUNCTIONS
# ---------------------------------------------------------

async def lookup_url(
    url: str,
) -> tuple[list[Signal], list[str]]:
    """Run configured threat-intelligence URL checks."""

    async with _create_client() as client:
        return await _run([
            (
                "google_safe_browsing",
                safe_browsing(client, url),
            ),
            (
                "virustotal",
                virustotal(client, url),
            ),
            (
                "urlhaus",
                urlhaus(client, url),
            ),
            (
                "ipqs",
                ipqs_url(client, url),
            ),
            (
                "rdap",
                domain_age(
                    client,
                    registered_domain(url),
                ),
            ),
        ])


async def lookup_domain(
    domain: str,
) -> tuple[list[Signal], list[str]]:
    """Run the RDAP domain registration check."""

    async with _create_client() as client:
        return await _run([
            (
                "rdap",
                domain_age(
                    client,
                    registered_domain(domain),
                ),
            ),
        ])


async def lookup_phone(
    phone: str,
) -> tuple[list[Signal], list[str]]:
    """Run the IPQualityScore phone reputation check."""

    async with _create_client() as client:
        return await _run([
            (
                "ipqs",
                ipqs_phone(client, phone),
            ),
        ])
