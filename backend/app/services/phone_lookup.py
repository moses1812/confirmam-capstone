
"""Community-reported scam numbers from https://nigeriaphonebook.com/scam-numbers

* Downloads the list page by page and saves it to data/feeds/scam_numbers.json.
* Keeps the list in memory so scans do not wait for network requests.
* Refreshes in the background every PHONE_LIST_REFRESH_HOURS (0 = never go online).
* Admins can also refresh it from the dashboard ("Sync now").
* Manual refresh: python -m app.services.phone_lookup

These are COMMUNITY reports that may not be independently verified.
They are weighted below ConfirmAm's own verified scam database.
"""

import json
import logging
import re
import threading
import time
from datetime import datetime, timezone
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import unquote

import httpx

from ..config import settings
from .network_security import validate_destination
from .scoring import Signal

log = logging.getLogger("confirmam.phones")

SOURCE_URL = "https://nigeriaphonebook.com/scam-numbers"
CACHE_FILE = (
    Path(__file__).resolve().parent.parent.parent
    / "data"
    / "feeds"
    / "scam_numbers.json"
)

HEADERS = {
    "User-Agent": (
        "ConfirmAm/0.3 "
        "(+scam-check app; contact the site owner if you want us to stop)"
    )
}

MAX_PAGES = 60
PAUSE = 0.7
MAX_RESPONSE_SIZE = 2_000_000  # 2 MB per page

CATEGORIES = [
    "Financial Fraud / Money Scam",
    "Impersonation (Bank, Government, etc.)",
    "Romance Scam",
    "Advance Fee Fraud (419)",
    "Phishing / Identity Theft",
    "Kidnapping / Ransom Call",
    "Spam / Telemarketing",
    "Threat / Harassment",
    "Other",
]

_numbers: dict[str, dict] = {}
_fetched_at = 0.0
_loaded = False

_lock = threading.Lock()
_refresh_lock = threading.Lock()
_loop_started = False


def normalize(raw: str) -> str:
    """Normalize Nigerian phone numbers into a consistent format.

    Examples:
        0803...       -> 0803...
        +234803...    -> 0803...
        234803...     -> 0803...
        803...        -> 0803...
    Foreign numbers remain as full digits.
    """
    digits = re.sub(r"\D", "", raw or "")

    if digits.startswith("234") and len(digits) == 13:
        return "0" + digits[3:]

    if len(digits) == 10 and digits[0] in "789":
        return "0" + digits

    return digits


class _PageParser(HTMLParser):
    """Collect links to /number/<digits> and the page's visible text."""

    def __init__(self):
        super().__init__(convert_charrefs=True)

        self.links: list[tuple[str, str]] = []
        self.text: list[str] = []

        self._href: str | None = None
        self._buf: list[str] = []

    def handle_starttag(self, tag, attrs):
        if tag == "a":
            href = dict(attrs).get("href") or ""

            self._href = href if "/number/" in href else None
            self._buf = []

    def handle_data(self, data):
        self.text.append(data)

        if self._href is not None:
            self._buf.append(data)

    def handle_endtag(self, tag):
        if tag == "a" and self._href is not None:
            visible_text = " ".join(" ".join(self._buf).split())

            self.links.append((self._href, visible_text))
            self._href = None


def parse_page(html: str) -> tuple[dict[str, dict], int]:
    """Return ({number: {'reports': int, 'category': str}}, total_pages)."""

    parser = _PageParser()
    parser.feed(html)

    found: dict[str, dict] = {}

    for href, text in parser.links:
        clean_href = unquote(
            href.split("?")[0].split("#")[0]
        )

        number = normalize(clean_href.rsplit("/", 1)[-1])

        if len(number) < 10 or len(number) > 15:
            continue

        counts = re.findall(
            r"(\d+)\s+reports?\b",
            text,
            re.I,
        )

        category = next(
            (
                category
                for category in CATEGORIES
                if category.lower() in text.lower()
            ),
            "Other",
        )

        found[number] = {
            "reports": max(1, int(counts[-1])) if counts else 1,
            "category": category,
        }

    match = re.search(
        r"Page\s+\d+\s+of\s+(\d+)",
        " ".join(parser.text),
        re.I,
    )

    total_pages = int(match.group(1)) if match else 1

    return found, total_pages


def _save(numbers: dict, stamp: float) -> None:
    """Save the downloaded list safely using a temporary file."""

    CACHE_FILE.parent.mkdir(parents=True, exist_ok=True)

    temporary_file = CACHE_FILE.with_suffix(".tmp")

    temporary_file.write_text(
        json.dumps(
            {
                "fetched_at": stamp,
                "source": SOURCE_URL,
                "numbers": numbers,
            }
        ),
        encoding="utf-8",
    )

    temporary_file.replace(CACHE_FILE)


def load_from_disk() -> int:
    """Load the previously saved list into memory."""

    global _numbers, _fetched_at, _loaded

    with _lock:
        if _loaded:
            return len(_numbers)

        _loaded = True

    if not CACHE_FILE.exists():
        return 0

    try:
        data = json.loads(
            CACHE_FILE.read_text(encoding="utf-8")
        )

        saved_numbers = data.get("numbers", {})
        saved_timestamp = float(data.get("fetched_at", 0))

        if not isinstance(saved_numbers, dict):
            raise ValueError("Invalid phone-list cache format")

        with _lock:
            _numbers = saved_numbers
            _fetched_at = saved_timestamp

    except Exception:
        log.exception(
            "Could not read phone-list cache: %s",
            CACHE_FILE,
        )

    return len(_numbers)


def _download_page(
    client: httpx.Client,
    page: int,
) -> str:
    """Download one page with destination validation and a response-size limit."""

    request = client.build_request(
        "GET",
        SOURCE_URL,
        params={"page": page} if page > 1 else None,
    )

    request_url = str(request.url)

    # Validate the destination before making the request.
    validate_destination(request_url)

    chunks = []
    total_size = 0

    with client.stream("GET", request_url) as response:
        response.raise_for_status()

        content_length = response.headers.get("content-length")

        if content_length:
            try:
                if int(content_length) > MAX_RESPONSE_SIZE:
                    raise ValueError(
                        "Phone-list response is too large"
                    )
            except ValueError as exc:
                if str(exc) == "Phone-list response is too large":
                    raise

                raise ValueError(
                    "Invalid response Content-Length"
                ) from exc

        for chunk in response.iter_bytes():
            total_size += len(chunk)

            if total_size > MAX_RESPONSE_SIZE:
                raise ValueError(
                    "Phone-list response exceeded size limit"
                )

            chunks.append(chunk)

    return b"".join(chunks).decode(
        "utf-8",
        errors="replace",
    )


def refresh() -> int:
    """Download the phone list and replace the saved list.

    Raises on network errors or unexpected source changes.
    Returns the number of numbers stored.
    """

    global _numbers, _fetched_at

    if not _loaded:
        load_from_disk()

    with _refresh_lock:
        found: dict[str, dict] = {}

        page = 1
        last = 1

        timeout = httpx.Timeout(
            connect=5.0,
            read=15.0,
            write=5.0,
            pool=5.0,
        )

        with httpx.Client(
            timeout=timeout,
            headers=HEADERS,
            follow_redirects=False,
            trust_env=False,
        ) as client:

            while page <= min(last, MAX_PAGES):
                html = _download_page(client, page)

                numbers, last = parse_page(html)

                found.update(numbers)

                page += 1

                if page <= min(last, MAX_PAGES):
                    time.sleep(PAUSE)

        # Do not replace a good saved list with an unexpectedly
        # small result if the source website changes its layout.
        with _lock:
            previous_count = len(_numbers)

        if len(found) < 5 or (
            previous_count and len(found) < previous_count * 0.5
        ):
            raise RuntimeError(
                f"Source page looked different than expected "
                f"(found {len(found)} numbers); "
                f"kept the previous list."
            )

        now = time.time()

        # Save first. Only update the in-memory list if saving succeeds.
        _save(found, now)

        with _lock:
            _numbers = found
            _fetched_at = now

        log.info(
            "Scam number list refreshed: %s numbers",
            len(found),
        )

        return len(found)


def lookup(number: str) -> dict | None:
    """Return community report information if the number is listed."""

    if not settings.phone_list_enabled:
        return None

    if not _loaded:
        load_from_disk()

    normalized_number = normalize(number)

    with _lock:
        return _numbers.get(normalized_number)


def is_ready() -> bool:
    """Check whether the community phone list is available."""

    if not _loaded:
        load_from_disk()

    with _lock:
        return (
            settings.phone_list_enabled
            and bool(_numbers)
        )


def signals_for(
    number: str,
    where: str = "",
) -> list[Signal]:
    """Generate a risk signal for a community-reported phone number."""

    info = lookup(number)

    if not info:
        return []

    reports = info["reports"]

    weight = (
        45 if reports >= 5
        else 35 if reports >= 3
        else 25 if reports >= 2
        else 20
    )

    prefix = (where + " ") if where else ""

    detail = (
        f'{prefix}{number} has been reported {reports} '
        f'time{"s" if reports != 1 else ""} by users as '
        f'"{info["category"]}" '
        f"(NigeriaPhoneBook community reports, "
        f"not independently verified)"
    )

    return [
        Signal(
            "reported_number",
            weight,
            detail,
            "nigeriaphonebook",
        )
    ]


def status() -> dict:
    """Return the current phone-list status for the application."""

    if not _loaded:
        load_from_disk()

    with _lock:
        count = len(_numbers)
        fetched_at = _fetched_at

    return {
        "enabled": settings.phone_list_enabled,
        "count": count,
        "last_sync": (
            datetime.fromtimestamp(
                fetched_at,
                timezone.utc,
            ).isoformat()
            if fetched_at
            else None
        ),
        "source": SOURCE_URL,
        "refresh_hours": settings.phone_list_refresh_hours,
    }


def _loop():
    """Periodically refresh the list in the background."""

    while True:
        try:
            with _lock:
                fetched_at = _fetched_at

            stale = (
                not fetched_at
                or time.time() - fetched_at
                > settings.phone_list_refresh_hours * 3600
            )

            if stale:
                refresh()

        except Exception as exc:
            log.warning(
                "Scam number list refresh skipped: %s",
                exc,
            )

        time.sleep(3600)


def _background_loop():
    """Run the refresh loop without blocking application startup."""

    try:
        _loop()
    except Exception:
        log.exception("Phone-list background refresh stopped")


def startup_job():
    """Load the saved list and start background refreshing when enabled."""

    global _loop_started

    if not settings.phone_list_enabled:
        return

    with _lock:
        if _loop_started:
            return

        _loop_started = True

    count = load_from_disk()

    log.info(
        "Scam number list loaded from disk: %s numbers",
        count,
    )

    if settings.phone_list_refresh_hours > 0:
        thread = threading.Thread(
            target=_background_loop,
            name="confirmam-phone-list-refresh",
            daemon=True,
        )

        thread.start()


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)

    print(f"Saved {refresh()} numbers to {CACHE_FILE}")
