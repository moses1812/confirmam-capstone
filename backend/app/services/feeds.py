
"""Public threat feeds -> feed_domains table.

First run: loads data/feeds/phishing_domains_seed.txt.gz.
Online refresh: Phishing.Database, OpenPhish and URLhaus.

Run manually with:
    python -m app.services.feeds sync

Or let the server refresh automatically every FEED_REFRESH_HOURS.
"""

import gzip
import logging
import sys
import time
from pathlib import Path
from urllib.parse import urlparse

import httpx
from sqlalchemy import delete, func, select
from sqlalchemy.orm import Session

from ..config import settings
from ..db import SessionLocal
from ..models import FeedDomain
from .url_analyzer import is_trusted


log = logging.getLogger("confirmam.feeds")

DATA = Path(__file__).resolve().parent.parent.parent / "data"
STAMP = DATA / "feeds" / ".last_sync"

SOURCES = {
    "phishdb": (
        "https://raw.githubusercontent.com/mitchellkrogza/Phishing.Database/master/phishing-domains-ACTIVE.txt",
        "hosts",
    ),
    "openphish": (
        "https://openphish.com/feed.txt",
        "urls",
    ),
    "urlhaus": (
        "https://urlhaus.abuse.ch/downloads/text_online/",
        "urls",
    ),
}

_popular: set[str] | None = None


def _popular_hosts() -> set[str]:
    """Load popular legitimate hosts to avoid broad false positives."""
    global _popular

    if _popular is None:
        p = DATA / "benign_hosts.txt"

        _popular = (
            {
                line.strip().lower()
                for line in p.read_text(
                    encoding="utf-8",
                    errors="ignore",
                ).splitlines()
                if line.strip()
            }
            if p.exists()
            else set()
        )

    return _popular


def _clean_hosts(lines, kind: str) -> set[str]:
    """Normalize feed entries and discard invalid or trusted hosts."""
    out = set()

    for line in lines:
        line = line.strip().lower()

        if not line or line.startswith("#"):
            continue

        try:
            host = (
                urlparse(line).hostname or ""
                if kind == "urls"
                else line
            )
        except ValueError:
            continue

        if host.startswith("www."):
            host = host[4:]

        if (
            not host
            or "." not in host
            or len(host) > 250
        ):
            continue

        if kind == "urls":
            if host in _popular_hosts() or is_trusted(host):
                continue

        out.add(host)

    return out


def _replace_source(
    db: Session,
    source: str,
    hosts: set[str],
) -> int:
    """Replace one source's entries in a single database transaction."""

    try:
        db.execute(
            delete(FeedDomain).where(
                FeedDomain.source == source
            )
        )

        rows = [
            {"host": host, "source": source}
            for host in hosts
        ]

        stmt = FeedDomain.__table__.insert()

        if db.bind.dialect.name == "sqlite":
            stmt = stmt.prefix_with("OR IGNORE")

        for i in range(0, len(rows), 10000):
            db.execute(stmt, rows[i:i + 10000])

        db.commit()

        return len(rows)

    except Exception:
        db.rollback()
        raise


def load_seed(db: Session) -> int:
    """Load the offline phishing-domain snapshot."""
    seed = DATA / "feeds" / "phishing_domains_seed.txt.gz"

    if not seed.exists():
        return 0

    with gzip.open(
        seed,
        "rt",
        encoding="utf-8",
        errors="ignore",
    ) as f:
        hosts = _clean_hosts(f, "hosts")

    return _replace_source(db, "seed", hosts)


def sync_online(db: Session) -> dict[str, int | str]:
    """Download and update each online threat feed independently."""
    results: dict[str, int | str] = {}

    for name, (url, kind) in SOURCES.items():
        try:
            response = httpx.get(
                url,
                timeout=60,
                follow_redirects=False,
                trust_env=False,
                headers={
                    "User-Agent": "ConfirmAm/0.3"
                },
            )

            response.raise_for_status()

            hosts = _clean_hosts(
                response.text.splitlines(),
                kind,
            )

            results[name] = _replace_source(
                db,
                name,
                hosts,
            )

            log.info(
                "%s feed updated: %s hosts",
                name,
                results[name],
            )

        except Exception as exc:
            db.rollback()

            results[name] = (
                f"failed: {type(exc).__name__}"
            )

            log.warning(
                "%s feed update failed (%s)",
                name,
                type(exc).__name__,
            )

    all_sources_succeeded = (
        len(results) == len(SOURCES)
        and all(
            isinstance(value, int)
            for value in results.values()
        )
    )

    if all_sources_succeeded:
        # Remove the offline snapshot only after every online
        # source has refreshed successfully.
        db.execute(
            delete(FeedDomain).where(
                FeedDomain.source == "seed"
            )
        )
        db.commit()

        STAMP.parent.mkdir(
            parents=True,
            exist_ok=True,
        )

        STAMP.write_text(
            str(time.time()),
            encoding="utf-8",
        )

        log.info("All online threat feeds refreshed successfully.")

    else:
        log.warning(
            "One or more feeds failed. "
            "The offline seed has been preserved."
        )

    return results


def feed_count(db: Session) -> int:
    """Return the total number of stored feed entries."""
    return (
        db.scalar(
            select(func.count()).select_from(FeedDomain)
        )
        or 0
    )


def startup_job():
    """Load offline data and refresh feeds in a background thread."""
    try:
        with SessionLocal() as db:
            if feed_count(db) == 0:
                log.info("Loading offline phishing seed ...")

                log.info(
                    "Seed loaded: %s hosts",
                    load_seed(db),
                )

            stale = (
                not STAMP.exists()
                or (
                    time.time()
                    - float(STAMP.read_text(encoding="utf-8") or 0)
                )
                > settings.feed_refresh_hours * 3600
            )

            if settings.feed_refresh_hours > 0 and stale:
                log.info(
                    "Refreshing online feeds: %s",
                    sync_online(db),
                )

    except Exception:
        log.exception("Feed startup job failed")


def lookup(db: Session, host: str) -> str | None:
    """Find a listed host or one of its parent domains."""
    parts = (
        host.lower()
        .removeprefix("www.")
        .split(".")
    )

    candidates = [
        ".".join(parts[i:])
        for i in range(len(parts) - 1)
    ]

    if not candidates:
        return None

    return db.scalar(
        select(FeedDomain.source)
        .where(FeedDomain.host.in_(candidates))
        .limit(1)
    )


if __name__ == "__main__":
    from ..db import Base, engine

    Base.metadata.create_all(engine)

    with SessionLocal() as session:
        if len(sys.argv) > 1 and sys.argv[1] == "seed":
            print("seed:", load_seed(session))
        else:
            print(sync_online(session))

        print("feed rows:", feed_count(session))
