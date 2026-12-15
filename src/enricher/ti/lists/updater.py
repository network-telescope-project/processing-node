from __future__ import annotations

import fcntl
import hashlib
import logging
import os
import shutil
from dataclasses import dataclass
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

import requests
import zstandard

from src.health import alerts
from src.enricher.ti.lists import catalog
from src.enricher.ti.lists.catalog import ListIndex, Source, ack_scanners_text, catalog_rows, downloads, parse
from src.enricher.ti.lists.listings import ListingsStore, SourceState, Version, update

logger = logging.getLogger(__name__)

TI_ENABLED = os.environ.get("TI_ENABLED", "true").strip().lower() in ("1", "true", "yes")
TI_DIR = Path(os.environ.get("TI_DIR", "/var/lib/network-telescope/data/ti"))
TI_RAW_KEEP_DAYS = int(os.environ.get("TI_RAW_KEEP_DAYS", "0"))     # 0 = no list archiving

FETCH_HOUR_UTC = 4
STALE_GRACE_HOURS = 24
TIMEOUT = 60
USER_AGENT = "network-telescope-ti/1.0"

conditions = alerts.Conditions("ti", repeat_seconds=86400)


class TiBusy(Exception):
    """Another run holds the lists (the service or a command)"""


@dataclass
class Download:
    file: str
    at: datetime
    text: str


def sync_catalog(db) -> None:
    stored = db.query(
        "SELECT source_id, catalog_version, enabled, name, source_class, category, fp_risk, url FROM ti_sources "
        "WHERE catalog_version = {v:UInt16} ORDER BY source_id",
        parameters={"v": catalog.CATALOG_VERSION},
    ).result_rows
    rows = catalog_rows()
    if not stored:
        now = datetime.now(timezone.utc).replace(microsecond=0)
        db.insert("ti_sources", [list(r) + [now] for r in rows], column_names=[
            "source_id", "catalog_version", "enabled", "name", "source_class", "category", "fp_risk", "url", "added_at"])
        logger.info(f"TI catalog version {catalog.CATALOG_VERSION} stored ({len(rows)} lists)")
    elif [tuple(r) for r in stored] != rows:
        conditions.update(("catalog",), "TI CATALOG: src/enricher/ti/lists/catalog.py differs from telescope.ti_sources under the same "
                          f"CATALOG_VERSION {catalog.CATALOG_VERSION}. Raise CATALOG_VERSION; the stored catalog was kept.",
                          level=logging.ERROR)
        return
    newest = db.query("SELECT max(catalog_version) FROM ti_sources").first_row[0]
    if newest > catalog.CATALOG_VERSION:
        logger.warning(f"telescope.ti_sources has catalog version {newest}, newer than this code's {catalog.CATALOG_VERSION}")
    conditions.update(("catalog",), None)


class TiUpdater:
    def __init__(self, db, ti_dir: Path = TI_DIR, raw_keep_days: int = TI_RAW_KEEP_DAYS):
        self._db = db
        self._dir = ti_dir
        self._raw_keep_days = raw_keep_days
        self._store = ListingsStore(db)

    # -- files ---------------------------------------------------------------------------------------------------------

    def path(self, file: str) -> Path:
        return self._dir / f"{file}.txt"

    def current(self, file: str) -> tuple[datetime, str] | None:
        path = self.path(file)
        try:
            at = datetime.fromtimestamp(int(path.stat().st_mtime), timezone.utc)
            return at, path.read_text("utf-8", "replace")
        except FileNotFoundError:
            return None

    def version_at(self, file: str) -> datetime | None:
        try:
            return datetime.fromtimestamp(int(self.path(file).stat().st_mtime), timezone.utc)
        except FileNotFoundError:
            return None

    def lock(self):
        self._dir.mkdir(parents=True, exist_ok=True)
        handle = (self._dir / ".lock").open("w")
        try:
            fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            handle.close()
            raise TiBusy(f"another TI run is in progress ({self._dir}/.lock)")
        return handle

    def install(self, file: str, text: str, at: datetime) -> None:
        tmp = self._dir / f".{file}.txt.tmp"
        tmp.write_text(text, "utf-8")
        stamp = at.timestamp()
        os.utime(tmp, (stamp, stamp))
        os.replace(tmp, self.path(file))

    def keep_history(self, file: str, text: str, at: datetime) -> None:
        if self._raw_keep_days <= 0:
            return
        day_dir = self._dir / "history" / f"{at:%Y-%m-%d}"
        day_dir.mkdir(parents=True, exist_ok=True)
        name = f"{file}.txt.zst"
        data = zstandard.ZstdCompressor(level=10).compress(text.encode("utf-8"))
        path = day_dir / name
        path.write_bytes(data)
        stamp = at.timestamp()
        os.utime(path, (stamp, stamp))
        sums = day_dir / "SHA256SUMS"
        lines = [line for line in (sums.read_text().splitlines() if sums.exists() else []) if line.split()[-1:] != [name]]
        lines.append(f"{hashlib.sha256(data).hexdigest()}  {name}")
        sums.write_text("".join(f"{line}\n" for line in sorted(lines, key=lambda line: line.split()[-1])))

    def prune_history(self, today: date) -> None:
        history = self._dir / "history"
        if self._raw_keep_days <= 0 or not history.is_dir():
            return
        oldest = today - timedelta(days=self._raw_keep_days)
        for day_dir in history.iterdir():
            try:
                day = date.fromisoformat(day_dir.name)
            except ValueError:
                continue
            if day < oldest:
                shutil.rmtree(day_dir)
                logger.info(f"TI history: deleted {day_dir.name} (older than {self._raw_keep_days} days)")

    # -- downloading ---------------------------------------------------------------------------------------------------

    @staticmethod
    def due(sources: list[Source], version_at: datetime | None, now: datetime) -> bool:
        if version_at is None:
            return True
        slot = now.replace(hour=FETCH_HOUR_UTC, minute=0, second=0, microsecond=0)
        if slot > now:
            slot -= timedelta(days=1)
        return version_at < slot - timedelta(days=sources[0].every_days - 1)

    @staticmethod
    def download(source: Source) -> str:
        resp = requests.get(source.url, headers={"User-Agent": USER_AGENT}, timeout=TIMEOUT)
        resp.raise_for_status()
        if source.fmt == "ack_scanners":
            return ack_scanners_text(resp.content)
        return resp.content.decode("utf-8", "replace")

    def fetch(self, file: str, sources: list[Source], now: datetime) -> Download | None:
        try:
            text = self.download(sources[0])
            if not any(ListIndex(parse(s, text)).size for s in sources):
                raise ValueError("no address in it (an error page?)")
        except Exception as e:
            logger.warning(f"TI {file}: download failed, the version in use stays: {str(e)[:200]}")
            return None
        return Download(file, now, text)

    # -- the hourly run ------------------------------------------------------------------------------------------------

    def hourly(self) -> None:
        try:
            self.run()
        except TiBusy as e:
            logger.info(f"TI: skipped, {e}")

    def run(self, force: bool = False, now: datetime | None = None) -> dict[str, str]:
        """Download what is due (everything with force), check our addresses, write the changes."""
        try:
            handle = self.lock()
        except OSError as e:
            conditions.update(("dir",), f"TI LISTS: cannot use TI_DIR {self._dir}: {e}", level=logging.ERROR)
            return {}
        conditions.update(("dir",), None)
        try:
            return self._run(force, now or datetime.now(timezone.utc))
        finally:
            handle.close()

    def _run(self, force: bool, now: datetime) -> dict[str, str]:
        now = now.replace(microsecond=0)
        self._close_disabled()
        result: dict[str, str] = {}
        work = []       # (file, [(state, current, new)], download)
        for file, sources in downloads().items():
            in_use = self.current(file)
            new = None
            if force or self.due(sources, in_use[0] if in_use else None, now):
                new = self.fetch(file, sources, now)
                result[file] = "downloaded" if new else "download failed, the version in use stays"
            else:
                result[file] = "up to date"
            if new is None and in_use is None:
                continue
            states = []
            for s in sources:
                current = Version(in_use[0], ListIndex(parse(s, in_use[1]))) if in_use else None
                fresh = Version(new.at, ListIndex(parse(s, new.text))) if new else None
                states.append((self._store.load(s.source_id), current, fresh))
            work.append((file, states, new))

        if work:
            update([st for _, states, _ in work for st in states], self._store.captured_ips())
        for file, states, new in work:
            written = sum(self._store.save(state) for state, _, _ in states)
            if new is not None:
                self.keep_history(file, new.text, new.at)
                self.install(file, new.text, new.at)
                sizes = ", ".join(f"{state.source_id} {fresh.index.size} entries, {len(state.open)} of ours"
                                  for state, _, fresh in states)
                logger.info(f"TI {file}: new version ({sizes}), {written} rows written")
            elif written:
                logger.info(f"TI {file}: {written} new addresses found on the version in use")
        self.check_stale(now)
        self.prune_history(now.date())
        return result

    def _close_disabled(self) -> None:
        for s in catalog.SOURCES:
            if s.enabled:
                continue
            state = self._store.load(s.source_id)
            if state.open:
                at = self.version_at(s.file_name) or datetime.now(timezone.utc).replace(microsecond=0)
                state.close_all(at)
                logger.info(f"TI {s.source_id}: disabled, {self._store.save(state)} open intervals ended at {at}")

    def check_stale(self, now: datetime) -> None:
        for file, sources in downloads().items():
            at = self.version_at(file)
            limit = timedelta(days=sources[0].every_days, hours=STALE_GRACE_HOURS)
            problem = None
            if at is None:
                problem = f"TI LIST {file}: no version downloaded yet"
            elif now - at > limit:
                problem = f"TI LIST {file}: not updated since {at:%Y-%m-%d %H:%M} UTC; the checks use that version"
            conditions.update(("stale", file), problem, resolved=f"TI list {file} is updated again")

    # -- status --------------------------------------------------------------------------------------------------------

    def status(self) -> list[tuple]:
        counts = self._store.counts()
        rows = []
        for file, sources in downloads().items():
            in_use = self.current(file)
            for s in sources:
                entries = ListIndex(parse(s, in_use[1])).size if in_use else 0
                rows.append((s.source_id, in_use[0] if in_use else None, entries, *counts.get(s.source_id, (0, 0, 0))))
        return rows

