"""One-off import of the payloads of files that were ingested before payloads were stored, from the PCAP archive."""
from __future__ import annotations

import fcntl
import hashlib
import logging
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

import zstandard

from src.lifecycle.data_lifecycle_manager import INSERT_BATCH_SIZE, PCAP_ARCHIVE_DIR
from src.parser.pcap_parser import ParseStats, PcapParseError, PcapParser
from src.payloads.store import PayloadStore
from src.registry.sensor_registry import SensorNotReady, SensorRegistry

logger = logging.getLogger(__name__)

TMP_DIR = Path("/dev/shm/nt-backfill")
READ_BLOCK = 1024 * 1024
NOT_ARCHIVED = "missing from the archive, although it is newer than the oldest file there"


class BackfillError(Exception):
    """The backfill cannot run at all"""


@dataclass
class IngestedFile:
    sensor_id: str
    file_name: str
    sha256: str         # of the file as it was ingested (pcap_ingest_log)
    expected: int       # packets with payload_len > 0 in telescope.packets
    stored: int         # rows in telescope.payloads
    last: datetime | None = None    # its last packet (pcap_ingest_log.ts_max)

    @property
    def key(self) -> str:
        return f"{self.sensor_id}/{self.file_name}"


@dataclass
class Report:
    files: int = 0                  # ingested files within the payload retention
    complete: int = 0               # of them complete before this run
    todo: list[IngestedFile] = field(default_factory=list)
    expired: list[IngestedFile] = field(default_factory=list)  # incomplete, deleted by the archive retention
    archive_oldest: datetime | None = None
    filled: int = 0                 # files whose payloads were imported now
    rows: int = 0                   # payload rows imported now
    problems: dict[str, str] = field(default_factory=dict)
    left: list[IngestedFile] = field(default_factory=list)     # still incomplete at the end

    @property
    def missing(self) -> int:
        return sum(f.expected - f.stored for f in self.todo)


def ingested_files(db, max_age_days: int) -> tuple[int, list[IngestedFile]]:
    """Ingested files within the retention, the incomplete ones among them"""
    rows = db.query(
        """
        SELECT l.sensor_id, l.file_name, l.sha256, p.n, s.n, l.last
        FROM
        (
            SELECT sensor_id, file_name, argMax(file_sha256, ingested_at) AS sha256, min(ts_min) AS first,
                   max(ts_max) AS last
            FROM pcap_ingest_log WHERE status = 'ingested' GROUP BY sensor_id, file_name
        ) AS l
        LEFT JOIN
        (
            SELECT sensor_id, pcap_file, count() AS n FROM packets WHERE payload_len > 0 GROUP BY sensor_id, pcap_file
        ) AS p ON p.sensor_id = l.sensor_id AND p.pcap_file = l.file_name
        LEFT JOIN
        (
            SELECT sensor_id, pcap_file, count() AS n FROM payloads GROUP BY sensor_id, pcap_file
        ) AS s ON s.sensor_id = l.sensor_id AND s.pcap_file = l.file_name
        WHERE {days:UInt32} = 0 OR l.first >= now() - toIntervalDay({days:UInt32})
        ORDER BY l.first, l.sensor_id, l.file_name
        """,
        parameters={"days": max(max_age_days, 0)},
    ).result_rows
    files = [IngestedFile(*r) for r in rows]
    return len(files), [f for f in files if f.expected != f.stored]


def oldest_archived(archive_dir: Path) -> datetime | None:
    """Modification time of the oldest file in the archive (None if it is empty)"""
    oldest = None
    for p in archive_dir.glob("*/*"):
        if p.suffix not in (".zst", ".pcap"):
            continue
        try:
            mtime = p.stat().st_mtime
        except FileNotFoundError:       # just deleted by the archive retention
            continue
        oldest = mtime if oldest is None else min(oldest, mtime)
    return None if oldest is None else datetime.fromtimestamp(oldest, timezone.utc)


def _ended_before(f: IngestedFile, moment: datetime | None) -> bool:
    if moment is None or f.last is None:
        return False
    last = f.last if f.last.tzinfo else f.last.replace(tzinfo=timezone.utc)
    return last < moment


class Backfill:
    def __init__(self, db, store: PayloadStore, registry: SensorRegistry, archive_dir: Path = PCAP_ARCHIVE_DIR,
                 tmp_dir: Path = TMP_DIR):
        if not store.enabled:
            raise BackfillError("PAYLOAD_STORE is off: turn it on first, the ingest has to store payloads too")
        self._db = db
        self._store = store
        self._registry = registry
        self._parser = PcapParser()
        self._archive_dir = archive_dir
        self._tmp_dir = tmp_dir

    def archived(self, f: IngestedFile) -> Path | None:
        """The file in the archive: compressed, or still raw if its compression failed"""
        if Path(f.file_name).name != f.file_name:
            return None
        for name in (f.file_name + ".zst", f.file_name):
            path = self._archive_dir / f.sensor_id / name
            if path.is_file():
                return path
        return None

    def split(self, files: list[IngestedFile]) -> tuple[list[IngestedFile], list[IngestedFile], datetime | None]:
        oldest = oldest_archived(self._archive_dir)
        expired = {f.key for f in files if _ended_before(f, oldest) and self.archived(f) is None}
        return [f for f in files if f.key not in expired], [f for f in files if f.key in expired], oldest

    def _start(self) -> Report:
        report = Report()
        report.files, incomplete = ingested_files(self._db, self._store.max_age_days)
        report.complete = report.files - len(incomplete)
        report.todo, report.expired, report.archive_oldest = self.split(incomplete)
        return report

    def plan(self) -> Report:
        """What a run would do, without changing anything"""
        report = self._start()
        for f in report.todo:
            if self.archived(f) is None:
                report.problems[f.key] = NOT_ARCHIVED
        return report

    def run(self) -> Report:
        lock = self._lock()
        try:
            report = self._start()
            for n, f in enumerate(report.todo, start=1):
                try:
                    rows = self._fill(f)
                except _Skip as e:
                    if self.split([f])[1]:
                        logger.info(f"[{n}/{len(report.todo)}] {f.key}: deleted by the archive retention meanwhile")
                        continue
                    report.problems[f.key] = str(e)
                    logger.warning(f"[{n}/{len(report.todo)}] {f.key}: skipped, {e}")
                    continue
                report.filled += 1
                report.rows += rows
                if rows != f.expected:
                    report.problems[f.key] = f"{rows} payloads read from the archive, {f.expected} packets with payload in the DB"
                logger.info(f"[{n}/{len(report.todo)}] {f.key}: {rows} payloads (expected {f.expected})")
            _, left = ingested_files(self._db, self._store.max_age_days)
            report.left, report.expired, report.archive_oldest = self.split(left)
            return report
        finally:
            lock.close()

    def _lock(self):
        """One backfill at a time (they share TMP_DIR)"""
        self._tmp_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        lock = (self._tmp_dir / ".lock").open("w")
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            lock.close()
            raise BackfillError(f"another backfill is running ({self._tmp_dir})")
        for old in self._tmp_dir.iterdir():
            if old.name != ".lock":
                old.unlink()
        return lock

    def _fill(self, f: IngestedFile) -> int:
        """Import the payloads of one file; returns the rows written"""
        archived = self.archived(f)
        if archived is None:
            raise _Skip(NOT_ARCHIVED)
        try:
            # The address filter of the ingest: archiving keeps the file's original modification time
            darknet = self._registry.darknet_for(f.sensor_id, datetime.fromtimestamp(archived.stat().st_mtime, timezone.utc))
        except SensorNotReady as e:
            raise _Skip(str(e)) from e
        except FileNotFoundError as e:
            raise _Skip(NOT_ARCHIVED) from e

        pcap = self._tmp_dir / f.file_name if archived.suffix == ".zst" else archived
        try:
            sha256 = self._unpack(archived, pcap)
            if sha256 != f.sha256:
                raise _Skip("its content differs from the file that was ingested (sha256)")
            self._store.remove_partial_rows(f.sensor_id, f.file_name)
            rows = 0
            try:
                for chunk in self._parser.parse_chunks(pcap, ParseStats(), INSERT_BATCH_SIZE, darknet):
                    rows += self._store.save(chunk.payloads, f.sensor_id, f.file_name)
            except PcapParseError as e:
                self._store.remove_partial_rows(f.sensor_id, f.file_name)
                raise _Skip(f"unreadable: {e}") from e
            return rows
        finally:
            if pcap != archived:
                pcap.unlink(missing_ok=True)

    @staticmethod
    def _unpack(archived: Path, pcap: Path) -> str:
        h = hashlib.sha256()
        try:
            with archived.open("rb") as src:
                if pcap == archived:
                    for block in iter(lambda: src.read(READ_BLOCK), b""):
                        h.update(block)
                    return h.hexdigest()
                with pcap.open("wb") as dst:
                    reader = zstandard.ZstdDecompressor().stream_reader(src)
                    for block in iter(lambda: reader.read(READ_BLOCK), b""):
                        h.update(block)
                        dst.write(block)
        except FileNotFoundError as e:
            raise _Skip(NOT_ARCHIVED) from e
        except zstandard.ZstdError as e:
            raise _Skip(f"cannot be unpacked: {e}") from e
        except OSError as e:
            raise _Skip(f"cannot be read or unpacked: {e}") from e
        return h.hexdigest()


class _Skip(Exception):
    """This file cannot be completed now (says why)"""


def table_sizes(db) -> list[tuple[str, int, str]]:
    """(table, rows, size on disk) of the payload tables"""
    return db.query(
        "SELECT table, sum(rows), formatReadableSize(sum(bytes_on_disk)) FROM system.parts "
        "WHERE active AND database = currentDatabase() AND table IN ('payloads', 'payload_blobs') "
        "GROUP BY table ORDER BY table"
    ).result_rows


def distinct_contents(db) -> int:
    return db.query("SELECT uniqExact(sha256) FROM payload_blobs").first_row[0]
