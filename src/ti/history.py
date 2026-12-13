"""One-off import of saved list snapshots into telescope.ti_listings, useful in case of disabled TI enrichment from the
start and enabling it after a while - needs downloaded TI lists (the ones in the lists catalog), gzip compressed (.gz)
together with the lists' SHA-256 hashes in the SHA256SUMS.txt (in the archive dir).
"""
from __future__ import annotations

import email.utils
import gzip
import hashlib
import itertools
import logging
import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path

from src.ti.catalog import ListIndex, Source, downloads, parse
from src.ti.listings import ListingsStore, SourceState, Version, update
from src.ti.updater import TiUpdater

logger = logging.getLogger(__name__)

# Snapshot names (YYYY-MM-DD_<name>.<ext>[.gz])
NAMES = {"ipsum": "ipsum", "ciarmy": "cins", "blocklist_de": "blocklist_de"}
SNAPSHOT = re.compile(r"^(\d{4}-\d{2}-\d{2})_([a-z_]+)\.[a-z]+(\.gz)?$")
IPSUM_DATE = re.compile(r"^# Last update: (.+)$", re.M)
FIREHOL_DATE = re.compile(r"^# Source File Date: (.+)$", re.M)


class HistoryError(Exception):
    """The import cannot run"""


@dataclass
class Snapshot:
    path: Path
    file: str
    at: datetime            # the version's time, from its header


@dataclass
class Result:
    our_ips: int = 0
    files: dict[str, list[Snapshot]] = field(default_factory=dict)
    problems: list[str] = field(default_factory=list)
    skipped: list[str] = field(default_factory=list)
    states: dict[str, SourceState] = field(default_factory=dict)
    summary: dict[str, tuple[int, int, int, int]] = field(default_factory=dict)


def read(path: Path) -> str:
    data = path.read_bytes()
    if path.suffix == ".gz":
        data = gzip.decompress(data)
    return data.decode("utf-8", "replace")


def version_time(text: str) -> datetime | None:
    """The time the list was generated, from its header"""
    head = text[:4096]
    m = IPSUM_DATE.search(head)
    if m:
        try:
            return email.utils.parsedate_to_datetime(m.group(1).strip()).astimezone(timezone.utc)
        except (TypeError, ValueError):
            return None
    m = FIREHOL_DATE.search(head)
    if m:
        try:
            return datetime.strptime(m.group(1).strip(), "%a %b %d %H:%M:%S UTC %Y").replace(tzinfo=timezone.utc)
        except ValueError:
            return None
    return None


def checksums(directory: Path) -> dict[str, str]:
    sums = directory / "SHA256SUMS"
    if not sums.is_file():
        return {}
    out = {}
    for line in sums.read_text().splitlines():
        parts = line.split()
        if len(parts) == 2:
            out[parts[1].lstrip("*")] = parts[0].lower()
    return out


def find_snapshots(directory: Path, result: Result) -> None:
    known = checksums(directory)
    by_time: dict[tuple[str, datetime], Snapshot] = {}
    for path in sorted(directory.iterdir()):
        m = SNAPSHOT.match(path.name)
        if not m or m.group(2) not in NAMES or not path.is_file():
            continue
        file = NAMES[m.group(2)]
        if file not in downloads():
            continue
        expected = known.get(path.name)
        if expected is None:
            result.skipped.append(f"{path.name}: not in SHA256SUMS, imported unchecked")
        elif hashlib.sha256(path.read_bytes()).hexdigest() != expected:
            result.problems.append(f"{path.name}: its SHA-256 differs from SHA256SUMS")
            continue
        try:
            text = read(path)
        except (OSError, EOFError, gzip.BadGzipFile) as e:
            result.problems.append(f"{path.name}: cannot be read ({e})")
            continue
        at = version_time(text)
        named = datetime.fromisoformat(m.group(1)).replace(tzinfo=timezone.utc)
        if at is None:
            result.problems.append(f"{path.name}: no date in its header")
            continue
        if not named - timedelta(days=1) <= at <= named + timedelta(days=2):
            result.problems.append(f"{path.name}: its header says {at:%Y-%m-%d %H:%M} UTC, far from its name")
            continue
        if not any(ListIndex(parse(s, text)).size for s in downloads()[file]):
            result.problems.append(f"{path.name}: no address in it")
            continue
        if (file, at) in by_time:
            result.skipped.append(f"{path.name}: the same version as {by_time[(file, at)].path.name}, skipped")
            continue
        by_time[(file, at)] = Snapshot(path, file, at)
    for (file, _), snap in sorted(by_time.items(), key=lambda kv: kv[1].at):
        result.files.setdefault(file, []).append(snap)


class HistoryImport:
    def __init__(self, db, updater: TiUpdater):
        self._db = db
        self._updater = updater
        self._store = ListingsStore(db)

    def run(self, directory: Path, dry_run: bool) -> Result:
        if not directory.is_dir():
            raise HistoryError(f"{directory} is not a directory")
        result = Result()
        find_snapshots(directory, result)
        if not result.files:
            raise HistoryError(f"no snapshots of our lists in {directory}")
        for file, snaps in result.files.items():
            in_use = self._updater.version_at(file)
            if in_use is not None and in_use > snaps[-1].at:
                result.problems.append(
                    f"{file}: the service already downloaded a newer version ({in_use:%Y-%m-%d %H:%M} UTC) than the "
                    f"newest snapshot ({snaps[-1].at:%Y-%m-%d %H:%M} UTC); the history can only come before it")
        if result.problems:
            return result

        first_seen = self._store.first_seen()
        result.our_ips = len(first_seen)
        for file, snaps in result.files.items():
            self._replay(file, snaps, first_seen, result)
        if dry_run:
            return result

        with self._updater.lock():
            for file, snaps in result.files.items():
                for s in downloads()[file]:
                    self._store.remove(s.source_id)
                    self._store.save(result.states[s.source_id])
                self._updater.install(file, read(snaps[-1].path), snaps[-1].at)
        return result

    def _replay(self, file: str, snaps: list[Snapshot], first_seen: list[tuple[int, datetime]], result: Result) -> None:
        sources: list[Source] = downloads()[file]
        states = {s.source_id: SourceState(s.source_id, {}) for s in sources}
        previous: dict[str, Version] = {}
        seen = 0
        for snap in snaps:
            text = read(snap.path)
            while seen < len(first_seen) and first_seen[seen][1] < snap.at:
                seen += 1
            versions = {s.source_id: Version(snap.at, ListIndex(parse(s, text))) for s in sources}
            update([(states[sid], previous.get(sid), versions[sid]) for sid in states],
                   (ip for ip, _ in itertools.islice(first_seen, seen)))
            previous = versions
            logger.info(f"TI history {file}: {snap.path.name} ({snap.at:%Y-%m-%d %H:%M} UTC), {seen} addresses checked")
        update([(states[sid], previous[sid], None) for sid in states], (ip for ip, _ in first_seen))
        for sid, state in states.items():
            result.states[sid] = state
            earliest: dict[int, tuple[datetime, int]] = {}
            for (ip, first), interval in state.changed.items():
                if ip not in earliest or first < earliest[ip][0]:
                    earliest[ip] = (first, interval.listed_before)
            result.summary[sid] = (len(state.changed), len(state.open),
                                   sum(1 for i in state.changed.values() if i.listed_before == 1),
                                   sum(1 for _, before in earliest.values() if before == 0))
