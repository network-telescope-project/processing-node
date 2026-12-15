"""One-off import of saved list snapshots into telescope.ti_listings, useful in case of disabled TI enrichment from the
start and enabling it after a while.

Needs the lists (the ones in the lists catalog) in the layout the service keeps with TI_RAW_KEEP_DAYS > 0:
    <dir>/<YYYY-MM-DD>/<list>.txt.zst and a SHA256SUMS in each day's dir
"""
from __future__ import annotations

import hashlib
import itertools
import logging
import re
from dataclasses import dataclass, field
from datetime import date, datetime, timezone
from pathlib import Path

import zstandard

from src.enricher.ti.lists.catalog import ListIndex, Source, downloads, parse
from src.enricher.ti.lists.listings import ListingsStore, SourceState, Version, update
from src.enricher.ti.lists.updater import TiUpdater

logger = logging.getLogger(__name__)

# Kept copies: <YYYY-MM-DD>/<list>.txt.zst
KEPT = re.compile(r"^([a-z0-9_]+)\.txt\.zst$")


class HistoryError(Exception):
    """The import cannot run"""


@dataclass
class Snapshot:
    path: Path
    file: str
    at: datetime


@dataclass
class Result:
    our_ips: int = 0
    files: dict[str, list[Snapshot]] = field(default_factory=dict)
    problems: list[str] = field(default_factory=list)
    skipped: list[str] = field(default_factory=list)
    states: dict[str, SourceState] = field(default_factory=dict)
    summary: dict[str, tuple[int, int, int, int]] = field(default_factory=dict)


def read(path: Path) -> str:
    return zstandard.ZstdDecompressor().decompress(path.read_bytes()).decode("utf-8", "replace")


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
    for day_dir in sorted(directory.iterdir()):
        try:
            day = date.fromisoformat(day_dir.name)
        except ValueError:
            continue
        if not day_dir.is_dir():
            continue
        known = checksums(day_dir)
        for path in sorted(day_dir.iterdir()):
            m = KEPT.match(path.name)
            if not m or not path.is_file():
                continue
            file, name = m.group(1), f"{day_dir.name}/{path.name}"
            if file not in downloads():
                result.skipped.append(f"{name}: not a list in use, skipped")
                continue
            expected = known.get(path.name)
            if expected is None:
                result.problems.append(f"{name}: not in its SHA256SUMS")
                continue
            if hashlib.sha256(path.read_bytes()).hexdigest() != expected:
                result.problems.append(f"{name}: its SHA-256 differs from SHA256SUMS")
                continue
            at = datetime.fromtimestamp(int(path.stat().st_mtime), timezone.utc)
            if at.date() != day:
                result.problems.append(f"{name}: its time (mtime {at:%Y-%m-%d %H:%M} UTC) is not on {day}; "
                                       "copied without keeping the times? (rsync -a, cp -a, scp -p)")
                continue
            try:
                text = read(path)
            except (OSError, zstandard.ZstdError) as e:
                result.problems.append(f"{name}: cannot be read ({e})")
                continue
            if not any(ListIndex(parse(s, text)).size for s in downloads()[file]):
                result.problems.append(f"{name}: no address in it")
                continue
            result.files.setdefault(file, []).append(Snapshot(path, file, at))
    for snaps in result.files.values():
        snaps.sort(key=lambda s: s.at)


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
        if not result.files and not result.problems:
            raise HistoryError(f"no snapshots of our lists (YYYY-MM-DD/<list>.txt.zst) in {directory}")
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
            logger.info(f"TI history {file}: {snap.path.parent.name}/{snap.path.name} ({snap.at:%Y-%m-%d %H:%M} UTC), {seen} addresses checked")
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
