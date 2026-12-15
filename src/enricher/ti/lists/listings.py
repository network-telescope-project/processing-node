from __future__ import annotations

import logging
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Iterable

from src.enricher.ti.lists.catalog import ListIndex

logger = logging.getLogger(__name__)

COLUMNS = ["source_id", "ip", "first_listed", "ended_at", "listed_before", "extra", "updated_at"]
COLUMN_TYPES = ["LowCardinality(String)", "UInt32", "DateTime('UTC')", "Nullable(DateTime('UTC'))", "UInt8", "String",
                "DateTime64(6, 'UTC')"]
STREAM_BLOCK = 100_000


@dataclass
class Version:
    """One version of a list - when it was downloaded and its content"""
    at: datetime
    index: ListIndex


@dataclass
class Interval:
    first_listed: datetime
    listed_before: int
    extra: str
    ended_at: datetime | None = None


class SourceState:
    """The open intervals of one list and the rows changed in this run"""

    def __init__(self, source_id: str, open_intervals: dict[int, Interval]):
        self.source_id = source_id
        self.open = open_intervals
        self.changed: dict[tuple[int, datetime], Interval] = {}
        self._fresh: set[int] = set()       # opened from the new version in this run

    def _start(self, ip: int, at: datetime, listed_before: int, extra: str) -> None:
        interval = Interval(at, listed_before, extra)
        self.open[ip] = interval
        self.changed[(ip, at)] = interval

    def _end(self, ip: int, at: datetime) -> Interval:
        interval = self.open.pop(ip)
        interval.ended_at = at
        self.changed[(ip, interval.first_listed)] = interval
        return interval

    def see(self, ip: int, current: Version | None, new: Version | None) -> None:
        if ip in self.open:
            return
        if current is not None:
            extra = current.index.get(ip)
            if extra is not None:
                self._start(ip, current.at, 1, extra)
                return
        if new is not None:
            extra = new.index.get(ip)
            if extra is not None:
                self._start(ip, new.at, 0 if current is not None else 1, extra)
                self._fresh.add(ip)

    def finish(self, new: Version) -> None:
        for ip in [ip for ip in self.open if ip not in self._fresh]:
            extra = new.index.get(ip)
            if extra is None:
                self._end(ip, new.at)
            elif extra != self.open[ip].extra:
                ended = self._end(ip, new.at)
                self._start(ip, new.at, ended.listed_before, extra)
        self._fresh.clear()

    def close_all(self, at: datetime) -> None:
        """The list is taken out of use - every open interval ends with the list's last version"""
        for ip in list(self.open):
            self._end(ip, at)


def update(states: list[tuple[SourceState, Version | None, Version | None]], our_ips: Iterable[int]) -> None:
    """One pass over our addresses for several lists (state, version in use, newly downloaded version or None)"""
    for ip in our_ips:
        for state, current, new in states:
            state.see(ip, current, new)
    for state, _, new in states:
        if new is not None:
            state.finish(new)


class ListingsStore:
    def __init__(self, db):
        self._db = db

    def load(self, source_id: str) -> SourceState:
        rows = self._db.query(
            "SELECT toUInt32(ip), first_listed, listed_before, extra FROM ti_listings FINAL "
            "WHERE source_id = {s:String} AND ended_at IS NULL",
            parameters={"s": source_id},
        ).result_rows
        return SourceState(source_id, {ip: Interval(_utc(first), before, extra) for ip, first, before, extra in rows})

    def save(self, state: SourceState) -> int:
        if not state.changed:
            return 0
        now = datetime.now(timezone.utc)
        rows = [[state.source_id, ip, i.first_listed, i.ended_at, i.listed_before, i.extra, now]
                for (ip, _), i in state.changed.items()]
        self._db.insert("ti_listings", rows, column_names=COLUMNS, column_type_names=COLUMN_TYPES)
        state.changed.clear()
        return len(rows)

    def remove(self, source_id: str) -> None:
        self._db.command(
            "ALTER TABLE ti_listings DELETE WHERE source_id = {s:String} SETTINGS mutations_sync = 1",
            parameters={"s": source_id},
        )

    def captured_ips(self):
        """Every source address in telescope.packets, streamed"""
        with self._db.query_row_block_stream("SELECT DISTINCT toUInt32(src_ip) FROM packets") as stream:
            for block in stream:
                for (ip,) in block:
                    yield ip

    def first_seen(self) -> list[tuple[int, datetime]]:
        """(address, its first packet) of every source address"""
        rows = self._db.query(
            "SELECT toUInt32(src_ip), toDateTime(min(ts), 'UTC') AS first FROM packets GROUP BY src_ip ORDER BY first"
        ).result_rows
        return [(ip, _utc(first)) for ip, first in rows]

    def counts(self) -> dict[str, tuple[int, int, int]]:
        rows = self._db.query(
            "SELECT source_id, count(), countIf(ended_at IS NULL), countIf(listed_before = 1) "
            "FROM ti_listings FINAL GROUP BY source_id"
        ).result_rows
        return {s: (n, o, b) for s, n, o, b in rows}


def _utc(t: datetime) -> datetime:
    return t if t.tzinfo else t.replace(tzinfo=timezone.utc)
