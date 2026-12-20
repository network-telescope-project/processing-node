from __future__ import annotations

import fcntl
import logging
import os
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path

from src.enricher.ti.groups import inherit, params as P, tracking
from src.enricher.ti.groups.runner import Run, cluster, write
from src.enricher.ti.labels.generator import COMPLETE_AFTER, LabelGenerator

logger = logging.getLogger(__name__)

LOCK_FILE = Path(os.environ.get("GROUPS_LOCK_FILE", "/dev/shm/nt-ti.lock"))
MIN_KEEP_DAYS = P.LOOKBACK_DAYS + 1
HOUR = timedelta(hours=1)


def keep_days() -> int:
    """GROUPS_HOURLY_KEEP_DAYS, at least LOOKBACK_DAYS + 1 (tracking looks that far back)"""
    days = int(os.environ.get("GROUPS_HOURLY_KEEP_DAYS", "21"))
    if days < MIN_KEEP_DAYS:
        logger.error(f"GROUPS_HOURLY_KEEP_DAYS={days} is below {MIN_KEEP_DAYS} (tracking looks {P.LOOKBACK_DAYS} "
                     f"days back): {MIN_KEEP_DAYS} is used")
        days = MIN_KEEP_DAYS
    return days


def apply_retention(db, days: int) -> None:
    """Hourly results are deleted after the given days; daily ones, trial runs and group_runs stay."""
    for table in ("group_members", "group_states"):
        engine = db.query("SELECT engine_full FROM system.tables WHERE database = currentDatabase() AND name = {t:String}",
                          parameters={"t": table}).first_row[0]
        if f"TTL as_of + toIntervalDay({int(days)}) WHERE kind = 'hourly'" not in engine:
            db.command(f"ALTER TABLE {table} MODIFY TTL as_of + INTERVAL {int(days)} DAY DELETE WHERE kind = 'hourly'")


class Busy(Exception):
    pass


def lock(wait: bool):
    handle = LOCK_FILE.open("a")
    try:
        fcntl.flock(handle, fcntl.LOCK_EX if wait else fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        handle.close()
        raise Busy(f"another process holds {LOCK_FILE}")
    return handle


def floor_hour(t: datetime) -> datetime:
    return t.astimezone(timezone.utc).replace(minute=0, second=0, microsecond=0)


def is_midnight(as_of: datetime) -> bool:
    return as_of.hour == 0 and as_of.minute == 0 and as_of.second == 0


_CHAIN_SQL = "kind IN ('hourly', 'daily') AND params_version = {v:UInt16} AND variant = ''"


def last_run(db) -> datetime | None:
    """as_of of the chain's newest run (also a failed one - the chain went past it)"""
    t = db.query(f"SELECT max(as_of), count() FROM group_runs WHERE {_CHAIN_SQL}",
                 parameters={"v": P.PARAMS_VERSION}).first_row
    return t[0].replace(tzinfo=timezone.utc) if t[1] else None


def first_run(db) -> datetime | None:
    t = db.query(f"SELECT min(as_of), count() FROM group_runs WHERE {_CHAIN_SQL}",
                 parameters={"v": P.PARAMS_VERSION}).first_row
    return t[0].replace(tzinfo=timezone.utc) if t[1] else None


def delete_from(db, start: datetime) -> None:
    """Remove the chain's runs from start on (a replay computes them again)"""
    p = {"v": P.PARAMS_VERSION, "t": f"{start:%Y-%m-%d %H:%M:%S}"}
    where = f"{_CHAIN_SQL} AND as_of >= toDateTime({{t:String}}, 'UTC')"
    for table in ("group_runs", "group_members", "group_states"):
        if db.query(f"SELECT count() FROM {table} WHERE {where}", parameters=p).first_row[0]:
            db.command(f"ALTER TABLE {table} DELETE WHERE {where}", parameters=p, settings={"mutations_sync": 1})


@dataclass
class Readiness:
    ok: bool
    waiting: list
    silent: list


def readiness(labels: LabelGenerator, as_of: datetime, now: datetime | None = None) -> Readiness:
    if is_midnight(as_of):
        c = labels.completeness((as_of - timedelta(days=1)).date(), now=now)
    else:
        c = labels.ready(as_of - timedelta(hours=P.WINDOW_HOURS), as_of, now=now)
    return Readiness(c.ok, c.waiting, c.silent)


def step(db, labels: LabelGenerator, as_of: datetime, silent=()) -> tuple[Run, dict | None]:
    """Computes and writes one run of the chain. Returns the run and (at midnight) what the labels inherited."""
    result = None
    if is_midnight(as_of):
        result = labels.compute((as_of - timedelta(days=1)).date())
        labels.write(result)
    kind = "daily" if is_midnight(as_of) else "hourly"
    try:
        run = cluster(db, as_of, kind=kind, silent=silent)
        tracking.track(run, tracking.load(db, as_of))
    except Exception as e:
        logger.exception(f"{as_of:%Y-%m-%d %H:%M}: the run failed")
        run = Run(kind, as_of, P.WINDOW_HOURS, silent=list(silent), error=f"{type(e).__name__}: {e}"[:1000])
        run.max_group_id = tracking.load(db, as_of).max_group_id
    write(db, run)
    inherited = None
    if result is not None and not run.error:
        inherited = labels.inherit(result, inherit.from_run(run))
        labels.write(result)
    return run, inherited


def computed(db, labels_only: bool = False) -> list[tuple]:
    """(end of the data, computed at) of the chain's runs (or of the label days) of the last 60 days"""
    if labels_only:
        rows = db.query("SELECT as_of_day + 1, max(computed_at) FROM indicators "
                        "WHERE as_of_day >= today() - 60 GROUP BY as_of_day").result_rows
        return [(datetime(d.year, d.month, d.day, tzinfo=timezone.utc), c.replace(tzinfo=timezone.utc))
                for d, c in rows]
    return [(a.replace(tzinfo=timezone.utc), c.replace(tzinfo=timezone.utc)) for a, c in db.query(
        f"SELECT as_of, max(computed_at) FROM group_runs WHERE {_CHAIN_SQL} AND as_of >= now() - INTERVAL 60 DAY "
        f"GROUP BY as_of", parameters={"v": P.PARAMS_VERSION}).result_rows]


def late_files(db, since: datetime, done: list[tuple]) -> list[tuple]:
    if not done:
        return []
    p = {"s": f"{since:%Y-%m-%d %H:%M:%S.%f}"}
    late = []
    for kind, table in (("pcap", "pcap_ingest_log"), ("responder log", "responder_ingest_log")):
        for s, f, t, ingested in db.query(
                f"SELECT sensor_id, file_name, ts_min, ingested_at FROM {table} WHERE status = 'ingested' "
                f"AND ts_min IS NOT NULL AND ingested_at > toDateTime64({{s:String}}, 3, 'UTC')",
                parameters=p).result_rows:
            t, ingested = t.replace(tzinfo=timezone.utc), ingested.replace(tzinfo=timezone.utc)
            if any(end > t and at < ingested for end, at in done):
                late.append((kind, s, f, t))
    return sorted(late, key=lambda r: r[3])


def replay_advice(db, start: datetime, now: datetime) -> str:
    """The command that brings the data of start into the results"""
    hour = floor_hour(start)
    first = first_run(db)
    oldest = now - timedelta(days=keep_days() - P.LOOKBACK_DAYS)
    if first is None or hour <= first:
        return f"python -m src.enricher.ti.groups replay --from {hour:%Y-%m-%dT%H}"
    if hour < oldest:
        return (f"python -m src.enricher.ti.groups replay --from {first:%Y-%m-%dT%H} (the whole chain: "
                f"{hour:%Y-%m-%d %H}:00 is older than {keep_days() - P.LOOKBACK_DAYS} days, its history is deleted)")
    return f"python -m src.enricher.ti.groups replay --from {hour:%Y-%m-%dT%H}"


def start_hour(now: datetime) -> datetime:
    """Where a chain without runs starts - the newest hour whose data can be complete (the past only by replay)"""
    return floor_hour(now - COMPLETE_AFTER)
