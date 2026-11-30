from __future__ import annotations

import ipaddress
import logging
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterator

from src.parser.pcap_parser import Darknet

logger = logging.getLogger(__name__)

LOG_FILE = re.compile(r"^responder_\d+_\d{14}\.tsv$")
HEADER = ["ts", "dry_run", "branch", "action", "local_ip", "local_port", "peer_ip", "peer_port", "seq", "ack", "bytes",
          "latency_us"]
BRANCHES = ("r-irregular", "r-regular")
ACTIONS = ("synack", "ack", "rst")

COLUMNS = [*HEADER, "sensor_id", "log_file"]
COLUMN_TYPES = [
    "DateTime64(6, 'UTC')", "UInt8", "LowCardinality(String)", "LowCardinality(String)", "UInt32", "UInt16", "UInt32",
    "UInt16", "UInt32", "UInt32", "UInt16", "UInt32", "LowCardinality(String)", "LowCardinality(String)",
]
LOG_COLUMNS = [
    "ingested_at", "sensor_id", "file_name", "file_sha256", "file_size", "ts_min", "ts_max", "lines", "inserted",
    "malformed", "out_of_scope", "status", "message",
]
MAX_MALFORMED_IN_LOG = 3


class EventLogError(Exception):
    """The file is not a responder event log"""


@dataclass
class LogStats:
    lines: int = 0
    inserted: int = 0
    malformed: int = 0
    out_of_scope: int = 0
    ts_min: datetime | None = None
    ts_max: datetime | None = None
    first_errors: list[str] | None = None

    def note_error(self, n: int, err: str) -> None:
        self.malformed += 1
        if self.first_errors is None:
            self.first_errors = []
        if len(self.first_errors) < MAX_MALFORMED_IN_LOG:
            self.first_errors.append(f"line {n}: {err}")


def _uint(text: str, bits: int) -> int:
    if not text.isdigit():
        raise ValueError(f"not a number: {text[:20]!r}")
    v = int(text)
    if v >= 1 << bits:
        raise ValueError(f"too large: {v}")
    return v


def _parse_line(fields: list[str]) -> tuple:
    if len(fields) != len(HEADER):
        raise ValueError(f"{len(fields)} fields instead of {len(HEADER)}")
    ts = datetime.strptime(fields[0], "%Y-%m-%d %H:%M:%S.%f").replace(tzinfo=timezone.utc)
    if fields[1] not in ("0", "1"):
        raise ValueError(f"dry_run is {fields[1][:10]!r}")
    if fields[2] not in BRANCHES:
        raise ValueError(f"unknown branch {fields[2][:20]!r}")
    if fields[3] not in ACTIONS:
        raise ValueError(f"unknown action {fields[3][:20]!r}")
    local_ip = int(ipaddress.IPv4Address(fields[4]))
    peer_ip = int(ipaddress.IPv4Address(fields[6]))
    if not fields[11].isdigit():
        raise ValueError(f"latency is {fields[11][:20]!r}")
    latency = min(int(fields[11]), (1 << 32) - 1)     # an hour-long stall would not fit; it is capped, not lost
    return (
        ts, int(fields[1]), fields[2], fields[3], local_ip, _uint(fields[5], 16), peer_ip, _uint(fields[7], 16),
        _uint(fields[8], 32), _uint(fields[9], 32), _uint(fields[10], 16), latency,
    )


def read_chunks(path: Path, darknet: Darknet, stats: LogStats, chunk_size: int) -> Iterator[list[tuple]]:
    """The lines of a log as row tuples (without sensor_id / log_file), in chunks."""
    with path.open("r", encoding="ascii", errors="replace", newline="\n") as f:
        header = f.readline().rstrip("\n").split("\t")
        if header != HEADER:
            raise EventLogError(f"not a responder event log: header {'/'.join(header)[:120]!r}")
        chunk: list[tuple] = []
        for n, line in enumerate(f, start=2):
            line = line.rstrip("\n")
            if not line:
                continue
            stats.lines += 1
            try:
                row = _parse_line(line.split("\t"))
            except ValueError as e:
                stats.note_error(n, str(e))
                continue
            if darknet and row[4] not in darknet:
                stats.out_of_scope += 1
                continue
            ts = row[0]
            if stats.ts_min is None or ts < stats.ts_min:
                stats.ts_min = ts
            if stats.ts_max is None or ts > stats.ts_max:
                stats.ts_max = ts
            chunk.append(row)
            if len(chunk) >= chunk_size:
                yield chunk
                chunk = []
        if chunk:
            yield chunk


class EventLogStore:
    """telescope.responder_events and its ingest log"""

    def __init__(self, db_client):
        self._db = db_client

    def already_ingested(self, sha256: str) -> bool:
        res = self._db.query(
            "SELECT count() FROM responder_ingest_log WHERE file_sha256 = {s:String} AND status = 'ingested'",
            parameters={"s": sha256},
        )
        return res.result_rows[0][0] > 0

    def remove_partial_rows(self, sensor_id: str, log_file: str) -> None:
        """Rows of an attempt that crashed half-way (so the retry does not duplicate them)"""
        n = self._db.query(
            "SELECT count() FROM responder_events WHERE sensor_id = {s:String} AND log_file = {f:String}",
            parameters={"s": sensor_id, "f": log_file},
        ).result_rows[0][0]
        if n:
            logger.warning(f"{sensor_id}/{log_file}: removing {n} rows of an unfinished earlier attempt before re-ingesting")
            self._db.command(
                "ALTER TABLE responder_events DELETE WHERE sensor_id = {s:String} AND log_file = {f:String}",
                parameters={"s": sensor_id, "f": log_file},
                settings={"mutations_sync": 1},
            )

    def save(self, rows: list[tuple], sensor_id: str, log_file: str) -> int:
        if not rows:
            return 0
        self._db.insert(
            "responder_events", [(*r, sensor_id, log_file) for r in rows], column_names=COLUMNS,
            column_type_names=COLUMN_TYPES,
        )
        return len(rows)

    def log_file(self, path: Path, sensor_id: str, sha256: str, status: str, stats: LogStats | None = None,
                 message: str = "") -> None:
        s = stats or LogStats()
        row = [
            datetime.now(tz=timezone.utc), sensor_id, path.name, sha256, path.stat().st_size, s.ts_min, s.ts_max,
            s.lines, s.inserted, s.malformed, s.out_of_scope, status, message,
        ]
        self._db.insert("responder_ingest_log", [row], column_names=LOG_COLUMNS)
