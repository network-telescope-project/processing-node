from __future__ import annotations

import fcntl
import hashlib
import logging
import os
import time
from bisect import bisect_left, bisect_right
from collections import defaultdict
from dataclasses import dataclass
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

from src.health import alerts
from src.parser.pcap_parser import Darknet
from src.payloads.features import EXTRACTOR_VERSION, declared_length, extract
from src.payloads.store import PAYLOAD_MAX_AGE_DAYS

logger = logging.getLogger(__name__)

MAX_MESSAGE = 4096
WAIT = timedelta(seconds=60)
WINDOW = timedelta(days=2)
IDLE = timedelta(hours=2)
SLOW_SECONDS = 180
LOCK_FILE = Path("/dev/shm/nt-messages.lock")
SYN = 0x02

MESSAGE_COLUMNS = ["ts", "sensor_id", "src_ip", "src_port", "dst_ip", "dst_port", "tcp_ack", "syn", "sha256", "length",
                   "segments", "copies", "truncated", "pcap_file"]
MESSAGE_TYPES = ["DateTime64(6, 'UTC')", "LowCardinality(String)", "UInt32", "UInt16", "UInt32", "UInt16", "UInt32",
                 "UInt8", "FixedString(32)", "UInt16", "UInt16", "UInt16", "UInt8", "LowCardinality(String)"]
FEATURE_COLUMNS = ["sha256", "extractor_version", "protocol", "template_id", "iocs", "ja4", "sni", "length", "preview",
                   "last_seen"]
FEATURE_TYPES = ["FixedString(32)", "UInt16", "LowCardinality(String)", "FixedString(16)", "Array(String)", "String",
                 "LowCardinality(String)", "UInt16", "String", "DateTime64(6, 'UTC')"]
TEMPLATE_COLUMNS = ["extractor_version", "template_id", "protocol", "template"]
TEMPLATE_TYPES = ["UInt16", "FixedString(16)", "LowCardinality(String)", "String"]
BLOB_COLUMNS = ["sha256", "length", "content", "last_seen"]
BLOB_TYPES = ["FixedString(32)", "UInt16", "String", "DateTime64(6, 'UTC')"]
LOG_COLUMNS = ["built_at", "sensor_id", "pcap_file", "messages", "truncated"]

conditions = alerts.Conditions("messages", repeat_seconds=86400)


class Busy(Exception):
    """Another run is building messages (the service or the command)"""


@dataclass
class Segment:
    ts: datetime
    src_ip: int
    src_port: int
    dst_ip: int
    dst_port: int
    tcp_flags: int
    seq: int
    ack: int
    content: bytes
    pcap_file: str


@dataclass
class Message:
    ts: datetime
    src_ip: int
    src_port: int
    dst_ip: int
    dst_port: int
    tcp_ack: int
    syn: bool
    content: bytes
    segments: int
    copies: int
    truncated: bool
    pcap_file: str


def _offset(seq: int, ref: int) -> int:
    """seq relative to ref, across the 2^32 wrap-around"""
    d = (seq - ref) & 0xFFFFFFFF
    return d - (1 << 32) if d >= (1 << 31) else d


def _message(first: Segment, content: bytes, segments: int, copies: int, more: bool, syn: bool) -> Message:
    if len(content) > MAX_MESSAGE:
        content, more = content[:MAX_MESSAGE], True
    declared = declared_length(content)
    truncated = more or (declared is not None and declared > len(content))
    return Message(first.ts, first.src_ip, first.src_port, first.dst_ip, first.dst_port, first.ack, syn, content,
                   segments, copies, truncated, first.pcap_file)


def join(segments: list[Segment]) -> list[Message]:
    """One message per connection: key (src, src_port, dst, dst_port, tcp_ack)"""
    groups: dict[tuple, list[Segment]] = defaultdict(list)
    for s in segments:
        kind, number = ("syn", s.seq) if s.tcp_flags & SYN else ("data", s.ack)
        groups[(kind, s.src_ip, s.src_port, s.dst_ip, s.dst_port, number)].append(s)

    out = []
    for key, segs in groups.items():
        segs.sort(key=lambda s: s.ts)
        first = segs[0]
        if key[0] == "syn":
            out.append(_message(first, first.content, 1, len(segs), False, True))
            continue
        ordered = sorted(((_offset(s.seq, first.seq), i, s) for i, s in enumerate(segs)), key=lambda t: (t[0], t[1]))
        start = ordered[0][0]
        data = bytearray()
        end = start
        used = 0
        more = False
        for offset, _, s in ordered:
            if offset > end:
                more = True
                break
            tail = s.content[end - offset :]
            if tail:
                data += tail
                end += len(tail)
                used += 1
            if len(data) > MAX_MESSAGE:
                break
        copies = sum(1 for offset, _, _ in ordered if offset == start)
        out.append(_message(first, bytes(data), used, copies, more, False))
    out.sort(key=lambda m: m.ts)
    return out


@dataclass
class File:
    sensor_id: str
    name: str
    ts_min: datetime
    ts_max: datetime
    ingested_at: datetime

    @property
    def key(self) -> tuple[str, str]:
        return self.sensor_id, self.name


@dataclass
class Plan:
    todo: list[File]
    missed: list[File]


def _utc(t: datetime) -> datetime:
    return t if t.tzinfo else t.replace(tzinfo=timezone.utc)


def _micros(t: datetime) -> int:
    return int(_utc(t).timestamp() * 1_000_000)


class _Neighbours:
    """The files of one sensor whose time span is within WAIT of a given file's"""

    def __init__(self, files: list[File]):
        self._files = sorted(files, key=lambda f: f.ts_min)
        self._starts = [f.ts_min for f in self._files]
        self._span = max((f.ts_max - f.ts_min for f in files), default=timedelta(0))

    def of(self, f: File) -> list[File]:
        lo = bisect_left(self._starts, f.ts_min - WAIT - self._span)
        hi = bisect_right(self._starts, f.ts_max + WAIT)
        return [g for g in self._files[lo:hi] if g.ts_max >= f.ts_min - WAIT]


def plan(files: list[File], built: dict[tuple[str, str], datetime], now: datetime) -> Plan:
    by_sensor: dict[str, list[File]] = defaultdict(list)
    for f in files:
        by_sensor[f.sensor_id].append(f)
    todo: list[File] = []
    seen: set[tuple[str, str]] = set()
    for sensor_files in by_sensor.values():
        neighbours = _Neighbours(sensor_files)
        newest = max(f.ts_max for f in sensor_files)
        candidates = {}
        for f in sensor_files:
            if f.ingested_at >= now - WINDOW:
                for g in neighbours.of(f):
                    candidates[g.key] = g
        for f in candidates.values():
            seen.add(f.key)
            ready = newest >= f.ts_max + WAIT or f.ingested_at <= now - IDLE
            done = built.get(f.key)
            stale = done is None or any(g.ingested_at > done for g in neighbours.of(f))
            if ready and stale:
                todo.append(f)
    missed = [f for f in files if f.key not in seen and f.key not in built]
    return Plan(sorted(todo, key=lambda f: (f.ts_min, f.sensor_id)), sorted(missed, key=lambda f: f.ts_min))


@dataclass
class Built:
    messages: int = 0
    truncated: int = 0


class MessageBuilder:
    def __init__(self, db, registry, max_age_days: int = PAYLOAD_MAX_AGE_DAYS, lock_file: Path = LOCK_FILE):
        self._db = db
        self._registry = registry
        self._max_age_days = max_age_days
        self._lock_file = lock_file

    def lock(self):
        handle = self._lock_file.open("a")
        try:
            fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            handle.close()
            raise Busy("another run is building payload messages")
        return handle

    def own(self) -> Darknet:
        """Every address the telescope has had: <SELF> in templates, never an IOC"""
        prefixes = [p for _, p, _, _ in self._registry.prefixes(open_only=False)]
        return Darknet(" ".join([*prefixes, os.environ.get("DARKNET_NETS", "")]))

    def files(self, now: datetime) -> list[File]:
        """The ingested files whose payloads are still kept"""
        rows = self._db.query(
            "SELECT sensor_id, file_name, argMax(ts_min, ingested_at), argMax(ts_max, ingested_at), max(ingested_at) "
            "FROM pcap_ingest_log WHERE status = 'ingested' AND ts_min IS NOT NULL AND ts_max IS NOT NULL "
            "GROUP BY sensor_id, file_name"
        ).result_rows
        oldest = now - timedelta(days=self._max_age_days) if self._max_age_days > 0 else None
        files = [File(s, n, _utc(a), _utc(b), _utc(i)) for s, n, a, b, i in rows]
        return [f for f in files if oldest is None or f.ts_max >= oldest]

    def built(self) -> dict[tuple[str, str], datetime]:
        rows = self._db.query(
            "SELECT sensor_id, pcap_file, max(built_at) FROM payload_message_log GROUP BY sensor_id, pcap_file"
        ).result_rows
        return {(s, f): _utc(t) for s, f, t in rows}

    def segments(self, f: File) -> list[Segment]:
        where = ("sensor_id = {s:String} AND ts >= fromUnixTimestamp64Micro({lo:Int64}) "
                 "AND ts <= fromUnixTimestamp64Micro({hi:Int64})")
        params = {"s": f.sensor_id, "lo": _micros(f.ts_min - WAIT), "hi": _micros(f.ts_max + WAIT)}
        contents = dict(self._db.query(
            f"SELECT sha256, any(content) FROM payload_blobs WHERE sha256 IN (SELECT sha256 FROM payloads WHERE {where}) "
            "GROUP BY sha256",
            parameters=params, query_formats={"FixedString": "bytes", "String": "bytes"},
        ).result_rows)
        rows = self._db.query(
            "SELECT ts, toUInt32(src_ip), src_port, toUInt32(dst_ip), dst_port, tcp_flags, tcp_seq, tcp_ack, sha256, "
            f"pcap_file FROM payloads WHERE {where}",
            parameters=params, query_formats={"FixedString": "bytes"},
        ).result_rows
        out = []
        for ts, src, sport, dst, dport, flags, seq, ack, digest, pcap in rows:
            content = contents.get(digest)
            if content is None:
                raise RuntimeError(f"{f.sensor_id}/{pcap}: a payload points to content that is not stored")
            out.append(Segment(_utc(ts), src, sport, dst, dport, flags, seq, ack, content, pcap))
        return out

    def build(self, f: File, own) -> Built:
        """(Re)build the messages of one file"""
        started = datetime.now(timezone.utc)
        messages = [m for m in join(self.segments(f)) if m.pcap_file == f.name]
        self._remove(f)

        known: dict[bytes, list] = {}
        blobs: dict[bytes, list] = {}
        rows = []
        for m in messages:
            digest = hashlib.sha256(m.content).digest()
            rows.append((m.ts, f.sensor_id, m.src_ip, m.src_port, m.dst_ip, m.dst_port, m.tcp_ack, int(m.syn), digest,
                         len(m.content), m.segments, m.copies, int(m.truncated), f.name))
            seen = known.setdefault(digest, [m.content, m.ts])
            seen[1] = max(seen[1], m.ts)
            if m.segments != 1 or m.truncated:
                blobs[digest] = [digest, len(m.content), m.content, seen[1]]

        features = []
        templates = {}
        for digest, (content, last) in known.items():
            x = extract(content, own)
            features.append((digest, EXTRACTOR_VERSION, x.protocol, x.template_id.encode(), x.iocs, x.ja4, x.sni,
                             len(content), x.preview, last))
            templates[x.template_id] = (EXTRACTOR_VERSION, x.template_id.encode(), x.protocol, x.template)

        if blobs:
            for b in blobs.values():
                b[3] = known[b[0]][1]
            self._db.insert("payload_blobs", list(blobs.values()), column_names=BLOB_COLUMNS, column_type_names=BLOB_TYPES)
        if rows:
            self._db.insert("payload_messages", rows, column_names=MESSAGE_COLUMNS, column_type_names=MESSAGE_TYPES)
            self._db.insert("payload_features", features, column_names=FEATURE_COLUMNS, column_type_names=FEATURE_TYPES)
            self._db.insert("payload_templates", list(templates.values()), column_names=TEMPLATE_COLUMNS, column_type_names=TEMPLATE_TYPES)
        result = Built(len(rows), sum(1 for m in messages if m.truncated))
        self._db.insert("payload_message_log", [[started, f.sensor_id, f.name, result.messages, result.truncated]], column_names=LOG_COLUMNS)
        return result

    def _remove(self, f: File) -> None:
        """Messages of an earlier build (or of one that stopped half-way)"""
        n = self._db.query(
            "SELECT count() FROM payload_messages WHERE sensor_id = {s:String} AND pcap_file = {f:String}",
            parameters={"s": f.sensor_id, "f": f.name},
        ).first_row[0]
        if n:
            self._db.command(
                "ALTER TABLE payload_messages DELETE WHERE sensor_id = {s:String} AND pcap_file = {f:String}",
                parameters={"s": f.sensor_id, "f": f.name},
                settings={"mutations_sync": 1},
            )

    def hourly(self) -> None:
        started = time.monotonic()
        try:
            handle = self.lock()
        except Busy as e:
            logger.info(f"Payload messages: skipped, {e}")
            return
        except OSError as e:
            conditions.update(("fails",), f"PAYLOAD MESSAGES: cannot use the lock {self._lock_file}: {e}",
                              "payload messages work again", after=2, level=logging.ERROR)
            return
        try:
            now = datetime.now(timezone.utc)
            p = plan(self.files(now), self.built(), now)
            own = self.own() if p.todo else None
            total = Built()
            for f in p.todo:
                r = self.build(f, own)
                total.messages += r.messages
                total.truncated += r.truncated
        except Exception as e:
            logger.exception(f"Payload messages: {e}")
            conditions.update(("fails",), f"PAYLOAD MESSAGES FAIL, the ingest goes on: {str(e)[:300]}",
                              "payload messages work again", after=2, level=logging.ERROR)
            return
        finally:
            handle.close()
        conditions.update(("fails",), None, "payload messages work again")

        took = time.monotonic() - started
        if p.todo:
            logger.info(f"Payload messages: {len(p.todo)} files, {total.messages} messages ({total.truncated} truncated) "
                        f"in {took:.1f} s")
        conditions.update(
            ("slow",),
            f"PAYLOAD MESSAGES: the hourly run took {took / 60:.1f} min (more than {SLOW_SECONDS // 60} min), and the "
            f"ingest waits while it runs."
            if took > SLOW_SECONDS else None,
            f"payload messages take under {SLOW_SECONDS} s again",
        )
        conditions.update(
            ("missed",),
            f"PAYLOAD MESSAGES: {len(p.missed)} ingested file(s) older than {WINDOW.days} days have no messages "
            f"({p.missed[0].ts_min:%Y-%m-%d} to {p.missed[-1].ts_min:%Y-%m-%d}). Run as telescope: python -m src.payloads "
            f"messages --from {p.missed[0].ts_min:%Y-%m-%d} --to {p.missed[-1].ts_min:%Y-%m-%d}"
            if p.missed else None,
            "payload messages: every ingested file has its messages",
        )

    def chosen(self, first: date | None, last: date | None) -> tuple[list[File], dict[tuple[str, str], datetime]]:
        now = datetime.now(timezone.utc)
        files = [f for f in self.files(now)
                 if (first is None or f.ts_min.date() >= first) and (last is None or f.ts_min.date() <= last)]
        return sorted(files, key=lambda f: (f.ts_min, f.sensor_id)), self.built()

    def rebuild(self, files: list[File], progress=None) -> Built:
        """Every given file, built before or not (also after a backfill)"""
        handle = self.lock()
        try:
            own = self.own()
            total = Built()
            for i, f in enumerate(files, 1):
                r = self.build(f, own)
                total.messages += r.messages
                total.truncated += r.truncated
                if progress:
                    progress(i, f, r)
            return total
        finally:
            handle.close()

