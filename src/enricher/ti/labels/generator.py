"""Evidence and labels of one day: checks the day's data is complete, computes and replaces the day's rows"""
from __future__ import annotations

import ipaddress
import logging
from collections import Counter
from dataclasses import dataclass, field
from datetime import date, datetime, timedelta, timezone

import maxminddb

from src.enricher.metadata.metadata_enricher import ASN_DB
from src.enricher.ti.lists.catalog import BY_ID
from src.enricher.ti.labels.evidence import DayData, Evidence, EvidenceQueries, window
from src.enricher.ti.labels.rules import (
    INTENT_EVIDENCE, LABELS, MALICIOUS_LABELS, RULESET_VERSION, STRENGTH, TWO_PHASE_WINDOW_S, decide_label, novelty,
    reasons,
)
from src.health.ingest_watchdog import INGEST_STALE_SECONDS
from src.payloads.features import EXTRACTOR_VERSION
from src.payloads.messages import WAIT
from src.payloads.store import PAYLOAD_STORE

logger = logging.getLogger(__name__)

COMPLETE_AFTER = timedelta(seconds=TWO_PHASE_WINDOW_S)
EVIDENCE_COLUMNS = ["day", "src_ip", "evidence_id", "ruleset_version", "strength", "count", "total", "value",
                    "first_ts", "last_ts", "computed_at"]
INDICATOR_COLUMNS = ["as_of_day", "ip", "ruleset_version", "label", "label_rank", "confidence", "family", "reasons",
                     "conflict", "new_strict", "new_loose", "threat_lists", "allowlists", "first_seen", "last_seen",
                     "packets", "syns", "messages", "dst_addrs", "dst_ports", "active_days", "branches", "top_ports",
                     "asn", "asn_name", "prefix", "country", "group_id", "computed_at"]
COLUMN = {name: i for i, name in enumerate(INDICATOR_COLUMNS)}
INHERITED_CONFIDENCE = "medium"


def _utc(t: datetime | None) -> datetime | None:
    if t is None:
        return None
    return t if t.tzinfo else t.replace(tzinfo=timezone.utc)


@dataclass
class Completeness:
    waiting: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    silent: list[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return not self.waiting


@dataclass
class DayResult:
    day: date
    sources: int
    evidence: list[list]
    indicators: list[list]
    threat_fp: dict = field(default_factory=dict)

    def label_counts(self) -> Counter:
        return Counter(row[3] for row in self.indicators)


class LabelGenerator:
    def __init__(self, db, ruleset_version: int = RULESET_VERSION):
        self._db = db
        self._version = ruleset_version
        self._queries = EvidenceQueries(db)

    def completeness(self, day: date, now: datetime | None = None) -> Completeness:
        """The data of the day's evidence window is complete"""
        return self.ready(*window(day), now=now)

    def ready(self, ws: datetime, we: datetime, now: datetime | None = None) -> Completeness:
        """Every sensor active in [ws, we) has its pcaps, the messages of those pcaps and its responder logs up to 10 min past we"""
        now = now or datetime.now(timezone.utc)
        need = we + COMPLETE_AFTER
        stale = timedelta(seconds=INGEST_STALE_SECONDS)
        result = Completeness()
        if need > now:
            result.waiting.append(f"the window ends at {we:%Y-%m-%d %H:%M} UTC, data is complete 10 min later")
            return result

        files = self._db.query(
            "SELECT sensor_id, file_name, argMax(ts_min, ingested_at), argMax(ts_max, ingested_at), max(ingested_at) "
            "FROM pcap_ingest_log WHERE status = 'ingested' AND ts_min IS NOT NULL AND ts_max IS NOT NULL "
            "GROUP BY sensor_id, file_name"
        ).result_rows
        by_sensor: dict[str, list[tuple]] = {}
        for sensor, name, lo, hi, ingested in files:
            by_sensor.setdefault(sensor, []).append((name, _utc(lo), _utc(hi), _utc(ingested)))

        for sensor, sensor_files in sorted(by_sensor.items()):
            newest = max(f[2] for f in sensor_files)
            if newest < ws or min(f[1] for f in sensor_files) >= we:
                continue
            if newest < need:
                last_ingest = max(f[3] for f in sensor_files)
                if now - last_ingest > stale:
                    result.notes.append(f"{sensor}: no pcap since {last_ingest:%Y-%m-%d %H:%M} UTC, not waiting for it")
                    result.silent.append(sensor)
                else:
                    result.waiting.append(f"{sensor}: pcaps reach {newest:%Y-%m-%d %H:%M} UTC, need {need:%Y-%m-%d %H:%M} UTC")
                    continue
            if PAYLOAD_STORE:
                behind = self._messages_behind(sensor, sensor_files, ws, we)
                if behind:
                    result.waiting.append(f"{sensor}: messages of {len(behind)} pcaps not built yet (first: {behind[0]})")

        for sensor, first, newest, last_ingest in self._db.query(
                "SELECT sensor_id, min(ts_min), max(ts_max), max(ingested_at) FROM responder_ingest_log "
                "WHERE ts_min IS NOT NULL AND ts_max IS NOT NULL GROUP BY sensor_id ORDER BY sensor_id").result_rows:
            first, newest, last_ingest = _utc(first), _utc(newest), _utc(last_ingest)
            if first >= we or newest < ws:
                continue
            if newest < need:
                if now - last_ingest > stale:
                    result.notes.append(f"{sensor}: no responder log since {last_ingest:%Y-%m-%d %H:%M} UTC, not waiting for it")
                    if sensor not in result.silent:
                        result.silent.append(sensor)
                else:
                    result.waiting.append(f"{sensor}: responder logs reach {newest:%Y-%m-%d %H:%M} UTC, need {need:%Y-%m-%d %H:%M} UTC")

        old = self._old_features(ws, we)
        if old:
            first = date.fromisoformat(old[0]) - timedelta(days=1)
            result.waiting.append(f"messages of {', '.join(old)} have no templates of extractor version {EXTRACTOR_VERSION} "
                                  f"yet: run python -m src.payloads messages --from {first} --to {old[-1]}")
        return result

    def _old_features(self, ws: datetime, we: datetime) -> list[str]:
        p = {"ws": f"{ws:%Y-%m-%d %H:%M:%S}", "we": f"{we:%Y-%m-%d %H:%M:%S}", "v": EXTRACTOR_VERSION}
        window_sql = ("ts >= toDateTime64({ws:String}, 6, 'UTC') AND ts < toDateTime64({we:String}, 6, 'UTC')")
        return [d for (d,) in self._db.query(
            f"SELECT toString(toDate(ts)) AS d FROM payload_messages WHERE {window_sql} AND sha256 NOT IN "
            f"(SELECT sha256 FROM payload_features WHERE extractor_version = {{v:UInt16}} AND sha256 IN "
            f"(SELECT sha256 FROM payload_messages WHERE {window_sql})) GROUP BY d ORDER BY d", parameters=p).result_rows]

    def _messages_behind(self, sensor: str, files: list[tuple], ws: datetime, we: datetime) -> list[str]:
        """Files with packets in the window whose messages were not built since they or a neighbor were ingested"""
        built = {name: _utc(t) for name, t in self._db.query(
            "SELECT pcap_file, max(built_at) FROM payload_message_log WHERE sensor_id = {s:String} GROUP BY pcap_file",
            parameters={"s": sensor}).result_rows}
        behind = []
        for name, lo, hi, _ in sorted(files, key=lambda f: f[1]):
            if hi < ws or lo >= we:
                continue
            done = built.get(name)
            neighbours = [g for g in files if g[1] <= hi + WAIT and g[2] >= lo - WAIT]
            if done is None or any(g[3] > done for g in neighbours):
                behind.append(name)
        return behind

    def compute(self, day: date) -> DayResult:
        data = self._queries.collect(day)
        computed_at = datetime.now(timezone.utc)
        evidence = data.evidence + self._lists(data)
        by_ip: dict = {}
        for e in evidence:
            if e.count > 0:
                by_ip.setdefault(e.ip, set()).add(e.evidence_id)

        indicators = []
        threat_fp = {}
        reader = asn_reader()
        for ip, s in sorted(data.sources.items()):
            asn, asn_name, prefix = network(reader, ip, s.asn, s.asn_name)
            ev = by_ip.get(ip, set())
            label, confidence, family, conflict = decide_label(ev)
            listings = data.listings.get(ip, [])
            at_first = [BY_ID[l.source_id].fp_risk for l in listings
                        if l.source_id in BY_ID and BY_ID[l.source_id].source_class == "threat" and l.on(s.first_seen)]
            threat_fp[ip] = at_first
            new_strict, new_loose = novelty(label, at_first)
            threat, allow = self._on_lists(listings, data, data_end(day))
            indicators.append([day, ip, self._version, label, LABELS.index(label), confidence, family, reasons(ev),
                               conflict, new_strict, new_loose, sorted(threat), sorted(allow), s.first_seen,
                               s.last_seen, s.packets, s.syns, s.messages, s.dst_addrs, s.dst_ports, s.active_days,
                               s.branches, s.top_ports, asn, asn_name, prefix, s.country, 0, computed_at])
        if reader is not None:
            reader.close()

        rows = [[day, e.ip, e.evidence_id, self._version, STRENGTH[e.evidence_id], e.count, e.total, e.value,
                 e.first_ts, e.last_ts, computed_at]
                for e in sorted(evidence, key=lambda e: (e.ip, e.evidence_id))]
        return DayResult(day, len(data.sources), rows, indicators, threat_fp)

    def inherit(self, result: DayResult, groups: dict) -> Counter:
        """Labels from the day's activity groups, changes result in place"""
        counts = Counter()
        computed_at = result.indicators[0][COLUMN["computed_at"]] if result.indicators else datetime.now(timezone.utc)
        start = datetime(result.day.year, result.day.month, result.day.day, tzinfo=timezone.utc)
        for row in result.indicators:
            g = groups.get(row[COLUMN["ip"]])
            if g is None:
                continue
            row[COLUMN["group_id"]] = g.group_id
            if g.link not in ("strong", "medium") or g.category not in MALICIOUS_LABELS:
                continue
            own = set(row[COLUMN["reasons"]])
            if own & INTENT_EVIDENCE:
                counts["own_intent"] += 1
                continue
            if "allowlisted" in own:
                row[COLUMN["conflict"]] = 1
                counts["conflict"] += 1
            else:
                label = g.category
                row[COLUMN["label"]], row[COLUMN["label_rank"]] = label, LABELS.index(label)
                row[COLUMN["confidence"]] = INHERITED_CONFIDENCE
                row[COLUMN["family"]] = g.family
                at_first = result.threat_fp.get(row[COLUMN["ip"]], [])
                row[COLUMN["new_strict"]], row[COLUMN["new_loose"]] = novelty(label, at_first)
                counts[label] += 1
            row[COLUMN["reasons"]] = reasons(own | {"inherited_from"})
            result.evidence.append([result.day, row[COLUMN["ip"]], "inherited_from", self._version,
                                    STRENGTH["inherited_from"], 1, g.size, g.value, start,
                                    start + timedelta(days=1) - timedelta(microseconds=1), computed_at])
        result.evidence.sort(key=lambda r: (r[1], r[2]))
        return counts

    @staticmethod
    def _on_lists(listings: list, data: DayData, t: datetime) -> tuple[dict, dict]:
        """{source_id: listing} of the threat lists and allowlists the IP is on at time t."""
        threat, allow = {}, {}
        for l in listings:
            source = BY_ID.get(l.source_id)
            if source is None:
                continue
            if source.source_class == "allowlist":
                if l.on(max(t, data.first_versions.get(l.source_id, t))):
                    allow[l.source_id] = l
            elif source.source_class == "threat" and l.on(t):
                threat[l.source_id] = l
        return threat, allow

    def _lists(self, data: DayData) -> list[Evidence]:
        out = []
        t = data_end(data.day)
        for ip in sorted(data.sources):
            threat, allow = self._on_lists(data.listings.get(ip, []), data, t)
            for eid, lists in (("allowlisted", allow), ("ti_listed", threat)):
                if lists:
                    value = "; ".join(f"{sid} ({l.extra})" if l.extra else sid for sid, l in sorted(lists.items()))
                    first = min(l.first_listed for l in lists.values())
                    out.append(Evidence(ip, eid, len(lists), 0, value, first, None))
        return out

    def write(self, result: DayResult) -> None:
        """Replace the day's rows of this ruleset version (an evidence that no longer holds must not stay)"""
        p = {"d": result.day, "v": self._version}
        for table, column in (("source_evidence", "day"), ("indicators", "as_of_day")):
            n = self._db.query(f"SELECT count() FROM {table} WHERE {column} = {{d:Date}} AND ruleset_version = {{v:UInt16}}",
                               parameters=p).first_row[0]
            if n:
                self._db.command(f"ALTER TABLE {table} DELETE WHERE {column} = {{d:Date}} AND ruleset_version = {{v:UInt16}}",
                                 parameters=p, settings={"mutations_sync": 1})
        if result.evidence:
            self._db.insert("source_evidence", result.evidence, column_names=EVIDENCE_COLUMNS)
        if result.indicators:
            self._db.insert("indicators", result.indicators, column_names=INDICATOR_COLUMNS)


def data_end(day: date) -> datetime:
    return window(day)[1]


def asn_reader():
    if not ASN_DB.exists():
        logger.warning(f"GeoLite2-ASN not found ({ASN_DB}): prefix stays empty, ASN from source_enrichment. "
                       f"Run by hand: set GEOIP_DB_DIR as the service does (setup.sh: <project>/docker/geoip)")
        return None
    return maxminddb.open_database(str(ASN_DB))


def network(reader, ip, asn: int, asn_name: str) -> tuple[int, str, str]:
    """(asn, asn_name, prefix) from one GeoLite2-ASN record, so they match (without it the ASN of source_enrichment)"""
    if reader is None:
        return asn, asn_name, ""
    record, prefix_len = reader.get_with_prefix_len(str(ip))
    if not record:
        return asn, asn_name, ""
    prefix = str(ipaddress.ip_network(f"{ip}/{prefix_len}", strict=False))
    return record.get("autonomous_system_number", 0), record.get("autonomous_system_organization", ""), prefix
