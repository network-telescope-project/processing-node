from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field
from datetime import date, datetime, timedelta, timezone
from ipaddress import IPv4Address

from src.enricher.ti.labels.rules import (
    ANSWER_WINDOW_S, HANDSHAKE_WINDOW_S, IOT_PORTS, MIN_TOOL_PACKETS, MIN_TOOL_SHARE, TWO_PHASE_WINDOW_S, WINDOW_DAYS,
)
from src.payloads.features import EXTRACTOR_VERSION

SYN = "bitAnd(flags, 18) = 2"
IRREGULAR = "(ip_id = 54321 OR ttl > 200 OR tcp_options = '')"
MIRAI = "tcp_seq = toUInt32(dst_ip)"
MASSCAN = "ip_id = bitAnd(bitXor(bitXor(toUInt32(dst_ip), toUInt32(dst_port)), tcp_seq), 65535)"
MAX_IOCS = 10


def _t(name: str) -> str:
    return f"toDateTime64({{{name}:String}}, 6, 'UTC')"


WS, WE, DS = _t("ws"), _t("we"), _t("ds")
ACTIVE = f"(SELECT DISTINCT src_ip FROM packets WHERE ts >= {DS} AND ts < {WE})"
CURRENT_BRANCHES = """cur AS (SELECT ip, any(branch) AS branch FROM mgmt.ip_branches WHERE flag = ''
    AND (sensor_id, valid_from) IN (SELECT sensor_id, max(valid_from) FROM mgmt.ip_branches GROUP BY sensor_id)
    GROUP BY ip)"""


def _utc(t: datetime | None) -> datetime | None:
    if t is None:
        return None
    return t if t.tzinfo else t.replace(tzinfo=timezone.utc)


@dataclass
class Evidence:
    ip: IPv4Address
    evidence_id: str
    count: int
    total: int = 0
    value: str = ""
    first_ts: datetime | None = None
    last_ts: datetime | None = None


@dataclass
class Source:
    packets: int
    syns: int
    last_seen: datetime
    dst_addrs: int
    dst_ports: int
    active_days: int
    branches: list[str]
    top_ports: list[int] = field(default_factory=list)
    first_seen: datetime | None = None
    messages: int = 0
    asn: int = 0
    asn_name: str = ""
    country: str = ""


@dataclass
class Listing:
    source_id: str
    first_listed: datetime
    ended_at: datetime | None
    extra: str

    def on(self, t: datetime) -> bool:
        return self.first_listed <= t and (self.ended_at is None or self.ended_at > t)


@dataclass
class DayData:
    day: date
    sources: dict[IPv4Address, Source]
    evidence: list[Evidence]
    listings: dict[IPv4Address, list[Listing]]
    first_versions: dict[str, datetime]


def window(day: date) -> tuple[datetime, datetime]:
    end = datetime(day.year, day.month, day.day, tzinfo=timezone.utc) + timedelta(days=1)
    return end - timedelta(days=WINDOW_DAYS), end


class EvidenceQueries:
    def __init__(self, db):
        self._db = db

    def collect(self, day: date) -> DayData:
        ws, we = window(day)
        p = {"ws": f"{ws:%Y-%m-%d %H:%M:%S}", "we": f"{we:%Y-%m-%d %H:%M:%S}", "ds": f"{day:%Y-%m-%d} 00:00:00", "xv": EXTRACTOR_VERSION}
        sources = self._sources(p)
        evidence: list[Evidence] = []
        if sources:
            evidence += self._headers(p)
            evidence += self._sequences(p)
            evidence += self._handshakes(p)
            evidence += self._two_phase(p)
            evidence += self._payloads(p, sources)
            evidence += self._iot(p)
        return DayData(day, sources, evidence, self._listings(p) if sources else {}, self._first_versions())

    def _rows(self, sql: str, p: dict):
        return self._db.query(sql, parameters=p).result_rows

    def _sources(self, p: dict) -> dict[IPv4Address, Source]:
        out = {}
        for ip, packets, syns, last, addrs, ports, days, branches in self._rows(f"""
                WITH {CURRENT_BRANCHES}
                SELECT p.src_ip, count(), countIf(bitAnd(p.flags, 18) = 2), max(p.ts), uniqExact(p.dst_ip),
                       uniqExact(p.dst_port), uniqExact(toDate(p.ts)), arraySort(groupUniqArrayIf(b.branch, b.branch != ''))
                FROM packets AS p LEFT JOIN cur AS b ON p.dst_ip = b.ip
                WHERE p.ts >= {WS} AND p.ts < {WE} AND p.src_ip IN {ACTIVE}
                GROUP BY p.src_ip""", p):
            out[ip] = Source(packets, syns, _utc(last), addrs, ports, days, list(branches))
        if not out:
            return out
        for ip, top in self._rows(f"""
                SELECT src_ip, arraySlice(arrayMap(x -> x.2, arraySort(x -> (-x.1, x.2), groupArray((c, dst_port)))), 1, 5)
                FROM (SELECT src_ip, dst_port, count() AS c FROM packets
                      WHERE ts >= {WS} AND ts < {WE} AND src_ip IN {ACTIVE} GROUP BY src_ip, dst_port)
                GROUP BY src_ip""", p):
            out[ip].top_ports = list(top)
        for ip, first in self._rows(f"""
                SELECT src_ip, min(ts) FROM packets WHERE ts < {WE} AND src_ip IN {ACTIVE} GROUP BY src_ip""", p):
            out[ip].first_seen = _utc(first)
        for ip, asn, name, country in self._rows(f"""
                SELECT ip, any(asn), any(asn_name), any(country_code) FROM source_enrichment
                WHERE ip IN {ACTIVE} GROUP BY ip""", p):
            s = out.get(ip)
            if s is not None:
                s.asn, s.asn_name, s.country = asn, name, country
        return out

    # --- A: how it scans ----------------------------------------------------------------------------------------------
    def _headers(self, p: dict) -> list[Evidence]:
        out = []
        rules = [("mirai_seq", MIRAI), ("zmap_ipid", "ip_id = 54321"), ("masscan_ipid", MASSCAN),
                 ("irregular_syn", IRREGULAR)]
        cols = ", ".join(f"countIf({c}), minIf(ts, {c}), maxIf(ts, {c})" for _, c in rules)
        for ip, syns, *rest in self._rows(f"""
                SELECT src_ip, count(), {cols} FROM packets
                WHERE ts >= {WS} AND ts < {WE} AND {SYN} AND src_ip IN {ACTIVE}
                GROUP BY src_ip""", p):
            for i, (eid, _) in enumerate(rules):
                n, first, last = rest[3 * i: 3 * i + 3]
                if eid == "mirai_seq":
                    hit = n > 0
                elif eid == "irregular_syn":
                    hit = n > 0 and n / syns >= MIN_TOOL_SHARE
                else:
                    hit = n >= MIN_TOOL_PACKETS and n / syns >= MIN_TOOL_SHARE
                if hit:
                    out.append(Evidence(ip, eid, n, syns, "", _utc(first), _utc(last)))
        return out

    def _sequences(self, p: dict) -> list[Evidence]:
        out = []
        for ip, syns, c, (targets, seqs, first, last) in self._rows(f"""
                SELECT src_ip, sum(c), max(c), argMax((targets, seqs, f, l), (c, h))
                FROM (SELECT src_ip, bitXor(bitShiftRight(tcp_seq, 16), bitAnd(tcp_seq, 65535)) AS h,
                             count() AS c, uniqExact(dst_ip, dst_port) AS targets, uniqExact(tcp_seq) AS seqs,
                             min(ts) AS f, max(ts) AS l
                      FROM packets
                      WHERE ts >= {WS} AND ts < {WE} AND {SYN} AND NOT {MIRAI} AND src_ip IN {ACTIVE}
                      GROUP BY src_ip, h)
                GROUP BY src_ip
                HAVING max(c) >= {MIN_TOOL_PACKETS}""", p):
            if targets < 2 or c / syns < MIN_TOOL_SHARE:
                continue
            if seqs == 1:
                out.append(Evidence(ip, "constant_seq", c, syns, f"the same tcp_seq to {targets} targets", _utc(first), _utc(last)))
            else:
                out.append(Evidence(ip, "nmap_seq", c, syns, f"{seqs} tcp_seq values to {targets} targets", _utc(first), _utc(last)))
        return out

    # --- B: how it answers our SYN-ACK --------------------------------------------------------------------------------
    def _handshakes(self, p: dict) -> list[Evidence]:
        out = []
        for ip, n, *rest in self._rows(f"""
                WITH s AS (SELECT peer_ip, peer_port, local_ip, local_port, ts,
                                  toUInt32(bitAnd(toUInt64(seq) + 1, 4294967295)) AS exp
                           FROM responder_events
                           WHERE ts >= {WS} AND ts < {WE} AND action = 'synack' AND dry_run = 0
                             AND peer_ip IN {ACTIVE}),
                     a AS (SELECT src_ip, src_port, dst_ip, dst_port, tcp_ack, ts AS ats, payload_len
                           FROM packets
                           WHERE ts >= {WS} AND ts < {WE} + INTERVAL {HANDSHAKE_WINDOW_S} SECOND
                             AND bitAnd(flags, 22) = 16 AND src_ip IN {ACTIVE}),
                     proof AS (SELECT s.peer_ip AS peer_ip, s.peer_port AS peer_port, s.local_ip AS local_ip,
                                      s.local_port AS local_port, 1 AS ok, max(a.payload_len > 0) AS data
                               FROM s INNER JOIN a ON a.src_ip = s.peer_ip AND a.src_port = s.peer_port
                                    AND a.dst_ip = s.local_ip AND a.dst_port = s.local_port AND a.tcp_ack = s.exp
                               WHERE a.ats >= s.ts AND a.ats < s.ts + INTERVAL {HANDSHAKE_WINDOW_S} SECOND
                               GROUP BY peer_ip, peer_port, local_ip, local_port),
                     c AS (SELECT peer_ip, peer_port, local_ip, local_port, min(ts) AS f, max(ts) AS l
                           FROM s GROUP BY peer_ip, peer_port, local_ip, local_port)
                SELECT c.peer_ip, count(),
                       countIf(pr.ok = 0), minIf(c.f, pr.ok = 0), maxIf(c.l, pr.ok = 0),
                       countIf(pr.ok = 1), minIf(c.f, pr.ok = 1), maxIf(c.l, pr.ok = 1),
                       countIf(pr.data = 1), minIf(c.f, pr.data = 1), maxIf(c.l, pr.data = 1)
                FROM c LEFT JOIN proof AS pr ON pr.peer_ip = c.peer_ip AND pr.peer_port = c.peer_port
                     AND pr.local_ip = c.local_ip AND pr.local_port = c.local_port
                GROUP BY c.peer_ip""", p):
            for i, eid in enumerate(["stateless", "handshake", "data_after_handshake"]):
                k, first, last = rest[3 * i: 3 * i + 3]
                if k:
                    out.append(Evidence(ip, eid, k, n, "", _utc(first), _utc(last)))
        return out

    def _two_phase(self, p: dict) -> list[Evidence]:
        out = []
        for ip, passive, total, k, first, last in self._rows(f"""
                WITH {CURRENT_BRANCHES},
                     irr AS (SELECT src_ip, src_port, dst_ip, dst_port, ts FROM packets
                             WHERE ts >= {WS} AND ts < {WE} AND {SYN} AND {IRREGULAR} AND src_ip IN {ACTIVE}),
                     ans AS (SELECT peer_ip, peer_port, local_ip, local_port, ts AS ats FROM responder_events
                             WHERE ts >= {WS} - INTERVAL {ANSWER_WINDOW_S} SECOND
                               AND ts < {WE} + INTERVAL {ANSWER_WINDOW_S} SECOND
                               AND action = 'synack' AND dry_run = 0 AND peer_ip IN {ACTIVE}),
                     reg AS (SELECT src_ip, dst_ip, dst_port, ts AS rts FROM packets
                             WHERE ts >= {WS} AND ts < {WE} + INTERVAL {TWO_PHASE_WINDOW_S} SECOND
                               AND {SYN} AND NOT {IRREGULAR} AND src_ip IN {ACTIVE}),
                     answered AS (SELECT i.src_ip AS src_ip, i.dst_ip AS dst_ip, i.dst_port AS dst_port, i.ts AS ts
                                  FROM irr AS i LEFT JOIN ans AS a ON a.peer_ip = i.src_ip AND a.peer_port = i.src_port
                                       AND a.local_ip = i.dst_ip AND a.local_port = i.dst_port
                                  GROUP BY i.src_ip, i.src_port, i.dst_ip, i.dst_port, i.ts
                                  HAVING max(abs(toUnixTimestamp64Micro(a.ats) - toUnixTimestamp64Micro(i.ts))
                                             <= {ANSWER_WINDOW_S * 1_000_000})),
                     cand AS (SELECT src_ip, dst_ip, dst_port, ts, 0 AS passive FROM answered
                              UNION ALL
                              SELECT i.src_ip AS src_ip, i.dst_ip AS dst_ip, i.dst_port AS dst_port, i.ts AS ts,
                                     1 AS passive
                              FROM irr AS i INNER JOIN cur AS b ON b.ip = i.dst_ip WHERE b.branch = 'passive'),
                     f AS (SELECT c.src_ip AS src_ip, c.ts AS ts, c.passive AS passive,
                                  max(r.rts > c.ts AND r.rts <= c.ts + INTERVAL {TWO_PHASE_WINDOW_S} SECOND) AS followed
                           FROM cand AS c LEFT JOIN reg AS r ON r.src_ip = c.src_ip AND r.dst_ip = c.dst_ip
                                AND r.dst_port = c.dst_port
                           GROUP BY c.src_ip, c.dst_ip, c.dst_port, c.ts, c.passive)
                SELECT src_ip, passive, count(), countIf(followed), minIf(ts, followed), maxIf(ts, followed)
                FROM f GROUP BY src_ip, passive""", p):
            out.append(Evidence(ip, "two_phase_passive" if passive else "two_phase", k, total, "", _utc(first) if k else None, _utc(last) if k else None))
        return out

    # --- C: what it sends ---------------------------------------------------------------------------------------------
    def _payloads(self, p: dict, sources: dict[IPv4Address, Source]) -> list[Evidence]:
        per_ip: dict = defaultdict(lambda: {"protocols": {}, "dl": 0, "dl_first": None, "dl_last": None, "iocs": set(),
                                            "first": None, "last": None})
        for ip, protocol, n, first, last, dl, dl_first, dl_last, iocs in self._rows(f"""
                SELECT m.src_ip, f.protocol, count(), min(m.ts), max(m.ts),
                       countIf(notEmpty(f.iocs)), minIf(m.ts, notEmpty(f.iocs)), maxIf(m.ts, notEmpty(f.iocs)),
                       groupUniqArrayArray(f.iocs)
                FROM payload_messages AS m
                INNER JOIN (SELECT sha256, protocol, iocs FROM payload_features FINAL
                            WHERE extractor_version = {{xv:UInt16}}
                              AND sha256 IN (SELECT sha256 FROM payload_messages
                                             WHERE ts >= {WS} AND ts < {WE} AND src_ip IN {ACTIVE})) AS f
                      ON m.sha256 = f.sha256
                WHERE m.ts >= {WS} AND m.ts < {WE} AND m.src_ip IN {ACTIVE}
                GROUP BY m.src_ip, f.protocol""", p):
            x = per_ip[ip]
            x["protocols"][protocol] = n
            x["first"] = min(filter(None, [x["first"], _utc(first)]))
            x["last"] = max(filter(None, [x["last"], _utc(last)]))
            if dl:
                x["dl"] += dl
                x["dl_first"] = min(filter(None, [x["dl_first"], _utc(dl_first)]))
                x["dl_last"] = max(filter(None, [x["dl_last"], _utc(dl_last)]))
                x["iocs"].update(iocs)
        out = []
        for ip, x in per_ip.items():
            total = sum(x["protocols"].values())
            if ip in sources:
                sources[ip].messages = total
            shown = ", ".join(f"{k} x{v}" for k, v in sorted(x["protocols"].items(), key=lambda kv: (-kv[1], kv[0])))
            out.append(Evidence(ip, "protocol", total, total, shown, x["first"], x["last"]))
            if x["dl"]:
                iocs = sorted(x["iocs"])
                shown = ", ".join(iocs[:MAX_IOCS]) + (f" (+{len(iocs) - MAX_IOCS} more)" if len(iocs) > MAX_IOCS else "")
                out.append(Evidence(ip, "downloader", x["dl"], total, shown, x["dl_first"], x["dl_last"]))
        return out

    # --- D: the target ------------------------------------------------------------------------------------------------
    def _iot(self, p: dict) -> list[Evidence]:
        """D1: SYNs to Mirai's telnet ports"""
        cond = f"dst_port IN {IOT_PORTS}"
        return [Evidence(ip, "iot_ports", n, syns, "", _utc(first), _utc(last))
                for ip, syns, n, first, last in self._rows(f"""
                SELECT src_ip, count(), countIf({cond}), minIf(ts, {cond}), maxIf(ts, {cond}) FROM packets
                WHERE ts >= {WS} AND ts < {WE} AND {SYN} AND src_ip IN {ACTIVE}
                GROUP BY src_ip HAVING countIf({cond}) > 0""", p)]

    # --- E: the lists -------------------------------------------------------------------------------------------------
    def _listings(self, p: dict) -> dict[IPv4Address, list[Listing]]:
        out: dict[IPv4Address, list[Listing]] = defaultdict(list)
        for source_id, ip, first, ended, extra in self._rows(f"""
                SELECT source_id, ip, first_listed, ended_at, extra FROM ti_listings FINAL
                WHERE ip IN {ACTIVE} ORDER BY source_id, ip, first_listed""", p):
            out[ip].append(Listing(source_id, _utc(first), _utc(ended), extra))
        return out

    def _first_versions(self) -> dict[str, datetime]:
        return {s: _utc(t) for s, t in self._rows(
            "SELECT source_id, min(first_listed) FROM ti_listings FINAL GROUP BY source_id", {})}
