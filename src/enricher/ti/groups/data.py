from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field
from datetime import date, datetime

from src.enricher.ti.groups.behaviour_view import Activity
from src.enricher.ti.groups.families import Template
from src.enricher.ti.groups import params as P
from src.payloads.features import EXTRACTOR_VERSION

WS, WE = "toDateTime64({ws:String}, 6, 'UTC')", "toDateTime64({we:String}, 6, 'UTC')"
WINDOW = f"ts >= {WS} AND ts < {WE}"
M_WINDOW = f"m.ts >= {WS} AND m.ts < {WE}"
SHAS = f"(SELECT sha256 FROM payload_messages WHERE {WINDOW})"
FEATURES = (f"(SELECT sha256, template_id, protocol, ja4, iocs FROM payload_features FINAL "
            f"WHERE extractor_version = {{xv:UInt16}} AND sha256 IN {SHAS})")
ATTEMPTS = f"""att AS (SELECT src_ip, dst_ip, dst_port, min(ts) AS t FROM packets
                      WHERE {WINDOW} AND bitAnd(flags, 18) = 2
                      GROUP BY src_ip, src_port, dst_ip, dst_port, tcp_seq)"""
BRANCHES = f"""br AS (SELECT ip, any(branch) AS branch FROM mgmt.ip_branches WHERE flag = ''
                     AND (sensor_id, valid_from) IN (SELECT sensor_id, max(valid_from) FROM mgmt.ip_branches
                                                     WHERE valid_from <= toDateTime({{we:String}}, 'UTC')
                                                     GROUP BY sensor_id)
                     GROUP BY ip)"""


@dataclass
class WindowData:
    sources: list = field(default_factory=list)
    source_templates: dict = field(default_factory=dict)
    templates: list = field(default_factory=list)
    iocs: dict = field(default_factory=dict)
    activity: dict = field(default_factory=dict)
    branch_sizes: dict = field(default_factory=dict)


class WindowQueries:
    def __init__(self, db):
        self._db = db

    def _rows(self, sql: str, p: dict):
        return self._db.query(sql, parameters=p).result_rows

    def collect(self, window_start: datetime, as_of: datetime) -> WindowData:
        p = {"ws": f"{window_start:%Y-%m-%d %H:%M:%S}", "we": f"{as_of:%Y-%m-%d %H:%M:%S}", "xv": EXTRACTOR_VERSION}
        data = WindowData()
        data.sources = sorted(ip for (ip,) in self._rows(f"SELECT DISTINCT src_ip FROM packets WHERE {WINDOW}", p))
        if not data.sources:
            return data
        self._payloads(p, data)
        self._activity(p, data, window_start)
        return data

    def _payloads(self, p: dict, data: WindowData) -> None:
        sources = defaultdict(set)
        protocol_of = {}
        for ip, tid, protocol, ja4 in self._rows(f"""
                SELECT m.src_ip, toString(f.template_id), any(f.protocol), any(f.ja4)
                FROM payload_messages AS m INNER JOIN {FEATURES} AS f ON m.sha256 = f.sha256
                WHERE {M_WINDOW}
                GROUP BY m.src_ip, f.template_id""", p):
            data.source_templates.setdefault(ip, set()).add(tid)
            sources[tid].add(ip)
            protocol_of[tid] = (protocol, ja4)
        if not sources:
            return
        for tid, text in self._rows(f"""
                SELECT toString(template_id), any(template) FROM payload_templates FINAL
                WHERE extractor_version = {{xv:UInt16}}
                  AND template_id IN (SELECT template_id FROM {FEATURES})
                GROUP BY template_id""", p):
            if tid in protocol_of:
                protocol, ja4 = protocol_of[tid]
                data.templates.append(Template(tid, protocol, ja4, text, len(sources[tid])))
        for ip, iocs in self._rows(f"""
                SELECT m.src_ip, groupUniqArrayArray(f.iocs)
                FROM payload_messages AS m INNER JOIN {FEATURES} AS f ON m.sha256 = f.sha256
                WHERE {M_WINDOW} AND notEmpty(f.iocs)
                GROUP BY m.src_ip""", p):
            data.iocs[ip] = set(iocs)

    def _activity(self, p: dict, data: WindowData, window_start: datetime) -> None:
        for ip, n, addresses, targets, gap_us in self._rows(f"""
                WITH {ATTEMPTS}
                SELECT src_ip, count(), uniqExact(dst_ip), uniqExact(dst_ip, dst_port),
                       arrayReduce('quantileExact(0.5)',
                                   arrayPopFront(arrayDifference(arraySort(groupArray(toUnixTimestamp64Micro(t))))))
                FROM att GROUP BY src_ip""", p):
            data.activity[ip] = Activity(n, {}, (gap_us or 0) / 1e6, {}, addresses, targets, {})
        for ip, port, n in self._rows(f"WITH {ATTEMPTS} SELECT src_ip, dst_port, count() FROM att GROUP BY src_ip, dst_port", p):
            data.activity[ip].ports[port] = n
        p_hours = dict(p, ws_us=int(window_start.timestamp() * 1_000_000))
        for ip, hour, n in self._rows(f"""
                WITH {ATTEMPTS}
                SELECT src_ip, intDiv(toUnixTimestamp64Micro(t) - {{ws_us:Int64}}, 3600000000) AS h, count()
                FROM att GROUP BY src_ip, h""", p_hours):
            data.activity[ip].hours[int(hour)] = n
        for ip, branch, n in self._rows(f"""
                WITH {ATTEMPTS}, {BRANCHES}
                SELECT a.src_ip, b.branch, uniqExact(a.dst_ip) FROM att AS a INNER JOIN br AS b ON a.dst_ip = b.ip
                GROUP BY a.src_ip, b.branch""", p):
            data.activity[ip].branch_addresses[branch] = n
        data.branch_sizes = dict(self._rows(f"WITH {BRANCHES} SELECT branch, count() FROM br GROUP BY branch", p))
        for ip, synacks, handshakes, with_data in self._rows(f"""
                WITH s AS (SELECT DISTINCT peer_ip, peer_port, local_ip, local_port, ts,
                                  toUInt32(bitAnd(toUInt64(seq) + 1, 4294967295)) AS exp
                           FROM responder_events WHERE {WINDOW} AND action = 'synack' AND dry_run = 0),
                     a AS (SELECT src_ip, src_port, dst_ip, dst_port, tcp_ack, ts AS ats, payload_len FROM packets
                           WHERE {WINDOW} AND bitAnd(flags, 22) = 16),
                     proof AS (SELECT s.peer_ip AS peer_ip, s.peer_port AS peer_port, s.local_ip AS local_ip,
                                      s.local_port AS local_port, 1 AS ok, max(a.payload_len > 0) AS data
                               FROM s INNER JOIN a ON a.src_ip = s.peer_ip AND a.src_port = s.peer_port
                                    AND a.dst_ip = s.local_ip AND a.dst_port = s.local_port AND a.tcp_ack = s.exp
                               WHERE a.ats >= s.ts AND a.ats < s.ts + INTERVAL {int(P.HANDSHAKE_WINDOW_S)} SECOND
                               GROUP BY peer_ip, peer_port, local_ip, local_port),
                     c AS (SELECT DISTINCT peer_ip, peer_port, local_ip, local_port FROM s)
                SELECT c.peer_ip, count(), countIf(pr.ok = 1), countIf(pr.data = 1)
                FROM c LEFT JOIN proof AS pr ON pr.peer_ip = c.peer_ip AND pr.peer_port = c.peer_port
                     AND pr.local_ip = c.local_ip AND pr.local_port = c.local_port
                GROUP BY c.peer_ip""", p):
            a = data.activity.get(ip)
            if a is not None:
                a.synacks, a.handshakes, a.with_data = synacks, handshakes, with_data

    def indicators(self, day: date, latest: bool = False) -> tuple[int, date | None, dict]:
        """(ruleset version, day used, ip -> (evidence ids, family)) of the newest ruleset of the day, or with latest
        of the newest day computed up to it. An inherited label adds no family: categories count only own evidence."""
        if latest:
            used = self._db.query("SELECT max(as_of_day) FROM indicators WHERE as_of_day <= {d:Date}",
                                  parameters={"d": day}).first_row[0]
            if not used or used.year < 2000:
                return 0, None, {}
        else:
            used = day
        version = self._db.query("SELECT max(ruleset_version) FROM indicators WHERE as_of_day = {d:Date}",
                                 parameters={"d": used}).first_row[0]
        if not version:
            return 0, None, {}
        rows = self._rows("SELECT ip, reasons, family FROM indicators FINAL "
                          "WHERE as_of_day = {d:Date} AND ruleset_version = {v:UInt16}", {"d": used, "v": version})
        return version, used, {ip: (set(reasons), "" if "inherited_from" in reasons else family)
                               for ip, reasons, family in rows}
