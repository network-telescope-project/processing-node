from __future__ import annotations

import re
from datetime import date, datetime, timedelta, timezone

from src.enricher.ti.groups.data import WindowQueries

SCANNER_LISTS = ("ack_scanners", "dshield_research")
ORG = re.compile(r"org=(\S+)")


def _t(at: datetime) -> str:
    return f"{at:%Y-%m-%d %H:%M:%S}"


def known_sources(db, day: date, sources) -> tuple[dict, dict]:
    sources = set(sources)
    _, _, indicators = WindowQueries(db).indicators(day)
    mirai = {ip for ip, (reasons, _) in indicators.items() if "mirai_seq" in reasons and ip in sources}
    start = datetime(day.year, day.month, day.day, tzinfo=timezone.utc)
    orgs: dict = {}
    for ip, source_id, extra in db.query(
            "SELECT ip, source_id, extra FROM ti_listings FINAL "
            "WHERE source_id IN {ids:Array(String)} "
            "  AND (first_listed < toDateTime({end:String}, 'UTC') OR listed_before = 1) "
            "  AND (ended_at IS NULL OR ended_at > toDateTime({start:String}, 'UTC'))",
            parameters={"ids": list(SCANNER_LISTS), "start": _t(start), "end": _t(start + timedelta(days=1))}
    ).result_rows:
        m = ORG.search(extra or "")
        if ip in sources and m:
            orgs.setdefault(ip, {})[source_id] = m.group(1).lower()
    labels, both = {}, 0
    for ip in sorted(sources):
        org = next((orgs[ip][s] for s in SCANNER_LISTS if s in orgs.get(ip, {})), None)
        if ip in mirai and org:
            both += 1
        elif ip in mirai:
            labels[ip] = "mirai"
        elif org:
            labels[ip] = f"scanner:{org}"
    counts = {"mirai": sum(v == "mirai" for v in labels.values()),
              "scanner": sum(v != "mirai" for v in labels.values()), "both (left out)": both}
    return labels, counts


def header_features(db, window_start: datetime, as_of: datetime) -> dict:
    p = {"ws": _t(window_start), "we": _t(as_of)}
    window = "ts >= toDateTime64({ws:String}, 6, 'UTC') AND ts < toDateTime64({we:String}, 6, 'UTC')"
    header = {}
    for ip, (ttl, win, options, mss, wscale) in db.query(f"""
            SELECT src_ip, argMax(fp, (c, fp)) FROM (
                SELECT src_ip, (multiIf(ttl <= 32, 32, ttl <= 64, 64, ttl <= 128, 128, 255), tcp_window, tcp_options,
                                tcp_mss, tcp_wscale) AS fp, count() AS c
                FROM packets WHERE {window} AND bitAnd(flags, 18) = 2 GROUP BY src_ip, fp)
            GROUP BY src_ip""", parameters=p).result_rows:
        header[ip] = f"{ttl}/{win}/{options}/{mss}/{wscale}"
    asn = {ip: str(a) for ip, a in db.query(f"""
            SELECT ip, any(asn) FROM source_enrichment
            WHERE asn != 0 AND ip IN (SELECT DISTINCT src_ip FROM packets WHERE {window})
            GROUP BY ip""", parameters=p).result_rows}
    return {"header": header, "asn": asn}
