from __future__ import annotations

import logging
import time
from collections import Counter
from dataclasses import dataclass, field
from datetime import date, datetime, timedelta, timezone

from src.enricher.ti.labels.rules import LABEL_EVIDENCE, LABELS
from src.enricher.ti.groups import behaviour_view, families as fam, payload_view
from src.enricher.ti.groups.combine import Group, join
from src.enricher.ti.groups.data import WindowData, WindowQueries
from src.enricher.ti.groups.params import CATEGORY_SHARE, PARAMS_VERSION, WINDOW_HOURS
from src.payloads.features import EXTRACTOR_VERSION

logger = logging.getLogger(__name__)

CATEGORY_EVIDENCE = {**LABEL_EVIDENCE, "benign_scanner": {"allowlisted"}}
RUN_COLUMNS = ["kind", "as_of", "params_version", "window_hours", "extractor_version", "ruleset_version", "sources",
               "payload_sources", "payload_vectors", "behaviour_sources", "payload_clusters", "behaviour_clusters",
               "groups", "strong", "medium", "weak", "remainder", "noise", "too_little_data", "templates",
               "templates_skipped", "families", "families_rare", "families_common", "sources_zeroed", "notes",
               "duration_s", "error", "computed_at"]
MEMBER_COLUMNS = ["kind", "as_of", "params_version", "src_ip", "run_group", "status", "link", "link_reason",
                  "payload_cluster", "behaviour_cluster", "computed_at"]
STATE_COLUMNS = ["kind", "as_of", "params_version", "run_group", "size", "link", "link_reason", "category", "family",
                 "description", "top_ports", "families", "related_groups", "computed_at"]
TOP = 5
DESCRIPTION_TEMPLATE_CHARS = 60


@dataclass
class GroupState:
    group: Group
    category: str
    family: str
    description: str
    top_ports: list
    families: list


@dataclass
class Run:
    kind: str
    as_of: datetime
    hours: int
    stats: dict = field(default_factory=dict)
    members: dict = field(default_factory=dict)
    states: list = field(default_factory=list)
    notes: list = field(default_factory=list)
    duration_s: float = 0.0
    error: str = ""


def daily_as_of(day: date) -> datetime:
    return datetime(day.year, day.month, day.day, tzinfo=timezone.utc) + timedelta(days=1)


def cluster(db, as_of: datetime, hours: int = WINDOW_HOURS, kind: str = "daily") -> Run:
    started = time.monotonic()
    run = Run(kind, as_of, hours)
    queries = WindowQueries(db)
    data = queries.collect(as_of - timedelta(hours=hours), as_of)
    logger.info(f"{as_of:%Y-%m-%d %H:%M}: {len(data.sources)} sources, {len(data.templates)} templates read "
                f"({time.monotonic() - started:.1f} s)")
    families = fam.build(data.templates)
    pv = payload_view.build(data.source_templates, families)
    bv = behaviour_view.build(data.activity, hours, data.branch_sizes)
    run.members, groups = join(data.sources, data.iocs, pv.cluster, bv.cluster, pv.families_of, pv.rare)
    version, indicators = queries.indicators((as_of - timedelta(seconds=1)).date())
    if not indicators:
        run.notes.append(f"no indicators for {(as_of - timedelta(seconds=1)).date()}: categories are empty "
                         f"(run python -m src.enricher.ti.labels evidence first)")
    run.states = [_state(g, data, pv, families, indicators) for g in groups]
    links = Counter(m.link for m in run.members.values() if m.link)
    statuses = Counter(m.status for m in run.members.values())
    run.stats = {
        "extractor_version": EXTRACTOR_VERSION, "ruleset_version": version, "sources": len(data.sources),
        "payload_sources": pv.sources, "payload_vectors": len(pv.cluster), "behaviour_sources": len(bv.cluster),
        "payload_clusters": len({c for c in pv.cluster.values() if c >= 0}),
        "behaviour_clusters": len({c for c in bv.cluster.values() if c >= 0}),
        "groups": len(groups), "strong": links["strong"], "medium": links["medium"], "weak": links["weak"],
        "remainder": statuses["remainder"], "noise": statuses["noise"], "too_little_data": statuses["too_little_data"],
        "templates": families.templates, "templates_skipped": families.skipped, "families": families.count,
        "families_rare": pv.rare_families, "families_common": pv.common_families, "sources_zeroed": pv.without_vector,
    }
    run.duration_s = time.monotonic() - started
    return run


def _category(members: list, indicators: dict) -> tuple[str, str]:
    known = [indicators[ip] for ip in members if ip in indicators]
    need = CATEGORY_SHARE * len(members)
    category = "uncategorized"
    for label in LABELS:
        evidence = CATEGORY_EVIDENCE.get(label)
        if evidence and sum(1 for ev, _ in known if ev & evidence) >= need:
            category = label
            break
    families = Counter(f for _, f in known if f)
    family = next((f for f, n in families.most_common() if n >= need), "")
    return category, family


def _state(group: Group, data: WindowData, pv, families, indicators: dict) -> GroupState:
    category, family = _category(group.members, indicators)
    ports = Counter()
    for ip in group.members:
        a = data.activity.get(ip)
        if a is not None:
            ports.update(a.ports)
    top_ports = [p for p, _ in sorted(ports.items(), key=lambda kv: (-kv[1], kv[0]))[:TOP]]
    sent = Counter(f for ip in group.members for f in pv.families_of.get(ip, ()))
    ranked = [f for f, _ in sorted(sent.items(), key=lambda kv: (-pv.rare(kv[0]), -kv[1], kv[0]))[:TOP]]
    text = {t.template_id: t.text for t in data.templates}
    parts = [category, f"{len(group.members)} IPs"]
    if top_ports:
        parts.append("ports " + ", ".join(map(str, top_ports[:3])))
    if ranked:
        first_line = text.get(families.representative.get(ranked[0], ""), "").split("\n", 1)[0]
        parts.append(first_line[:DESCRIPTION_TEMPLATE_CHARS])
    return GroupState(group, category, family, "; ".join(p for p in parts if p), top_ports, ranked)


def write(db, run: Run) -> None:
    """Replace the run's rows (kind, as_of, params version)"""
    p = {"k": run.kind, "t": f"{run.as_of.astimezone(timezone.utc):%Y-%m-%d %H:%M:%S}", "v": PARAMS_VERSION}
    where = "kind = {k:String} AND as_of = toDateTime({t:String}, 'UTC') AND params_version = {v:UInt16}"
    for table in ("group_runs", "group_members", "group_states"):
        if db.query(f"SELECT count() FROM {table} WHERE {where}", parameters=p).first_row[0]:
            db.command(f"ALTER TABLE {table} DELETE WHERE {where}", parameters=p, settings={"mutations_sync": 1})
    now = datetime.now(timezone.utc)
    s = run.stats
    db.insert("group_runs", [[run.kind, run.as_of, PARAMS_VERSION, run.hours] + [s.get(c, 0) for c in RUN_COLUMNS[4:25]]
                             + [run.notes, run.duration_s, run.error, now]], column_names=RUN_COLUMNS)
    if run.members:
        db.insert("group_members", [[run.kind, run.as_of, PARAMS_VERSION, ip, m.run_group, m.status, m.link,
                                     m.link_reason, m.payload_cluster, m.behaviour_cluster, now]
                                    for ip, m in sorted(run.members.items())], column_names=MEMBER_COLUMNS)
    if run.states:
        db.insert("group_states", [[run.kind, run.as_of, PARAMS_VERSION, st.group.run_group, len(st.group.members),
                                    st.group.link, st.group.reason, st.category, st.family, st.description,
                                    st.top_ports, st.families, st.group.related, now] for st in run.states],
                  column_names=STATE_COLUMNS)
