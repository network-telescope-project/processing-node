from __future__ import annotations

import json
import logging
import time
from collections import Counter
from dataclasses import dataclass, field
from datetime import date, datetime, timedelta, timezone

from src.enricher.ti.labels.rules import LABEL_EVIDENCE, LABELS
from src.enricher.ti.groups import behaviour_view, families as fam, params as P, payload_view
from src.enricher.ti.groups.combine import join
from src.enricher.ti.groups.data import WindowData, WindowQueries
from src.payloads.features import EXTRACTOR_VERSION

logger = logging.getLogger(__name__)

CHAIN_KINDS = ("hourly", "daily")
CATEGORY_EVIDENCE = {**LABEL_EVIDENCE, "benign_scanner": {"allowlisted"}}
STAT_COLUMNS = ["extractor_version", "ruleset_version", "sources", "payload_sources", "payload_vectors",
                "behaviour_sources", "payload_clusters", "behaviour_clusters", "groups", "strong", "medium", "weak",
                "remainder", "noise", "too_little_data", "templates", "templates_skipped", "families", "families_rare",
                "families_common", "sources_zeroed"]
RUN_COLUMNS = (["kind", "as_of", "params_version", "variant", "params", "window_hours"] + STAT_COLUMNS
               + ["silent_sensors", "max_group_id", "notes", "duration_s", "error", "computed_at"])
MEMBER_COLUMNS = ["kind", "as_of", "params_version", "variant", "src_ip", "run_group", "group_id", "status", "link",
                  "link_reason", "payload_cluster", "behaviour_cluster", "computed_at"]
STATE_COLUMNS = ["kind", "as_of", "params_version", "variant", "run_group", "group_id", "state", "first_seen",
                 "last_seen", "runs_in_row", "confirmed_at", "returned_at", "parent_id", "merged_into", "match", "size",
                 "link",
                 "link_reason", "category", "family", "description", "top_ports", "families", "related_groups",
                 "rare_families", "profile_ports", "profile_shares", "computed_at"]
TOP = 5
DESCRIPTION_TEMPLATE_CHARS = 60


@dataclass
class GroupState:
    run_group: int
    members: list
    link: str
    reason: str
    related: list = field(default_factory=list)
    category: str = ""
    family: str = ""
    description: str = ""
    top_ports: list = field(default_factory=list)
    families: list = field(default_factory=list)
    rare_families: list = field(default_factory=list)
    profile: dict = field(default_factory=dict)
    # set by tracking.track (chain runs only)
    group_id: int = 0
    state: str = ""
    first_seen: datetime | None = None
    last_seen: datetime | None = None
    runs_in_row: int = 1
    confirmed_at: datetime | None = None
    returned_at: datetime | None = None
    parent_id: int = 0
    merged_into: int = 0
    match: str = ""                     # how the id was kept: members | family | ports | new ('' trial, ended)

    @property
    def size(self) -> int:
        return len(self.members)


@dataclass
class Run:
    kind: str                           # hourly | daily | trial
    as_of: datetime
    hours: int
    variant: str = ""
    params: str = ""
    silent: list = field(default_factory=list)
    stats: dict = field(default_factory=dict)
    members: dict = field(default_factory=dict)
    states: list = field(default_factory=list)
    notes: list = field(default_factory=list)
    max_group_id: int = 0
    duration_s: float = 0.0
    error: str = ""


def daily_as_of(day: date) -> datetime:
    return datetime(day.year, day.month, day.day, tzinfo=timezone.utc) + timedelta(days=1)


def cluster(db, as_of: datetime, kind: str = "daily", overrides: dict | None = None, silent=()) -> Run:
    overrides = overrides or {}
    with P.overridden(overrides):
        started = time.monotonic()
        run = Run(kind, as_of, P.WINDOW_HOURS, P.variant(overrides),
                  json.dumps(overrides, sort_keys=True) if overrides else "", list(silent))
        queries = WindowQueries(db)
        data = queries.collect(as_of - timedelta(hours=run.hours), as_of)
        logger.info(f"{as_of:%Y-%m-%d %H:%M}: {len(data.sources)} sources, {len(data.templates)} templates read "
                    f"({time.monotonic() - started:.1f} s)")
        families = fam.build(data.templates)
        pv = payload_view.build(data.source_templates, families)
        bv = behaviour_view.build(data.activity, run.hours, data.branch_sizes)
        run.members, groups = join(data.sources, data.iocs, pv.cluster, bv.cluster, pv.families_of, pv.rare)
        day = (as_of - timedelta(seconds=1)).date()
        hourly = kind == "hourly"     # the run's own day is not over: live its labels do not exist yet
        version, used, indicators = queries.indicators(day - timedelta(days=1) if hourly else day, latest=hourly)
        if not indicators:
            run.notes.append(f"no labels for {day}: categories are empty (python -m src.enricher.ti.labels evidence)")
        elif used != day:
            run.notes.append(f"categories from the labels of {used}")
        run.states = [_state(g, data, pv, families, indicators) for g in groups]
        links = Counter(m.link for m in run.members.values() if m.link)
        statuses = Counter(m.status for m in run.members.values())
        run.stats = {
            "extractor_version": EXTRACTOR_VERSION, "ruleset_version": version, "sources": len(data.sources),
            "payload_sources": pv.sources, "payload_vectors": len(pv.cluster), "behaviour_sources": len(bv.cluster),
            "payload_clusters": len({c for c in pv.cluster.values() if c >= 0}),
            "behaviour_clusters": len({c for c in bv.cluster.values() if c >= 0}),
            "groups": len(groups), "strong": links["strong"], "medium": links["medium"], "weak": links["weak"],
            "remainder": statuses["remainder"], "noise": statuses["noise"],
            "too_little_data": statuses["too_little_data"], "templates": families.templates,
            "templates_skipped": families.skipped, "families": families.count, "families_rare": pv.rare_families,
            "families_common": pv.common_families, "sources_zeroed": pv.without_vector,
        }
        run.duration_s = time.monotonic() - started
    return run


def _category(members: list, indicators: dict) -> tuple[str, str]:
    known = [indicators[ip] for ip in members if ip in indicators]
    need = P.CATEGORY_SHARE * len(members)
    category = "uncategorized"
    for label in LABELS:
        evidence = CATEGORY_EVIDENCE.get(label)
        if evidence and sum(1 for ev, _ in known if ev & evidence) >= need:
            category = label
            break
    families = Counter(f for _, f in known if f)
    family = next((f for f, n in families.most_common() if n >= need), "")
    return category, family


def _state(group, data: WindowData, pv, families, indicators: dict) -> GroupState:
    category, family = _category(group.members, indicators)
    ports = Counter()
    for ip in group.members:
        a = data.activity.get(ip)
        if a is not None:
            ports.update(a.ports)
    by_count = sorted(ports.items(), key=lambda kv: (-kv[1], kv[0]))
    top_ports = [p for p, _ in by_count[:TOP]]
    total = sum(ports.values())
    profile = {p: n / total for p, n in by_count[:P.PROFILE_PORTS]} if total else {}
    sent = Counter(f for ip in group.members for f in pv.families_of.get(ip, ()))
    ranked = [f for f, _ in sorted(sent.items(), key=lambda kv: (-pv.rare(kv[0]), -kv[1], kv[0]))[:TOP]]
    rare = sorted(f for f, n in sent.items() if pv.rare(f) and n >= P.RELATED_FAMILY_SHARE * len(group.members))
    text = {t.template_id: t.text for t in data.templates}
    parts = [category, f"{len(group.members)} IPs"]
    if top_ports:
        parts.append("ports " + ", ".join(map(str, top_ports[:3])))
    if ranked:
        first_line = text.get(families.representative.get(ranked[0], ""), "").split("\n", 1)[0]
        parts.append(first_line[:DESCRIPTION_TEMPLATE_CHARS])
    return GroupState(group.run_group, group.members, group.link, group.reason, group.related, category, family,
                      "; ".join(p for p in parts if p), top_ports, ranked, rare, profile)


def _key(run: Run) -> tuple[str, dict]:
    p = {"k": run.kind, "t": f"{run.as_of.astimezone(timezone.utc):%Y-%m-%d %H:%M:%S}", "v": P.PARAMS_VERSION,
         "x": run.variant}
    return ("kind = {k:String} AND as_of = toDateTime({t:String}, 'UTC') AND params_version = {v:UInt16} "
            "AND variant = {x:String}"), p


def write(db, run: Run) -> None:
    """Replace the run's rows (kind, as_of, params version, variant)"""
    where, p = _key(run)
    for table in ("group_runs", "group_members", "group_states"):
        if db.query(f"SELECT count() FROM {table} WHERE {where}", parameters=p).first_row[0]:
            db.command(f"ALTER TABLE {table} DELETE WHERE {where}", parameters=p, settings={"mutations_sync": 1})
    now = datetime.now(timezone.utc)
    head = [run.kind, run.as_of, P.PARAMS_VERSION, run.variant]
    db.insert("group_runs", [head + [run.params, run.hours] + [run.stats.get(c, 0) for c in STAT_COLUMNS]
                             + [sorted(run.silent), run.max_group_id, run.notes, run.duration_s, run.error, now]],
              column_names=RUN_COLUMNS)
    group_id = {st.run_group: st.group_id for st in run.states if st.run_group}
    if run.members:
        db.insert("group_members", [head + [ip, m.run_group, group_id.get(m.run_group, 0), m.status, m.link,
                                            m.link_reason, m.payload_cluster, m.behaviour_cluster, now]
                                    for ip, m in sorted(run.members.items())], column_names=MEMBER_COLUMNS)
    if run.states:
        rows = []
        for st in run.states:
            related = [group_id[r] for r in st.related if group_id.get(r)] if run.kind != "trial" else st.related
            ports = sorted(st.profile, key=lambda q: (-st.profile[q], q))
            rows.append(head + [st.run_group, st.group_id, st.state, st.first_seen or run.as_of,
                                st.last_seen or run.as_of, st.runs_in_row, st.confirmed_at, st.returned_at,
                                st.parent_id, st.merged_into, st.match, st.size, st.link, st.reason, st.category,
                                st.family,
                                st.description, st.top_ports, st.families, sorted(related), st.rare_families,
                                ports, [st.profile[q] for q in ports], now])
        db.insert("group_states", rows, column_names=STATE_COLUMNS)
