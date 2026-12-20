from __future__ import annotations

import math
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone

from src.enricher.ti.groups import params as P
from src.enricher.ti.groups.runner import CHAIN_KINDS, GroupState, Run

CHAIN = "kind IN ('hourly', 'daily') AND params_version = {v:UInt16} AND variant = ''"


@dataclass
class Seen:
    """A group as its newest row before hour H stored it (members - those of its last run)"""
    group_id: int
    last_seen: datetime
    state: str
    first_seen: datetime
    runs_in_row: int
    confirmed_at: datetime | None
    returned_at: datetime | None
    merged_into: int
    link: str
    reason: str
    category: str
    family: str
    description: str
    top_ports: list
    families: list
    rare_families: list
    profile: dict
    members: set = field(default_factory=set)


@dataclass
class History:
    previous: datetime | None = None                    # the chain's previous successful run
    groups: dict = field(default_factory=dict)          # group_id -> Seen, last seen within LOOKBACK_DAYS
    complete_runs: list = field(default_factory=list)   # successful runs without silent sensors (oldest first)
    sizes_before: dict | None = None                    # group sizes COMPARE_HOURS ago (None = no complete run then)
    max_group_id: int = 0


def _utc(t):
    return t.replace(tzinfo=timezone.utc) if isinstance(t, datetime) and t.tzinfo is None else t


def load(db, as_of: datetime) -> History:
    p = {"v": P.PARAMS_VERSION, "h": f"{as_of:%Y-%m-%d %H:%M:%S}", "d": P.LOOKBACK_DAYS}
    h = "toDateTime({h:String}, 'UTC')"
    since = f"as_of >= {h} - INTERVAL {{d:UInt16}} DAY AND as_of < {h}"
    out = History()
    out.max_group_id = db.query(f"SELECT max(max_group_id) FROM group_runs WHERE {CHAIN} AND as_of < {h}",
                                parameters=p).first_row[0] or 0
    runs = db.query(f"SELECT as_of, empty(silent_sensors) FROM group_runs WHERE {CHAIN} AND {since} AND error = '' "
                    f"ORDER BY as_of", parameters=p).result_rows
    out.previous = _utc(runs[-1][0]) if runs else None
    out.complete_runs = [_utc(t) for t, complete in runs if complete]
    rows = db.query(f"""
        SELECT group_id, last_seen, state, first_seen, runs_in_row, confirmed_at, returned_at, merged_into, link,
               link_reason, category, family, description, top_ports, families, rare_families, profile_ports,
               profile_shares
        FROM group_states WHERE {CHAIN} AND {since} AND group_id > 0
        ORDER BY as_of DESC LIMIT 1 BY group_id""", parameters=p).result_rows
    oldest = as_of - timedelta(days=P.LOOKBACK_DAYS)
    for r in rows:
        seen = Seen(r[0], _utc(r[1]), r[2], _utc(r[3]), r[4], _utc(r[5]), _utc(r[6]), r[7], r[8], r[9], r[10], r[11],
                    r[12], list(r[13]), list(r[14]), list(r[15]), dict(zip(r[16], r[17])))
        if seen.last_seen >= oldest:
            out.groups[seen.group_id] = seen
    if out.groups:
        for gid, ips in db.query(f"""
                SELECT group_id, groupArray(src_ip) FROM group_members
                WHERE {CHAIN} AND {since} AND group_id > 0
                  AND (as_of, group_id) IN (SELECT max(as_of), group_id FROM group_states
                                            WHERE {CHAIN} AND {since} AND run_group > 0 GROUP BY group_id)
                GROUP BY group_id""", parameters=p).result_rows:
            if gid in out.groups:
                out.groups[gid].members = set(ips)
    before = as_of - timedelta(hours=P.COMPARE_HOURS)
    if before in out.complete_runs:
        p["b"] = f"{before:%Y-%m-%d %H:%M:%S}"
        out.sizes_before = dict(db.query(
            f"SELECT group_id, size FROM group_states WHERE {CHAIN} AND as_of = toDateTime({{b:String}}, 'UTC') "
            f"AND run_group > 0", parameters=p).result_rows)
    return out


def _cosine(a: dict, b: dict) -> float:
    dot = sum(v * b.get(k, 0.0) for k, v in a.items())
    na, nb = math.sqrt(sum(v * v for v in a.values())), math.sqrt(sum(v * v for v in b.values()))
    return dot / (na * nb) if na and nb else 0.0


def track(run: Run, history: History) -> None:
    """Gives every group of the run a lasting id and a state, adds rows for the groups that ended now"""
    assert run.kind in CHAIN_KINDS
    now = run.as_of
    complete = not run.silent
    olds = history.groups
    tier = {gid: 0 if old.last_seen == history.previous else 1 for gid, old in olds.items()}
    new = {st.run_group: st for st in run.states}
    active = set(run.members)

    # 1. members: >= MATCH_MEMBER_SHARE of an old group's still active members are in the new group
    pairs = []
    for gid, old in olds.items():
        if old.merged_into:
            continue
        still = old.members & active
        if not still:
            continue
        for rg, st in new.items():
            overlap = len(still & set(st.members))
            if overlap >= P.MATCH_MIN_MEMBERS and overlap >= P.MATCH_MEMBER_SHARE * len(still):
                pairs.append((tier[gid], -overlap, gid, rg))
    old_to_new: dict[int, int] = {}
    new_to_old: dict[int, int] = {}
    merged: dict[int, int] = {}
    for _, _, gid, rg in sorted(pairs):
        if gid in old_to_new or gid in merged:
            continue
        if rg in new_to_old:
            if olds[gid].state != "ended":
                merged[gid] = rg
            continue
        old_to_new[gid], new_to_old[rg] = rg, gid
    how = {rg: "members" for rg in new_to_old}

    # 2. signature: the same link and a shared rare family, or a port profile alike in the previous run
    for rg in sorted(new, key=lambda r: (-new[r].size, r)):
        if rg in new_to_old:
            continue
        st, best = new[rg], None
        for gid, old in olds.items():
            if gid in old_to_new or gid in merged or old.merged_into or old.link != st.link:
                continue
            shared = len(set(old.rare_families) & set(st.rare_families))
            cosine = _cosine(old.profile, st.profile) if tier[gid] == 0 else 0.0
            if shared or cosine >= P.MATCH_PORT_COSINE:
                key = (tier[gid], -shared, -cosine, gid)
                best = key if best is None or key < best else best
        if best is not None:
            old_to_new[best[3]], new_to_old[rg] = rg, best[3]
            how[rg] = "family" if best[1] else "ports"

    # 3. new ids, the largest group first; a part split off a group of the previous run names it
    next_id = history.max_group_id
    for rg in sorted(new, key=lambda r: (-new[r].size, min(new[r].members), r)):
        st = new[rg]
        if rg in new_to_old:
            gid = new_to_old[rg]
            old = olds[gid]
            st.group_id, st.first_seen = gid, old.first_seen
            st.runs_in_row = old.runs_in_row + 1 if old.last_seen == history.previous else 1
            st.confirmed_at, st.returned_at = old.confirmed_at, old.returned_at
            st.match = how[rg]
            if old.state == "ended":
                st.returned_at = now
        else:
            next_id += 1
            st.group_id, st.first_seen, st.runs_in_row, st.match = next_id, now, 1, "new"
            members = set(st.members)
            parents = sorted(((len(members & olds[g].members), -g) for g in olds if tier[g] == 0), reverse=True)
            if parents and parents[0][0] >= max(P.MATCH_MIN_MEMBERS, P.SPLIT_SHARE * st.size):
                st.parent_id = -parents[0][1]
        st.last_seen = now
        if st.confirmed_at is None and st.runs_in_row >= P.CANDIDATE_RUNS:
            st.confirmed_at = now
        st.state = _state(st, now, complete, history.sizes_before)
    run.max_group_id = next_id

    # 4. confirmed groups not found: merged ones end now, the others after ENDED_HOURS of complete runs without them
    id_of = {rg: st.group_id for rg, st in new.items()}
    for gid in sorted(olds):
        old = olds[gid]
        if gid in old_to_new or old.state == "ended" or old.confirmed_at is None:
            continue
        into = id_of.get(merged.get(gid), 0)
        unseen = sum(1 for t in history.complete_runs if t > old.last_seen) + int(complete)
        if into or unseen >= P.ENDED_HOURS:
            run.states.append(GroupState(
                0, [], old.link, old.reason, [], old.category, old.family, old.description, old.top_ports,
                old.families, old.rare_families, old.profile, gid, "ended", old.first_seen, old.last_seen,
                old.runs_in_row, old.confirmed_at, old.returned_at, 0, into))


def _state(st: GroupState, now: datetime, complete: bool, sizes_before: dict | None) -> str:
    if st.confirmed_at is None:
        return "candidate"
    if st.returned_at is not None and now - st.returned_at < timedelta(hours=P.NEW_HOURS):
        return "returned"
    if now - st.confirmed_at < timedelta(hours=P.NEW_HOURS):
        return "new"
    before = (sizes_before or {}).get(st.group_id) if complete else None
    if before:
        if st.size >= P.GROWING * before:
            return "growing"
        if st.size <= P.SHRINKING * before:
            return "shrinking"
    return "stable"
