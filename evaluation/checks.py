from __future__ import annotations

import math
from collections import Counter, defaultdict

import numpy as np

from src.enricher.ti.groups import params as P
from evaluation.pipeline import Result, run, subset

CHUNK = 1000


# --- 1. purity ---------------------------------------------------------------------------------------------------------
def purity(assignment: dict, truth: dict) -> dict:
    """Purity among the known members: the share of known members carrying their group's most common label"""
    per = defaultdict(Counter)
    for ip, group in assignment.items():
        if ip in truth:
            per[group][truth[ip]] += 1
    known = sum(sum(c.values()) for c in per.values())
    multi = [c for c in per.values() if sum(c.values()) >= 2]
    known_multi = sum(sum(c.values()) for c in multi)
    return {
        "members": len(assignment), "known": known, "majority": sum(max(c.values()) for c in per.values()),
        "unknown_share": 1 - known / len(assignment) if assignment else math.nan,
        "groups_with_known": len(per), "purity": sum(max(c.values()) for c in per.values()) / known if known else math.nan,
        "groups_2plus_known": len(multi),
        "purity_2plus": sum(max(c.values()) for c in multi) / known_multi if known_multi else math.nan,
    }


def spread(assignment: dict, truth: dict) -> list[dict]:
    """Per label: known sources, how many were grouped and into how many groups"""
    rows = []
    for label in sorted(set(truth.values())):
        ips = [ip for ip, v in truth.items() if v == label]
        groups = Counter(assignment[ip] for ip in ips if ip in assignment)
        rows.append({"label": label, "sources": len(ips), "grouped": sum(groups.values()), "groups": len(groups),
                     "largest_group": max(groups.values(), default=0)})
    return rows


# --- 2. agreement in what the groups did not use ----------------------------------------------------------------------
def _pair_shares(codes: np.ndarray, width: int) -> np.ndarray:
    """Per row: the share of member pairs with the same value"""
    rows, n = codes.shape
    flat = (np.arange(rows, dtype=np.int64)[:, None] * width + codes).ravel()
    keys, counts = np.unique(flat, return_counts=True)
    same = np.bincount(keys // width, weights=counts * (counts - 1) / 2, minlength=rows)
    return same / (n * (n - 1) / 2)


def _draw(pool: np.ndarray, k: int, rows: int, rng) -> np.ndarray:
    """rows x k values of distinct random members of the pool"""
    m = len(pool)
    if k >= m:
        return np.tile(pool, (rows, 1))
    if k * k > m:                                       # duplicates would be common (random keys)
        return pool[np.argpartition(rng.random((rows, m)), k - 1, axis=1)[:, :k]]
    idx = rng.integers(0, m, (rows, k))
    if k > 1:
        s = np.sort(idx, axis=1)
        for r in np.flatnonzero((s[:, 1:] == s[:, :-1]).any(axis=1)):
            idx[r] = rng.choice(m, k, replace=False)
    return pool[idx]


def holm(ps: list[float]) -> list[float]:
    order = sorted(range(len(ps)), key=lambda i: ps[i])
    adjusted, running = [0.0] * len(ps), 0.0
    for rank, i in enumerate(order):
        running = max(running, min(1.0, (len(ps) - rank) * ps[i]))
        adjusted[i] = running
    return adjusted


def rounds_for(tested: int) -> int:
    return max(1000, 200 * tested)


def agreement(groups: dict, feature: dict, port: dict, rng, rounds: int | None = None, eligible: set | None = None) -> list[dict]:
    codes = {v: i for i, v in enumerate(sorted(set(feature.values())))}
    width = max(len(codes), 1)
    if eligible is not None:
        eligible = set(eligible).union(*map(set, groups.values()))
    pools: dict = defaultdict(list)
    for ip, v in sorted(feature.items()):
        if eligible is None or ip in eligible:
            pools[port.get(ip)].append(codes[v])
    pools = {p: np.array(v, dtype=np.int64) for p, v in pools.items()}
    having = {g: [ip for ip in members if ip in feature] for g, members in groups.items()}
    rounds = rounds or rounds_for(sum(len(h) >= 2 for h in having.values()))
    rows = []
    for g, have in having.items():
        row = {"group": g, "members": len(groups[g]), "with_value": len(have), "tested": len(have) >= 2}
        if row["tested"]:
            observed = _pair_shares(np.array([[codes[feature[ip]] for ip in have]], dtype=np.int64), width)[0]
            strata = sorted(Counter(port.get(ip) for ip in have).items(), key=lambda kv: str(kv[0]))
            null = np.empty(rounds)
            for start in range(0, rounds, CHUNK):
                r = min(CHUNK, rounds - start)
                null[start:start + r] = _pair_shares(np.hstack([_draw(pools[p], k, r, rng) for p, k in strata]), width)
            row.update(observed=observed, null_mean=float(null.mean()), difference=observed - float(null.mean()),
                       p=(1 + int((null >= observed - 1e-12).sum())) / (rounds + 1), rounds=rounds)
        rows.append(row)
    tested = [r for r in rows if r["tested"]]
    for r, adjusted in zip(tested, holm([r["p"] for r in tested])):
        r["p_holm"] = adjusted
    return rows


# --- 3. stability -----------------------------------------------------------------------------------------------------
def best_jaccard(base: dict, other: dict, keep: set | None = None) -> dict:
    """Per base group: the Jaccard index with the most similar group of the other run, on the kept sources only"""
    where = {ip: h for h, members in other.items() for ip in members}
    out = {}
    for g, members in base.items():
        s = members & keep if keep is not None else members
        if not s:
            continue
        overlap = Counter(where[ip] for ip in s if ip in where)
        out[g] = max((k / (len(s) + len(other[h]) - k) for h, k in overlap.items()), default=0.0)
    return out


def resampled(data, base: Result, repeats: int, drop: float, seed: int, log=None) -> dict:
    """group -> Jaccard index of each repeat that left out a random share of the sources"""
    rng = np.random.default_rng(seed)
    base_sets = base.sets()
    keep_n = round(len(data.sources) * (1 - drop))
    scores: dict = {g: [] for g in base_sets}
    for i in range(repeats):
        keep = {data.sources[j] for j in rng.choice(len(data.sources), keep_n, replace=False)}
        result = run(subset(data, keep))
        for g, j in best_jaccard(base_sets, result.sets(), keep).items():
            scores[g].append(j)
        if log:
            log(f"  repeat {i + 1}/{repeats}: {len(result.groups)} groups")
    return scores


def shifts(overrides: dict) -> list[tuple[str, object]]:
    def current(name):
        return overrides.get(name, getattr(P, name))
    d = current("FAMILY_MAX_DISTANCE")
    out = [("FAMILY_MAX_DISTANCE", round(v, 4)) for v in (d - 0.1, d + 0.1) if 0 < v <= 1]
    for name in ("PAYLOAD_MIN_CLUSTER", "BEHAVIOUR_MIN_CLUSTER"):
        c = current(name)
        out += [(name, max(2, c // 2)), (name, c * 2)]
    return out


SHIFT_VIEW = {"PAYLOAD_MIN_CLUSTER": "payload", "BEHAVIOUR_MIN_CLUSTER": "behaviour"}


def cannot_exist(result, name: str, value) -> set:
    """Groups the shifted setting cannot produce: a raised minimum cluster size of one view rules out that view's
    smaller groups - they are left out of the comparison, as resampling compares the kept sources only"""
    view = SHIFT_VIEW.get(name)
    if view is None:
        return set()
    return {g.run_group for g in result.groups if origin(g) == view and len(g.members) < value}


def stability_class(j: float) -> str:
    return "stable" if j >= 0.75 else "hint" if j >= 0.6 else "unstable"


# --- measurements for tuning ------------------------------------------------------------------------------------------
def origin(group) -> str:
    return ("loader" if group.reason.startswith("loader") else
            "payload" if group.reason.startswith("payload cluster") else "behaviour")


def links(result: Result) -> list[dict]:
    """Sources per origin of their group (loader / payload cluster / behavior cluster only) and link"""
    count = Counter((origin(g), g.link) for g in result.groups for _ in g.members)
    groups = Counter((origin(g), g.link) for g in result.groups)
    return [{"origin": o, "link": link, "groups": groups[o, link], "sources": n}
            for (o, link), n in sorted(count.items())]


def payload_groups(result: Result) -> list[dict]:
    """Per payload group: how many members the behavior view has, and the agreement share counted over all members
    (as join does) and over the members with a behavior vector only"""
    bv = result.bv.cluster
    size = Counter(c for c in bv.values() if c >= 0)
    total, with_vector_total = len(result.members), len(bv)
    rows = []
    for g in result.groups:
        if origin(g) != "payload":
            continue
        votes = Counter(bv[ip] for ip in g.members if ip in bv)
        vector = sum(votes.values())
        top, n = max(((c, k) for c, k in votes.items() if c >= 0), key=lambda ck: (ck[1], -ck[0]), default=(-1, 0))
        share_all = n / len(g.members)
        share_vector = n / vector if vector else 0.0
        lift_all = share_all / (size[top] / total) if top >= 0 else 0.0
        lift_vector = share_vector / (size[top] / with_vector_total) if top >= 0 else 0.0
        rows.append({
            "group": g.run_group, "link": g.link, "size": len(g.members), "with_behaviour_vector": vector,
            "in_behaviour_cluster": sum(k for c, k in votes.items() if c >= 0),
            "share_all": share_all, "lift_all": lift_all, "share_with_vector": share_vector, "lift_with_vector": lift_vector,
            "medium_if_counted_over_vectors": top >= 0 and share_vector >= P.AGREEMENT_SHARE
                                              and lift_vector >= P.AGREEMENT_LIFT,
        })
    return rows


def without_vector(data, result: Result) -> tuple[Counter, list[dict]]:
    pv = result.pv
    protocol_of = {t.template_id: t.protocol for t in data.templates}
    reasons, missing, everyone = Counter(), Counter(), Counter()
    for ip, families in pv.families_of.items():
        protocols = {protocol_of.get(t, "?") for t in data.source_templates.get(ip, ())}
        everyone.update(protocols)
        if any(f in pv.weight for f in families):
            continue
        if not families:
            reason = "no family (truncated TLS only)"
        else:
            kinds = {"rare" if pv.df[f] < P.MIN_FAMILY_SOURCES else "common" for f in families}
            reason = {frozenset({"rare"}): "only rare families", frozenset({"common"}): "only common families"}.get(
                frozenset(kinds), "rare and common families")
        reasons[reason] += 1
        missing.update(protocols)
    rows = [{"protocol": p, "sources_with_payload": everyone[p], "without_vector": missing[p],
             "share": missing[p] / everyone[p]} for p in sorted(everyone, key=lambda p: (-missing[p], p))]
    return reasons, rows
