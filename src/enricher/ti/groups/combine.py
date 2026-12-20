from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field

from src.enricher.ti.groups.params import (AGREEMENT_LIFT, AGREEMENT_SHARE, BEHAVIOUR_MIN_CLUSTER, MIN_LOADER_SOURCES,
                                          PAYLOAD_MIN_CLUSTER, RELATED_FAMILY_SHARE)


@dataclass
class Member:
    run_group: int = 0                  # 0 = none
    status: str = "too_little_data"     # grouped | remainder | noise | too_little_data
    link: str = ""                      # strong | medium | weak
    link_reason: str = ""
    payload_cluster: int = -1
    behaviour_cluster: int = -1


@dataclass
class Group:
    run_group: int
    link: str
    members: list
    reason: str
    related: list = field(default_factory=list)


def join(sources: list, iocs: dict, payload_cluster: dict, behaviour_cluster: dict,
         families_of: dict, rare, payload_min: int = PAYLOAD_MIN_CLUSTER,
         behaviour_min: int = BEHAVIOUR_MIN_CLUSTER) -> tuple[dict, list]:
    members = {ip: Member(payload_cluster=payload_cluster.get(ip, -1), behaviour_cluster=behaviour_cluster.get(ip, -1))
               for ip in sorted(sources)}
    for ip in members:
        if ip in payload_cluster or ip in behaviour_cluster:
            members[ip].status = "noise"
    groups: list[Group] = []

    def add(ips: list, link: str, reason: str, per_member=None) -> None:
        group = Group(len(groups) + 1, link, sorted(ips), reason)
        groups.append(group)
        for ip in group.members:
            m = members[ip]
            m.run_group, m.status, m.link = group.run_group, "grouped", link
            m.link_reason = per_member(ip) if per_member else reason

    def free(ips) -> list:
        return sorted(ip for ip in ips if ip in members and members[ip].run_group == 0)

    # 1. shared loaders (the most widely shared first)
    senders: dict[str, set] = {}
    for ip, sent in iocs.items():
        for ioc in sent:
            senders.setdefault(ioc, set()).add(ip)
    for ioc, ips in sorted(senders.items(), key=lambda kv: (-len(kv[1]), kv[0])):
        left = free(ips)
        if len(ips) >= MIN_LOADER_SOURCES and len(left) >= MIN_LOADER_SOURCES:
            add(left, "strong", f"loader {ioc} sent by {len(ips)} sources")

    # 2. payload clusters, checked against the behavior view
    total = len(members)
    behaviour_size = Counter(c for c in behaviour_cluster.values() if c >= 0)
    for cluster in sorted({c for c in payload_cluster.values() if c >= 0}):
        left = free(ip for ip, c in payload_cluster.items() if c == cluster)
        if len(left) < payload_min:
            continue
        votes = Counter(behaviour_cluster.get(ip, -1) for ip in left)
        top, n = max(((b, k) for b, k in votes.items() if b >= 0), key=lambda bk: (bk[1], -bk[0]), default=(-1, 0))
        share = n / len(left)
        lift = share / (behaviour_size[top] / total) if top >= 0 else 0.0
        if top >= 0 and share >= AGREEMENT_SHARE and lift >= AGREEMENT_LIFT:
            link, reason = "medium", f"payload cluster {cluster}; behaviour cluster {top} holds {share:.0%} ({lift:.1f}x)"
        else:
            link, reason = "weak", (f"payload cluster {cluster}; behaviour does not agree "
                                    f"(best {share:.0%}, {lift:.1f}x)")
        add(left, link, reason)

    # 3. behavior clusters
    for cluster in sorted(behaviour_size):
        left = free(ip for ip, c in behaviour_cluster.items() if c == cluster)
        if len(left) >= behaviour_min:
            add(left, "weak", f"behaviour cluster {cluster}")

    # 4. in a cluster, but too few of it were left over
    for ip, m in members.items():
        if m.run_group == 0 and (m.payload_cluster >= 0 or m.behaviour_cluster >= 0):
            m.status = "remainder"
            m.link_reason = "; ".join(f"rest of {view} cluster {c}" for view, c in
                                      (("payload", m.payload_cluster), ("behaviour", m.behaviour_cluster)) if c >= 0)

    _relate(groups, senders, families_of, rare)
    return members, groups


def _relate(groups: list, senders: dict, families_of: dict, rare) -> None:
    """Groups whose members sent the same IoC, or >= 50 % of each sends the same rare family"""
    group_of = {ip: g.run_group for g in groups for ip in g.members}
    related: dict[int, set] = {g.run_group: set() for g in groups}
    for ips in senders.values():
        found = {group_of[ip] for ip in ips if ip in group_of}
        for g in found:
            related[g] |= found - {g}
    common: dict[str, list] = {}
    for g in groups:
        counts = Counter(f for ip in g.members for f in families_of.get(ip, ()) if rare(f))
        for f, n in counts.items():
            if n >= RELATED_FAMILY_SHARE * len(g.members):
                common.setdefault(f, []).append(g.run_group)
    for found in common.values():
        for g in found:
            related[g] |= set(found) - {g}
    for g in groups:
        g.related = sorted(related[g.run_group])
