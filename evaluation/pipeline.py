from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, replace

from src.enricher.ti.groups import behaviour_view, families as fam, payload_view, params as P
from src.enricher.ti.groups.combine import join
from src.enricher.ti.groups.data import WindowData


@dataclass
class Result:
    members: dict
    groups: list
    pv: payload_view.PayloadView
    bv: behaviour_view.BehaviourView
    families: fam.Families

    def assignment(self) -> dict:
        """ip -> run group of the grouped sources"""
        return {ip: m.run_group for ip, m in self.members.items() if m.run_group}

    def sets(self) -> dict:
        return {g.run_group: set(g.members) for g in self.groups}


def run(data: WindowData, hours: int | None = None) -> Result:
    hours = P.WINDOW_HOURS if hours is None else hours
    families = fam.build(data.templates)
    pv = payload_view.build(data.source_templates, families)
    bv = behaviour_view.build(data.activity, hours, data.branch_sizes)
    members, groups = join(data.sources, data.iocs, pv.cluster, bv.cluster, pv.families_of, pv.rare)
    return Result(members, groups, pv, bv, families)


def subset(data: WindowData, keep: set) -> WindowData:
    source_templates = {ip: t for ip, t in data.source_templates.items() if ip in keep}
    counts = Counter(t for ts in source_templates.values() for t in ts)
    return WindowData(
        sources=[ip for ip in data.sources if ip in keep],
        source_templates=source_templates,
        templates=[replace(t, sources=counts[t.template_id]) for t in data.templates if counts[t.template_id]],
        iocs={ip: v for ip, v in data.iocs.items() if ip in keep},
        activity={ip: a for ip, a in data.activity.items() if ip in keep},
        branch_sizes=data.branch_sizes)


def top_ports(activity: dict) -> dict:
    return {ip: max(a.ports.items(), key=lambda kv: (kv[1], -kv[0]))[0] for ip, a in activity.items() if a.ports}
