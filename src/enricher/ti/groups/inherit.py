from __future__ import annotations

from dataclasses import dataclass
from datetime import date

from src.enricher.ti.groups import params as P


@dataclass
class Inheritance:
    group_id: int
    link: str
    category: str
    family: str
    size: int

    @property
    def value(self) -> str:
        return f"{group_name(self.group_id)} {self.category} ({self.link}, {self.size} members)"


def group_name(group_id: int) -> str:
    return f"AG-{group_id:04d}"


def from_run(run) -> dict:
    """ip -> Inheritance of a tracked run in memory"""
    out = {}
    for st in run.states:
        if st.group_id and st.run_group:
            for ip in st.members:
                out[ip] = Inheritance(st.group_id, st.link, st.category, st.family, st.size)
    return out


def from_db(db, day: date) -> dict:
    """ip -> Inheritance of the stored daily run of the day (empty when there is none)"""
    rows = db.query(
        """SELECT m.src_ip, s.group_id, s.link, s.category, s.family, s.size
           FROM group_members AS m INNER JOIN
                (SELECT group_id, link, category, family, size FROM group_states
                 WHERE kind = 'daily' AND as_of = toDateTime({d:Date}, 'UTC') + INTERVAL 1 DAY
                   AND params_version = {v:UInt16} AND variant = '' AND run_group > 0) AS s
                ON m.group_id = s.group_id
           WHERE m.kind = 'daily' AND m.as_of = toDateTime({d:Date}, 'UTC') + INTERVAL 1 DAY
             AND m.params_version = {v:UInt16} AND m.variant = '' AND m.group_id > 0""",
        parameters={"d": day, "v": P.PARAMS_VERSION}).result_rows
    return {ip: Inheritance(gid, link, category, family, size) for ip, gid, link, category, family, size in rows}
