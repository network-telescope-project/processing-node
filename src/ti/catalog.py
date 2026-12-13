from __future__ import annotations

import bisect
import io
import ipaddress
import json
import tarfile
from dataclasses import dataclass

CATALOG_VERSION = 1


@dataclass(frozen=True)
class Source:
    source_id: str
    name: str
    source_class: str
    category: str
    fp_risk: str
    url: str
    fmt: str
    file: str = ""
    every_days: int = 1
    min_count: int = 0
    enabled: bool = True

    @property
    def file_name(self) -> str:
        return self.file or self.source_id


SOURCES = [
    Source("ipsum", "IPsum", "threat", "aggregate", "high",
           "https://raw.githubusercontent.com/stamparm/ipsum/master/ipsum.txt", "ipsum"),
    Source("ipsum_l3", "IPsum, on 3 or more lists", "threat", "aggregate", "medium",
           "https://raw.githubusercontent.com/stamparm/ipsum/master/ipsum.txt", "ipsum", file="ipsum", min_count=3),
    Source("cins", "CINS Army (ci-badguys)", "threat", "scanning", "medium",
           "https://cinsscore.com/list/ci-badguys.txt", "plain"),
    Source("blocklist_de", "blocklist.de (all)", "threat", "brute_force", "medium",
           "https://lists.blocklist.de/lists/all.txt", "plain"),
    Source("dshield_research", "DShield research scanners", "allowlist", "", "",
           "https://isc.sans.edu/api/threatcategory/research?json", "dshield_json"),
    Source("ack_scanners", "Acknowledged Scanners (ISI)", "allowlist", "", "",
           "https://gitlab.com/mcollins_at_isi/acknowledged_scanners/-/archive/main/acknowledged_scanners-main.tar.gz",
           "ack_scanners", every_days=7),
]
BY_ID = {s.source_id: s for s in SOURCES}


def catalog_rows() -> list[tuple]:
    """The catalog as rows of telescope.ti_sources"""
    return sorted(
        (s.source_id, CATALOG_VERSION, int(s.enabled), s.name, s.source_class, s.category, s.fp_risk, s.url)
        for s in SOURCES
    )


def downloads() -> dict[str, list[Source]]:
    files: dict[str, list[Source]] = {}
    for s in SOURCES:
        if s.enabled:
            files.setdefault(s.file_name, []).append(s)
    return files


# Reading a list
class ListIndex:
    """IPv4 addresses and CIDRs of one list version"""

    def __init__(self, entries: list[tuple[str, str]]):
        self.exact: dict[int, str] = {}
        ranges = []
        for indicator, extra in entries:
            try:
                if "/" in indicator:
                    net = ipaddress.ip_network(indicator, strict=False)
                    if net.version == 4:
                        if net.num_addresses == 1:
                            self.exact[int(net.network_address)] = extra
                        else:
                            ranges.append((int(net.network_address), int(net.broadcast_address), f"{net} {extra}".strip()))
                else:
                    addr = ipaddress.ip_address(indicator)
                    if addr.version == 4:
                        self.exact[int(addr)] = extra
            except ValueError:
                continue
        ranges.sort()
        self.ranges = ranges
        self.starts = [r[0] for r in ranges]
        self.size = len(self.exact) + len(ranges)

    def get(self, ip: int) -> str | None:
        """The extra of the entry that contains the address (None if the address is not on the list)"""
        extra = self.exact.get(ip)
        if extra is not None:
            return extra
        i = bisect.bisect_right(self.starts, ip) - 1
        while i >= 0:       # overlapping CIDRs: walk back while a range can still contain ip
            lo, hi, extra = self.ranges[i]
            if lo <= ip <= hi:
                return extra
            if ip - lo > 2**24:
                break
            i -= 1
        return None


def parse(source: Source, text: str) -> list[tuple[str, str]]:
    if source.fmt == "dshield_json":
        return [(row["ipv4"], f"org={row.get('type', '')}") for row in json.loads(text)
                if isinstance(row, dict) and isinstance(row.get("ipv4"), str)]
    out = []
    for line in text.splitlines():
        parts = line.split("#", 1)[0].split()
        if not parts:
            continue
        extra = ""
        if source.fmt == "ipsum":
            if len(parts) < 2 or not parts[1].isdigit():
                continue
            count = int(parts[1])
            if count < source.min_count:
                continue
            extra = f"on {count} lists"
        elif source.fmt == "ack_scanners" and len(parts) > 1:
            extra = f"org={parts[1]}"
        out.append((parts[0], extra))
    return out


def ack_scanners_text(archive: bytes) -> str:
    """The repository archive of Acknowledged Scanners -> "address or CIDR<TAB>organization" lines"""
    lines = []
    with tarfile.open(fileobj=io.BytesIO(archive), mode="r:gz") as tar:
        for member in tar.getmembers():
            parts = member.name.split("/")
            if not (member.isfile() and len(parts) == 4 and parts[1] == "data" and parts[3] == "ips.txt"):
                continue
            org = "".join(c for c in parts[2] if c.isalnum() or c in "-_.")[:60]
            body = tar.extractfile(member).read().decode("utf-8", "replace")
            for line in body.splitlines():
                line = line.split("#", 1)[0].strip()
                if line:
                    lines.append(f"{line}\t{org}")
    return "\n".join(lines) + "\n"
