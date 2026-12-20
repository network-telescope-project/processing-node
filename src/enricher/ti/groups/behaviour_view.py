from __future__ import annotations

import math
from collections import Counter
from dataclasses import dataclass, field

import numpy as np
from sklearn.cluster import HDBSCAN

from src.enricher.ti.groups import params as P

BRANCHES = ("passive", "r-irregular", "r-regular")


@dataclass
class Activity:
    attempts: int
    ports: dict
    median_gap_s: float
    hours: dict
    addresses: int
    targets: int
    branch_addresses: dict
    synacks: int = 0
    handshakes: int = 0
    with_data: int = 0


@dataclass
class BehaviourView:
    cluster: dict = field(default_factory=dict)
    ports: list = field(default_factory=list)


def _scaled(column: np.ndarray, known: np.ndarray | None = None) -> np.ndarray:
    """Clipped to the 1st-99th percentile, then mean 0 and variance 1 (a constant column: 0). Unknown values get 0."""
    known = np.ones(len(column), bool) if known is None else known
    out = np.zeros(len(column))
    if not known.any():
        return out
    lo, hi = np.quantile(column[known], P.CLIP_QUANTILES)
    x = np.clip(column[known], lo, hi)
    sd = x.std()
    out[known] = (x - x.mean()) / sd if sd > 0 else 0.0
    return out


def _unit_variance(block: np.ndarray) -> np.ndarray:
    """A feature of several columns (the port profile): centered, its total variance 1"""
    centered = block - block.mean(axis=0)
    total = centered.var(axis=0).sum()
    return centered / math.sqrt(total) if total > 0 else centered


def matrix(activity: dict, window_hours: int, branch_sizes: dict,
           top_ports: int | None = None) -> tuple[list, np.ndarray, list]:
    """(ips, feature matrix, port columns) of the sources with at least MIN_ATTEMPTS attempts"""
    top_ports = P.TOP_PORTS if top_ports is None else top_ports
    ips = sorted(ip for ip, a in activity.items() if a.attempts >= P.MIN_ATTEMPTS)
    if not ips:
        return ips, np.zeros((0, 0)), []
    acts = [activity[ip] for ip in ips]
    spread = Counter(port for a in acts for port in a.ports)
    columns = [port for port, _ in sorted(spread.items(), key=lambda kv: (-kv[1], kv[0]))[:top_ports]]
    index = {port: i for i, port in enumerate(columns)}
    profile = np.zeros((len(ips), len(columns) + 1))
    for r, a in enumerate(acts):
        for port, n in a.ports.items():
            profile[r, index.get(port, len(columns))] += n
        profile[r] = np.sqrt(profile[r] / a.attempts)

    total_addresses = sum(branch_sizes.values()) or 1

    def col(f):
        return np.array([f(a) for a in acts], float)

    def evenness(a):
        counts = np.array(list(a.hours.values()), float)
        p = counts / counts.sum()
        return float(-(p * np.log(p)).sum() / math.log(window_hours)) if window_hours > 1 else 0.0

    answered = col(lambda a: a.synacks) > 0
    blocks = {
        "ports": [_unit_variance(profile), _scaled(col(lambda a: math.log(len(a.ports))))],
        "timing": [_scaled(col(lambda a: math.log1p(a.median_gap_s))),
                   _scaled(col(lambda a: len(a.hours) / window_hours)),
                   _scaled(col(evenness))],
        "coverage": [_scaled(col(lambda a: a.addresses / total_addresses)),
                     _scaled(col(lambda a: math.log(a.attempts / max(a.targets, 1))))]
                    + [_scaled(col(lambda a, b=b: a.branch_addresses.get(b, 0) / branch_sizes[b]))
                       for b in BRANCHES if branch_sizes.get(b)],
        "reaction": [_scaled(col(lambda a: a.handshakes / a.synacks if a.synacks else 0), answered),
                     _scaled(col(lambda a: a.with_data / a.synacks if a.synacks else 0), answered)],
    }
    parts = []
    for name, features in blocks.items():
        scale = math.sqrt(P.BLOCK_WEIGHTS[name] / len(features))
        parts += [(f if f.ndim == 2 else f[:, None]) * scale for f in features]
    return ips, np.hstack(parts), columns


def build(activity: dict, window_hours: int, branch_sizes: dict, min_cluster: int | None = None) -> BehaviourView:
    min_cluster = P.BEHAVIOUR_MIN_CLUSTER if min_cluster is None else min_cluster
    ips, x, columns = matrix(activity, window_hours, branch_sizes)
    view = BehaviourView(ports=columns)
    if len(ips) < min_cluster:
        view.cluster = {ip: -1 for ip in ips}
        return view
    labels = HDBSCAN(min_cluster_size=min_cluster).fit_predict(x)
    view.cluster = {ip: int(label) for ip, label in zip(ips, labels)}
    return view
