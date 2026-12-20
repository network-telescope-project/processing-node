from __future__ import annotations

import math
from dataclasses import dataclass, field

import numpy as np
from scipy.sparse import csr_matrix
from sklearn.cluster import HDBSCAN
from sklearn.decomposition import TruncatedSVD
from sklearn.preprocessing import normalize

from src.enricher.ti.groups.families import Families
from src.enricher.ti.groups.params import COMMON_FAMILY_SHARE, MIN_FAMILY_SOURCES, PAYLOAD_MIN_CLUSTER, SEED, SVD_COMPONENTS


@dataclass
class PayloadView:
    sources: int = 0
    cluster: dict = field(default_factory=dict)
    families_of: dict = field(default_factory=dict)
    weight: dict = field(default_factory=dict)
    df: dict = field(default_factory=dict)
    rare_families: int = 0                                      # weight 0: fewer than MIN_FAMILY_SOURCES sources
    common_families: int = 0                                    # weight 0: >= COMMON_FAMILY_SHARE of the sources
    without_vector: int = 0                                     # sources with payload, but only weight-0 families

    def rare(self, family: str) -> bool:
        return self.weight.get(family, 0) > 0


def build(source_templates: dict, families: Families, min_cluster: int = PAYLOAD_MIN_CLUSTER,
          common_share: float = COMMON_FAMILY_SHARE, min_sources: int = MIN_FAMILY_SOURCES) -> PayloadView:
    view = PayloadView(sources=len(source_templates))
    for ip in sorted(source_templates):
        fams = {families.family_of[t] for t in source_templates[ip] if t in families.family_of}
        view.families_of[ip] = fams
        for f in fams:
            view.df[f] = view.df.get(f, 0) + 1
    n = view.sources
    for f, df in view.df.items():
        if df < min_sources:
            view.rare_families += 1
        elif df >= common_share * n:
            view.common_families += 1
        else:
            view.weight[f] = math.log(n / df)

    columns = {f: i for i, f in enumerate(sorted(view.weight))}
    ips, rows, cols, vals = [], [], [], []
    for ip in sorted(view.families_of):
        kept = sorted(f for f in view.families_of[ip] if f in columns)
        if not kept:
            if view.families_of[ip]:
                view.without_vector += 1
            continue
        for f in kept:
            rows.append(len(ips))
            cols.append(columns[f])
            vals.append(view.weight[f])
        ips.append(ip)
    if len(ips) < min_cluster:
        view.cluster = {ip: -1 for ip in ips}
        return view
    x = normalize(csr_matrix((vals, (rows, cols)), shape=(len(ips), len(columns))))
    k = min(SVD_COMPONENTS, len(columns) - 1, len(ips) - 1)
    if k >= 2:
        x = normalize(TruncatedSVD(n_components=k, random_state=SEED).fit_transform(x))
    else:
        x = x.toarray()
    labels = HDBSCAN(min_cluster_size=min_cluster).fit_predict(x)
    view.cluster = {ip: int(label) for ip, label in zip(ips, labels)}
    return view
