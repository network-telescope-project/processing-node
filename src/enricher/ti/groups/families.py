from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field

import numpy as np
from rapidfuzz.distance import Levenshtein
from rapidfuzz.process import cdist
from sklearn.cluster import HDBSCAN

from src.enricher.ti.groups import params as P


@dataclass(frozen=True)
class Template:
    template_id: str
    protocol: str
    ja4: str
    text: str
    sources: int


@dataclass
class Families:
    family_of: dict[str, str]
    representative: dict[str, str] = field(default_factory=dict)
    templates: int = 0
    skipped: int = 0

    @property
    def count(self) -> int:
        return len(set(self.family_of.values()))


def _own(t: Template) -> str:
    return f"{t.protocol}:{t.template_id}"


def build(templates: list[Template], max_templates: int | None = None, max_distance: float | None = None) -> Families:
    max_templates = P.MAX_TEMPLATES if max_templates is None else max_templates
    max_distance = P.FAMILY_MAX_DISTANCE if max_distance is None else max_distance
    out = Families({})
    by_count = sorted(templates, key=lambda t: (-t.sources, t.template_id))
    compared: dict[str, list[Template]] = defaultdict(list)
    for t in by_count:
        if t.text == "tls_partial":
            continue
        if t.protocol == "tls" and t.ja4:
            family = f"ja4:{t.ja4}"
            out.family_of[t.template_id] = family
            out.representative.setdefault(family, t.template_id)
        elif out.templates < max_templates:
            compared[t.protocol].append(t)
            out.templates += 1
        else:
            out.family_of[t.template_id] = _own(t)
            out.representative[_own(t)] = t.template_id
            out.skipped += 1
    for protocol in sorted(compared):
        _cluster(compared[protocol], max_distance, out)
    return out


def distances(texts: list[str]) -> np.ndarray:
    cut = [t[:P.FAMILY_TEXT_CHARS] for t in texts]
    return cdist(cut, cut, scorer=Levenshtein.normalized_distance, workers=-1, dtype=np.float32)


def _cluster(group: list[Template], max_distance: float, out: Families) -> None:
    """group is sorted by sources (most first), so the first member of a cluster is its most common template"""
    labels = np.full(len(group), -1)
    if len(group) >= P.FAMILY_MIN_CLUSTER:
        d = distances([t.text for t in group]).astype(np.float64)
        labels = HDBSCAN(min_cluster_size=P.FAMILY_MIN_CLUSTER, metric="precomputed").fit_predict(d)
        if (labels < 0).all():
            labels = HDBSCAN(min_cluster_size=P.FAMILY_MIN_CLUSTER, metric="precomputed",
                             allow_single_cluster=True).fit_predict(d)
    else:
        d = None
    first: dict[int, int] = {}
    for i, t in enumerate(group):
        label = int(labels[i])
        if label >= 0 and label not in first:
            first[label] = i
        head = first.get(label) if label >= 0 else None
        if head is None or head == i:
            family = _own(t)
        elif d[i, head] <= max_distance:
            family = _own(group[head])
        else:
            family = _own(t)
        out.family_of[t.template_id] = family
        out.representative.setdefault(family, t.template_id)
