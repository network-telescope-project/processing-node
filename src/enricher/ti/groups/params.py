from __future__ import annotations

import hashlib
import json
import sys
from contextlib import contextmanager

PARAMS_VERSION = 2              # 2: COMMON_FAMILY_SHARE 0.05 -> 0.20 (step 6, 21. 12.)

WINDOW_HOURS = 24

# Template families
MAX_TEMPLATES = 5_000           # [default] per run, the ones with the most sources
FAMILY_TEXT_CHARS = 512
FAMILY_MIN_CLUSTER = 2          # [default]
FAMILY_MAX_DISTANCE = 0.20      # [default] to the family's most common template (N2)

# Payload view
COMMON_FAMILY_SHARE = 0.20      # a family sent by >= 20% of the sources with payload weighs 0 (K5; step 6 chose 20% over 5% and none)
MIN_FAMILY_SOURCES = 3          # [default] a family sent by fewer sources weighs 0
SVD_COMPONENTS = 50
PAYLOAD_MIN_CLUSTER = 10        # [default]

# Behavior view
MIN_ATTEMPTS = 5
TOP_PORTS = 200
BLOCK_WEIGHTS = {"ports": 0.50, "timing": 0.20, "coverage": 0.15, "reaction": 0.15}   # [default]
CLIP_QUANTILES = (0.01, 0.99)
BEHAVIOUR_MIN_CLUSTER = 10      # [default]
HANDSHAKE_WINDOW_S = 60

# Joining the views
MIN_LOADER_SOURCES = 3          # [default]
AGREEMENT_SHARE = 0.5           # the most common behavior cluster holds >= 50% of the payload group's members
AGREEMENT_LIFT = 2.0            # and at least 2x its share among all sources
RELATED_FAMILY_SHARE = 0.5      # two groups are related when >= 50% of each sends the same rare family

# Category
CATEGORY_SHARE = 0.5

# Tracking in time
MATCH_MEMBER_SHARE = 0.65       # [default, Huang] of an old group's still active members in the new group
MATCH_MIN_MEMBERS = 3           # and at least this many shared members (1 of 1 still active is no evidence)
MATCH_PORT_COSINE = 0.9         # [default] port profiles alike, only against the previous run (common ports)
LOOKBACK_DAYS = 14              # [default] groups last seen this long ago can still be matched (and 'returned')
CANDIDATE_RUNS = 3              # [default] runs in a row before a group is confirmed
NEW_HOURS = 24                  # a confirmed group is 'new' this long (and a returned one 'returned')
COMPARE_HOURS = 24              # growing / shrinking against the run this long before
GROWING = 1.5                   # [default]
SHRINKING = 2 / 3               # [default]
ENDED_HOURS = 72                # [default] unseen in this many hours of complete runs -> 'ended'
SPLIT_SHARE = 0.5               # a new group with >= half of its members from a group of the previous run
PROFILE_PORTS = 20              # ports kept in a group's port profile

SEED = 0


def parse(items: list[str]) -> dict:
    """NAME=VALUE (or BLOCK_WEIGHTS.ports=0.6) -> {name: value}, checked against the settings above"""
    module = sys.modules[__name__]
    out: dict = {}
    for item in items:
        name, sep, text = item.partition("=")
        name, key = name.strip().partition(".")[::2]
        if not sep or not name.isupper() or name == "PARAMS_VERSION" or not hasattr(module, name):
            raise ValueError(f"unknown setting: {item} (one of the names in params.py, e.g. FAMILY_MAX_DISTANCE=0.3)")
        current = getattr(module, name)
        if isinstance(current, dict):
            if key not in current:
                raise ValueError(f"unknown key {key!r} of {name}: {sorted(current)}")
            out.setdefault(name, dict(current))[key] = float(text)
        elif isinstance(current, (bool, int, float)) and not key:
            out[name] = type(current)(float(text)) if isinstance(current, int) else float(text)
        else:
            raise ValueError(f"{name} cannot be set from the command line")
    return out


def variant(overrides: dict) -> str:
    if not overrides:
        return ""
    return hashlib.sha1(json.dumps(overrides, sort_keys=True).encode()).hexdigest()[:10]


@contextmanager
def overridden(overrides: dict):
    module = sys.modules[__name__]
    saved = {name: getattr(module, name) for name in overrides}
    try:
        for name, value in overrides.items():
            setattr(module, name, value)
        yield
    finally:
        for name, value in saved.items():
            setattr(module, name, value)
