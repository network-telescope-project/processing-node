from __future__ import annotations

PARAMS_VERSION = 1

WINDOW_HOURS = 24

# Template families
MAX_TEMPLATES = 5_000           # [default] per run, the ones with the most sources
FAMILY_TEXT_CHARS = 512
FAMILY_MIN_CLUSTER = 2          # [default]
FAMILY_MAX_DISTANCE = 0.20      # [default] to the family's most common template (N2)

# Payload view
COMMON_FAMILY_SHARE = 0.05      # [default] a family sent by >= 5% of the sources with payload weighs 0 (K5)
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

SEED = 0
