-- Activity groups: one row per run, per source and per group of a run

CREATE TABLE IF NOT EXISTS telescope.group_runs
(
    kind               LowCardinality(String),
    as_of              DateTime('UTC'),
    params_version     UInt16,
    variant            String,
    params             String,                   -- the settings changed with --set (JSON)
    window_hours       UInt16,
    extractor_version  UInt16,
    ruleset_version    UInt16,
    sources            UInt32,
    payload_sources    UInt32,
    payload_vectors    UInt32,                   -- sources left with a payload vector
    behaviour_sources  UInt32,                   -- sources with enough attempts
    payload_clusters   UInt32,
    behaviour_clusters UInt32,
    groups             UInt32,
    strong             UInt32,                   -- sources per link
    medium             UInt32,
    weak               UInt32,
    remainder          UInt32,                   -- in a cluster, but too few of it left for a group
    noise              UInt32,
    too_little_data    UInt32,
    templates          UInt32,                   -- compared into families
    templates_skipped  UInt32,                   -- over the limit, each its own family
    families           UInt32,
    families_rare      UInt32,                   -- weight 0: too few sources
    families_common    UInt32,                   -- weight 0: too many sources
    sources_zeroed     UInt32,                   -- sources with payload, but only weight 0 families
    silent_sensors     Array(String),            -- sensors that sent nothing for INGEST_STALE_SECONDS: data missing
    max_group_id       UInt32,                   -- the highest group id given out so far (ids are never reused)
    notes              Array(String),
    duration_s         Float32,
    error              String,
    computed_at        DateTime64(6, 'UTC')
)
ENGINE = MergeTree
PARTITION BY toYYYYMM(as_of)
ORDER BY (kind, as_of, params_version, variant);


CREATE TABLE IF NOT EXISTS telescope.group_members
(
    kind               LowCardinality(String),
    as_of              DateTime('UTC'),
    params_version     UInt16,
    variant            String,
    src_ip             IPv4,
    run_group          UInt32,                   -- number of the group within the run (0 = none)
    group_id           UInt32,
    status             LowCardinality(String),   -- grouped | remainder | noise | too_little_data
    link               LowCardinality(String),   -- strong | medium | weak
    link_reason        String,
    payload_cluster    Int32,                    -- -1 = noise or not in the view
    behaviour_cluster  Int32,
    computed_at        DateTime64(6, 'UTC')
)
ENGINE = MergeTree
PARTITION BY toYYYYMM(as_of)
ORDER BY (kind, as_of, params_version, variant, src_ip);


CREATE TABLE IF NOT EXISTS telescope.group_states
(
    kind               LowCardinality(String),
    as_of              DateTime('UTC'),
    params_version     UInt16,
    variant            String,
    run_group          UInt32,
    group_id           UInt32,
    state              LowCardinality(String),   -- candidate / new / growing / shrinking/  stable/  ended/  returned / (trial: '')
    first_seen         DateTime('UTC'),
    last_seen          DateTime('UTC'),
    runs_in_row        UInt32,
    confirmed_at       Nullable(DateTime('UTC')),
    returned_at        Nullable(DateTime('UTC')),
    parent_id          UInt32,
    merged_into        UInt32,
    match              LowCardinality(String),   -- how the id was kept: members / family / ports / new (trial, ended: '')
    size               UInt32,
    link               LowCardinality(String),
    link_reason        String,
    category           LowCardinality(String),   -- a label at least 50% of the members have own evidence of
    family             LowCardinality(String),
    description        String,
    top_ports          Array(UInt16),
    families           Array(String),            -- the most common template families of the members
    related_groups     Array(UInt32),
    rare_families      Array(String),            -- rare families sent by >= 50% of the members (signature)
    profile_ports      Array(UInt16),
    profile_shares     Array(Float32),
    computed_at        DateTime64(6, 'UTC')
)
ENGINE = MergeTree
PARTITION BY toYYYYMM(as_of)
ORDER BY (kind, as_of, params_version, variant, group_id, run_group);
