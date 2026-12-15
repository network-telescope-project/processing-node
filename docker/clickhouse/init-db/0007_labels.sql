-- TI evidence and labels of captured IP addresses

-- What we know about a source
CREATE TABLE IF NOT EXISTS telescope.source_evidence
(
    day              Date,
    src_ip           IPv4,
    evidence_id      LowCardinality(String),
    ruleset_version  UInt16,
    strength         LowCardinality(String),        -- intent / tool / behaviour / context
    count            UInt64,                        -- matching SYNs, connections, messages or lists
    total            UInt64,
    value            String,
    first_ts         Nullable(DateTime64(6, 'UTC')),
    last_ts          Nullable(DateTime64(6, 'UTC')),
    computed_at      DateTime64(6, 'UTC')
)
ENGINE = ReplacingMergeTree(computed_at)
PARTITION BY toYYYYMM(day)
ORDER BY (day, src_ip, evidence_id, ruleset_version);


-- The label of a source on a day, from its evidence of that day (only sources active on the day)
CREATE TABLE IF NOT EXISTS telescope.indicators
(
    as_of_day        Date,
    ip               IPv4,
    ruleset_version  UInt16,
    label            LowCardinality(String),
    label_rank       UInt8,
    confidence       LowCardinality(String),
    family           LowCardinality(String),
    reasons          Array(LowCardinality(String)), -- evidence ids
    conflict         UInt8,                         -- intent and an allowlist at once
    new_strict       Nullable(UInt8),               -- bad labels only
    new_loose        Nullable(UInt8),
    threat_lists     Array(LowCardinality(String)),
    allowlists       Array(LowCardinality(String)),
    first_seen       DateTime64(6, 'UTC'),
    last_seen        DateTime64(6, 'UTC'),
    packets          UInt64,
    syns             UInt64,
    messages         UInt64,
    dst_addrs        UInt32,
    dst_ports        UInt32,
    active_days      UInt8,
    branches         Array(LowCardinality(String)),
    top_ports        Array(UInt16),
    asn              UInt32,
    asn_name         LowCardinality(String),
    country          LowCardinality(String),
    computed_at      DateTime64(6, 'UTC')
)
ENGINE = ReplacingMergeTree(computed_at)
PARTITION BY toYYYYMM(as_of_day)
ORDER BY (as_of_day, ip, ruleset_version);
