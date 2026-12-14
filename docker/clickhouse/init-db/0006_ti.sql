-- Threat intelligence lists

-- Catalog of the lists
CREATE TABLE IF NOT EXISTS telescope.ti_sources
(
    source_id        LowCardinality(String),
    catalog_version  UInt16,
    enabled          UInt8,
    name             String,
    source_class     LowCardinality(String),    -- threat / allowlist / context
    category         LowCardinality(String),
    fp_risk          LowCardinality(String),    -- low / medium / high, empty for allowlists
    url              String,
    added_at         DateTime('UTC')
)
ENGINE = MergeTree
ORDER BY (source_id, catalog_version);


-- When was a captured IP on a list
CREATE TABLE IF NOT EXISTS telescope.ti_listings
(
    source_id      LowCardinality(String),
    ip             IPv4,
    first_listed   DateTime('UTC'),             -- list version IP was found on
    ended_at       Nullable(DateTime('UTC')),   -- first list version without the IP, NULL = still listed
    listed_before  UInt8,                       -- 1 = listed already at the first check
    extra          String,
    updated_at     DateTime64(6, 'UTC')
)
ENGINE = ReplacingMergeTree(updated_at)
ORDER BY (source_id, ip, first_listed);
