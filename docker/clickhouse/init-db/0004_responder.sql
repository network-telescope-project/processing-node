-- nt-responder table of packets the responder sends (responder_<seq>_<ts>.tsv logs)
CREATE TABLE IF NOT EXISTS telescope.responder_events
(
    ts          DateTime64(6, 'UTC') CODEC(DoubleDelta, ZSTD(3)),
    sensor_id   LowCardinality(String),
    dry_run     UInt8,
    branch      LowCardinality(String),    -- r-irregular | r-regular
    action      LowCardinality(String),    -- synack | ack | rst
    local_ip    IPv4,                      -- telescope address
    local_port  UInt16,
    peer_ip     IPv4,
    peer_port   UInt16,
    seq         UInt32,
    ack         UInt32,
    bytes       UInt16,                    -- IP packet length
    latency_us  UInt32,                    -- from the packet that caused it (RSTs: ~5 s)
    log_file    LowCardinality(String)     -- file name, unique only together with sensor_id
)
ENGINE = MergeTree
PARTITION BY toYYYYMMDD(ts)
ORDER BY (toStartOfHour(ts), peer_ip, ts);


-- One row per loaded responder log
CREATE TABLE IF NOT EXISTS telescope.responder_ingest_log
(
    ingested_at  DateTime64(3, 'UTC'),
    sensor_id    LowCardinality(String),
    file_name    String,
    file_sha256  String,
    file_size    UInt64,
    ts_min       Nullable(DateTime64(6, 'UTC')),
    ts_max       Nullable(DateTime64(6, 'UTC')),
    lines        UInt32,
    inserted     UInt32,
    malformed    UInt32,                   -- lines that could not be read (skipped)
    out_of_scope UInt32,                   -- lines whose local address is not the sensor's (skipped)
    status       LowCardinality(String),   -- ingested
    message      String DEFAULT ''
)
ENGINE = MergeTree
ORDER BY (file_sha256, ingested_at);
