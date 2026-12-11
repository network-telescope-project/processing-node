-- Payloads - TCP data of the incoming packets

-- Data contents (actual payload), one row per distinct content once
CREATE TABLE IF NOT EXISTS telescope.payload_blobs
(
    sha256     FixedString(32),
    length     UInt16,
    content    String CODEC(ZSTD(3)),
    last_seen  DateTime64(6, 'UTC')
)
ENGINE = ReplacingMergeTree(last_seen)
ORDER BY sha256;


-- One row per packet with data, pointing to its content
CREATE TABLE IF NOT EXISTS telescope.payloads
(
    ts          DateTime64(6, 'UTC') CODEC(DoubleDelta, ZSTD(3)),
    sensor_id   LowCardinality(String),
    src_ip      IPv4,
    src_port    UInt16,
    dst_ip      IPv4,
    dst_port    UInt16,
    tcp_flags   UInt8,
    tcp_seq     UInt32,
    tcp_ack     UInt32,
    length      UInt16,
    sha256      FixedString(32),            -- telescope.payload_blobs
    pcap_file   LowCardinality(String),
    INDEX idx_pcap_file pcap_file TYPE bloom_filter GRANULARITY 4
)
ENGINE = MergeTree
PARTITION BY toYYYYMMDD(ts)
ORDER BY (toStartOfHour(ts), src_ip, ts);
