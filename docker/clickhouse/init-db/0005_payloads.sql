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


-- Messages: joined data segments of one connection
CREATE TABLE IF NOT EXISTS telescope.payload_messages
(
    ts          DateTime64(6, 'UTC') CODEC(DoubleDelta, ZSTD(3)),
    sensor_id   LowCardinality(String),
    src_ip      IPv4,
    src_port    UInt16,
    dst_ip      IPv4,
    dst_port    UInt16,
    tcp_ack     UInt32,
    syn         UInt8,
    sha256      FixedString(32),            -- telescope.payload_blobs, telescope.payload_features
    length      UInt16,
    segments    UInt16,                     -- distinct segments joined
    copies      UInt16,                     -- how many times its first segment arrived
    truncated   UInt8,
    pcap_file   LowCardinality(String),     -- the file of its first segment
    INDEX idx_pcap_file pcap_file TYPE bloom_filter GRANULARITY 4
)
ENGINE = MergeTree
PARTITION BY toYYYYMMDD(ts)
ORDER BY (toStartOfHour(ts), src_ip, ts);


-- What a message's content says
CREATE TABLE IF NOT EXISTS telescope.payload_features
(
    sha256             FixedString(32),
    extractor_version  UInt16,
    protocol           LowCardinality(String),
    template_id        FixedString(16),         -- telescope.payload_templates
    iocs               Array(String),
    ja4                String,
    sni                LowCardinality(String),  -- none / ip / domain, with ja4
    length             UInt16,
    preview            String,
    last_seen          DateTime64(6, 'UTC')
)
ENGINE = ReplacingMergeTree(last_seen)
ORDER BY (extractor_version, sha256);


-- The templates' text
CREATE TABLE IF NOT EXISTS telescope.payload_templates
(
    extractor_version  UInt16,
    template_id        FixedString(16),
    protocol           LowCardinality(String),
    template           String
)
ENGINE = ReplacingMergeTree
ORDER BY (extractor_version, template_id);


CREATE TABLE IF NOT EXISTS telescope.payload_message_log
(
    built_at   DateTime64(6, 'UTC'),
    sensor_id  LowCardinality(String),
    pcap_file  String,
    messages   UInt32,
    truncated  UInt32
)
ENGINE = MergeTree
ORDER BY (sensor_id, pcap_file, built_at);
