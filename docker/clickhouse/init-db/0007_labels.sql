-- TI evidence and labels of captured IP addresses

-- What we know about a source
CREATE TABLE IF NOT EXISTS telescope.source_evidence
(
    day              Date,
    src_ip           IPv4,
    evidence_id      LowCardinality(String),
    ruleset_version  UInt16,
    strength         LowCardinality(String),        -- intent / inherited / tool / behavior / context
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
    prefix           String,
    country          LowCardinality(String),
    group_id         UInt32 DEFAULT 0,              -- the activity group of the day's daily run (0 = none)
    computed_at      DateTime64(6, 'UTC')
)
ENGINE = ReplacingMergeTree(computed_at)
PARTITION BY toYYYYMM(as_of_day)
ORDER BY (as_of_day, ip, ruleset_version);

ALTER TABLE telescope.indicators ADD COLUMN IF NOT EXISTS group_id UInt32 DEFAULT 0 AFTER country;


-- View for one row per IP ever seen (for browsing)
CREATE OR REPLACE VIEW telescope.ip_latest AS
WITH
    (SELECT max(as_of_day) FROM telescope.indicators) AS last_computed_day,
    day_versions AS (SELECT as_of_day, max(ruleset_version) FROM telescope.indicators GROUP BY as_of_day),
    strongest AS (
        SELECT ip, min(label_rank) AS strongest_rank, argMin(label, label_rank) AS strongest_label,
               argMin(has(reasons, 'inherited_from'), (label_rank, has(reasons, 'inherited_from')))
                   AS strongest_inherited,
               max(as_of_day) AS last_day
        FROM telescope.indicators
        WHERE (as_of_day, ruleset_version) IN day_versions
        GROUP BY ip
    )
SELECT
    ip,
    i.* EXCEPT (ip),
    if(i.as_of_day > last_computed_day - 7, 'active', 'expired') AS status,
    s.strongest_label AS strongest_label,
    s.strongest_rank AS strongest_rank,
    s.strongest_inherited AS strongest_inherited,
    t.strongest_first AS strongest_first,
    t.strongest_last AS strongest_last
FROM
(
    SELECT *
    FROM telescope.indicators
    WHERE (as_of_day, ruleset_version) IN day_versions
      AND (ip, as_of_day) IN (SELECT ip, last_day FROM strongest)
    ORDER BY ip, computed_at DESC
    LIMIT 1 BY ip
) AS i
INNER JOIN strongest AS s USING (ip)
LEFT JOIN
(
    SELECT e.src_ip AS ip, min(e.first_ts) AS strongest_first, max(e.last_ts) AS strongest_last
    FROM telescope.source_evidence AS e
    INNER JOIN strongest AS k ON k.ip = e.src_ip
    WHERE (e.day, e.ruleset_version) IN day_versions
      AND has(multiIf(k.strongest_label = 'malware_distribution', ['downloader', 'inherited_from'],
                      k.strongest_label = 'exploitation', ['inherited_from'],
                      k.strongest_label = 'botnet_propagation', ['mirai_seq', 'inherited_from'],
                      k.strongest_label = 'service_probing', ['data_after_handshake', 'protocol'],
                      k.strongest_label = 'recon', ['zmap_ipid', 'masscan_ipid', 'nmap_seq', 'irregular_syn',
                                                    'constant_seq', 'stateless', 'handshake'],
                      []), e.evidence_id)
    GROUP BY e.src_ip
) AS t USING (ip);
