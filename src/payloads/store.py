"""The packets' TCP data: telescope.payload_blobs (each distinct content once) and telescope.payloads (a row per packet)."""
from __future__ import annotations

import hashlib
import logging
import os

from src.parser.pcap_parser import Payload

logger = logging.getLogger(__name__)

PAYLOAD_STORE = os.environ.get("PAYLOAD_STORE", "true").strip().lower() in ("1", "true", "yes")
PAYLOAD_MAX_AGE_DAYS = int(os.environ.get("PAYLOAD_MAX_AGE_DAYS", "365"))     # 0 = kept forever

COLUMNS = [
    "ts", "sensor_id", "src_ip", "src_port", "dst_ip", "dst_port", "tcp_flags", "tcp_seq", "tcp_ack", "length",
    "sha256", "pcap_file",
]
COLUMN_TYPES = [
    "DateTime64(6, 'UTC')", "LowCardinality(String)", "UInt32", "UInt16", "UInt32", "UInt16", "UInt8", "UInt32",
    "UInt32", "UInt16", "FixedString(32)", "LowCardinality(String)",
]
BLOB_COLUMNS = ["sha256", "length", "content", "last_seen"]
BLOB_COLUMN_TYPES = ["FixedString(32)", "UInt16", "String", "DateTime64(6, 'UTC')"]

RETENTION = {
    "payloads": "ts", "payload_blobs": "last_seen", "payload_messages": "ts", "payload_features": "last_seen",
    "payload_message_log": "built_at",
}


class PayloadStore:
    def __init__(self, db_client, enabled: bool = PAYLOAD_STORE, max_age_days: int = PAYLOAD_MAX_AGE_DAYS):
        self._db = db_client
        self.enabled = enabled
        self.max_age_days = max_age_days

    def apply_retention(self) -> None:
        """Make the tables' TTL match PAYLOAD_MAX_AGE_DAYS"""
        for table, column in RETENTION.items():
            if self.max_age_days > 0:
                self._db.command(f"ALTER TABLE {table} MODIFY TTL toDateTime({column}) + INTERVAL {self.max_age_days} DAY")
            elif " TTL " in self._engine(table):
                self._db.command(f"ALTER TABLE {table} REMOVE TTL")

    def _engine(self, table: str) -> str:
        return self._db.query(
            "SELECT engine_full FROM system.tables WHERE database = currentDatabase() AND name = {t:String}",
            parameters={"t": table},
        ).first_row[0]

    def save(self, payloads: list[Payload], sensor_id: str, pcap_file: str) -> int:
        """Insert the payloads of one chunk; returns the number of payload rows (0 when storing is off)"""
        if not self.enabled or not payloads:
            return 0
        blobs: dict[bytes, list] = {}
        rows = []
        for p in payloads:
            digest = hashlib.sha256(p.content).digest()
            blob = blobs.get(digest)
            if blob is None:
                blobs[digest] = [digest, len(p.content), p.content, p.ts]
            elif p.ts > blob[3]:
                blob[3] = p.ts
            rows.append((
                p.ts, sensor_id, p.src_ip, p.src_port, p.dst_ip, p.dst_port, p.tcp_flags, p.tcp_seq, p.tcp_ack,
                len(p.content), digest, pcap_file,
            ))
        self._db.insert("payload_blobs", list(blobs.values()), column_names=BLOB_COLUMNS, column_type_names=BLOB_COLUMN_TYPES)
        self._db.insert("payloads", rows, column_names=COLUMNS, column_type_names=COLUMN_TYPES)
        return len(rows)

    def count(self, sensor_id: str, pcap_file: str) -> int:
        return self._db.query(
            "SELECT count() FROM payloads WHERE sensor_id = {s:String} AND pcap_file = {f:String}",
            parameters={"s": sensor_id, "f": pcap_file},
        ).first_row[0]

    def remove_partial_rows(self, sensor_id: str, pcap_file: str) -> None:
        """Rows of an attempt that stopped half-way, so the retry does not duplicate them"""
        n = self.count(sensor_id, pcap_file)
        if n:
            logger.warning(f"{sensor_id}/{pcap_file}: removing {n} payload rows of an unfinished earlier attempt")
            self._db.command(
                "ALTER TABLE payloads DELETE WHERE sensor_id = {s:String} AND pcap_file = {f:String}",
                parameters={"s": sensor_id, "f": pcap_file},
                settings={"mutations_sync": 1},
            )

    def show(self, sha256_hex: str) -> tuple[int, bytes] | None:
        """(length, content) of a stored content, or None"""
        rows = self._db.query(
            "SELECT length, content FROM payload_blobs WHERE sha256 = unhex({s:String}) LIMIT 1",
            parameters={"s": sha256_hex},
            query_formats={"String": "bytes"},
        ).result_rows
        return (rows[0][0], rows[0][1]) if rows else None
