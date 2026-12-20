import logging
import os
from pathlib import Path

import clickhouse_connect

logger = logging.getLogger(__name__)

_client = None

INIT_DB_DIR = Path(__file__).parent.parent / "docker" / "clickhouse" / "init-db"
LATER_SCHEMA_FILES = ["0004_responder.sql", "0005_payloads.sql", "0006_ti.sql", "0007_labels.sql",
                      "0008_groups.sql"]   # after deployment


def get_client():
    global _client
    if _client is None:
        _client = clickhouse_connect.get_client(
            host=os.environ.get("CLICKHOUSE_HOST", "localhost"),
            port=int(os.environ.get("CLICKHOUSE_HTTP_PORT", "8123")),
            username=os.environ.get("CLICKHOUSE_USER", "telescope"),
            password=os.environ.get("CLICKHOUSE_PASSWORD", ""),
            database=os.environ.get("CLICKHOUSE_DB", "telescope"),
        )
    return _client


def statements(sql: str) -> list[str]:
    lines = [line.split("--", 1)[0] for line in sql.splitlines()]
    return [s.strip() for s in "\n".join(lines).split(";") if s.strip()]


def ensure_schema(client) -> None:
    for name in LATER_SCHEMA_FILES:
        for statement in statements((INIT_DB_DIR / name).read_text()):
            client.command(statement)
        logger.info(f"Schema {name} is in place")
