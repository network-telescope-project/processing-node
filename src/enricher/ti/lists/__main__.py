"""The Threat Intelligence lists:

    python -m src.enricher.ti.lists status                         the lists in use captured addresses on them
    python -m src.enricher.ti.lists fetch                          download every list now and check captured addresses
    python -m src.enricher.ti.lists import-history DIR [--dry-run] one-off: replay saved list snapshots
"""
from __future__ import annotations

import argparse
import logging
import sys
from datetime import datetime, timezone
from pathlib import Path

from dotenv import load_dotenv

load_dotenv(dotenv_path=Path(__file__).parents[4] / ".env")

from src.db import ensure_schema, get_client
from src.health import alerts
from src.enricher.ti.lists.history import HistoryError, HistoryImport
from src.enricher.ti.lists.updater import TI_DIR, TiBusy, TiUpdater, sync_catalog

MAX_LISTED = 20


def _status(db, updater: TiUpdater, args) -> int:
    now = datetime.now(timezone.utc)
    print(f"{'list':<18} {'version (UTC)':<17} {'age':>6} {'entries':>8} {'ours now':>9} {'intervals':>10} {'listed before':>14}")
    for source_id, at, entries, intervals, open_now, before in updater.status():
        version = f"{at:%Y-%m-%d %H:%M}" if at else "none"
        age = f"{(now - at).total_seconds() / 3600:.0f} h" if at else "-"
        print(f"{source_id:<18} {version:<17} {age:>6} {entries:>8} {open_now:>9} {intervals:>10} {before:>14}")
    return 0


def _fetch(db, updater: TiUpdater, args) -> int:
    sync_catalog(db)
    try:
        result = updater.run(force=True)
    except TiBusy as e:
        print(f"error: {e}, try again in a minute", file=sys.stderr)
        return 1
    for file, what in result.items():
        print(f"{file}: {what}")
    return 0 if result and all(w == "downloaded" for w in result.values()) else 1


def _import_history(db, updater: TiUpdater, args) -> int:
    sync_catalog(db)
    try:
        result = HistoryImport(db, updater).run(Path(args.dir), args.dry_run)
    except (HistoryError, TiBusy) as e:
        print(f"error: {e}", file=sys.stderr)
        return 1
    for note in result.skipped[:MAX_LISTED]:
        print(f"note: {note}")
    if result.problems:
        print(f"\nNOT IMPORTED, nothing was written: {len(result.problems)} problems")
        for p in result.problems[:MAX_LISTED]:
            print(f"    {p}")
        return 1

    print(f"\nour source addresses (telescope.packets): {result.our_ips}")
    for file, snaps in result.files.items():
        print(f"{file}: {len(snaps)} versions, {snaps[0].at:%Y-%m-%d %H:%M} to {snaps[-1].at:%Y-%m-%d %H:%M} UTC")
    print(f"\n{'list':<18} {'intervals':>10} {'listed now':>11} {'listed before':>14} {'listed after we saw them':>25}")
    for sid, (intervals, open_now, before, after) in result.summary.items():
        print(f"{sid:<18} {intervals:>10} {open_now:>11} {before:>14} {after:>25}")
    if args.dry_run:
        print("\ndry run: nothing was written")
    else:
        print(f"\nDONE: written to telescope.ti_listings; the newest snapshots are the versions in use in {TI_DIR}")
    return 0


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="python -m src.enricher.ti.lists", description=__doc__.split("\n\n")[0])
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("status", help="the lists in use and our addresses on them").set_defaults(fn=_status)
    sub.add_parser("fetch", help="download every list now and check our addresses").set_defaults(fn=_fetch)
    h = sub.add_parser("import-history", help="one-off: replay saved list snapshots")
    h.add_argument("dir", help="directory with YYYY-MM-DD/<list>.txt.zst snapshots, SHA256SUMS in each day")
    h.add_argument("--dry-run", action="store_true", help="only show what would be written")
    h.set_defaults(fn=_import_history)

    args = p.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    db = get_client()
    ensure_schema(db)
    try:
        return args.fn(db, TiUpdater(db), args)
    finally:
        alerts.flush()


if __name__ == "__main__":
    sys.exit(main())
