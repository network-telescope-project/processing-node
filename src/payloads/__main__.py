"""The packets' payloads (telescope.payload_blobs, telescope.payloads):

    python -m src.payloads show SHA256              one stored content as a hex dump
    python -m src.payloads backfill [--dry-run]     import the payloads of files ingested before payloads were stored,
                                                    from the PCAP archive

A payload is attack traffic: `show` prints a hex dump, never the raw bytes (a terminal would act on control characters
hidden in them). Do not save it to a file or open it in a browser or editor.
"""
from __future__ import annotations

import argparse
import logging
import re
import sys
from pathlib import Path
from typing import Iterator

from dotenv import load_dotenv

load_dotenv(dotenv_path=Path(__file__).parent.parent.parent / ".env")

from src.db import get_client
from src.payloads.backfill import TMP_DIR, Backfill, BackfillError, Report, distinct_contents, table_sizes
from src.payloads.store import PayloadStore
from src.registry.sensor_registry import SensorRegistry

SHA256_HEX = re.compile(r"^[0-9a-fA-F]{64}$")
MAX_LISTED = 20


def hexdump(data: bytes) -> Iterator[str]:
    for offset in range(0, len(data), 16):
        row = data[offset : offset + 16]
        hex_part = " ".join(f"{b:02x}" for b in row[:8]) + "  " + " ".join(f"{b:02x}" for b in row[8:])
        text = "".join(chr(b) if 0x20 <= b < 0x7F else "." for b in row)
        yield f"{offset:08x}  {hex_part:<48}  |{text}|"


def _show(db, args) -> int:
    if not SHA256_HEX.match(args.sha256):
        print("error: expected the 64 hex digits of a SHA-256", file=sys.stderr)
        return 1
    found = PayloadStore(db).show(args.sha256.lower())
    if found is None:
        print(f"No stored content with SHA-256 {args.sha256.lower()}", file=sys.stderr)
        return 1
    length, content = found
    print(f"sha256 {args.sha256.lower()}, {length} bytes")
    for line in hexdump(content):
        print(line)
    return 0


def _listed(problems: dict[str, str]) -> None:
    for key, why in list(problems.items())[:MAX_LISTED]:
        print(f"    {key}: {why}")
    if len(problems) > MAX_LISTED:
        print(f"    ... and {len(problems) - MAX_LISTED} more")


def _expired(report: Report) -> None:
    if report.expired:
        print(f"deleted by the archive retention, cannot be imported: {len(report.expired)} files "
              f"(they ended before the oldest archived file, {report.archive_oldest:%Y-%m-%d %H:%M} UTC)")


def _summary(db) -> None:
    print(f"distinct contents stored: {distinct_contents(db)}")
    for table, rows, size in table_sizes(db):
        print(f"{table}: {rows} rows, {size} on disk")


def _backfill(db, args) -> int:
    try:
        backfill = Backfill(db, PayloadStore(db), SensorRegistry(db), tmp_dir=Path(args.tmp_dir))
        report: Report = backfill.plan() if args.dry_run else backfill.run()
    except BackfillError as e:
        print(f"error: {e}", file=sys.stderr)
        return 1

    print(f"\ningested files within the payload retention: {report.files}, complete before this run: {report.complete}")
    if args.dry_run:
        print(f"to import: {len(report.todo)} files, {report.missing} packets with payload")
        _expired(report)
        if report.problems:
            print(f"cannot be imported: {len(report.problems)} files")
            _listed(report.problems)
        _summary(db)
        return 0

    print(f"imported now: {report.filled} files, {report.rows} payloads")
    _expired(report)
    if report.problems:
        print(f"problems: {len(report.problems)} files")
        _listed(report.problems)
    _summary(db)
    if report.left:
        print(f"\nNOT DONE: {len(report.left)} files still have fewer payload rows than packets with payload")
        _listed({f.key: f"{f.stored} of {f.expected}" for f in report.left})
        return 1
    print("\nDONE: every ingested file still in the archive has all its payloads (0 mismatches)")
    return 0


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="python -m src.payloads", description=__doc__.split("\n\n")[0])
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("show", help="one stored content as a hex dump")
    s.add_argument("sha256")
    s.set_defaults(fn=_show)

    b = sub.add_parser("backfill", help="import the payloads of files ingested before payloads were stored, from the archive")
    b.add_argument("--dry-run", action="store_true", help="only count what is missing")
    b.add_argument("--tmp-dir", default=str(TMP_DIR), help=f"where a file is unpacked while it is read (default {TMP_DIR}, in memory)")
    b.set_defaults(fn=_backfill)

    args = p.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    return args.fn(get_client(), args)


if __name__ == "__main__":
    sys.exit(main())
