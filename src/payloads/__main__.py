"""The packets' payloads (telescope.payload_blobs, telescope.payloads):

    python -m src.payloads show SHA256              one stored content as a hex dump
    python -m src.payloads backfill [--dry-run]     import the payloads of files ingested before payloads were stored,
                                                    from the PCAP archive
    python -m src.payloads messages [--from DAY] [--to DAY] [--dry-run]
                                                    build the messages of the ingested files again (after a backfill,
                                                    or files older than 2 days without them)
    python -m src.payloads templates [--from DAY --to DAY | --days N] [--frequent N] [--sample N] [--protocol P]
                                                    templates to check by hand: N with at least 10
                                                    sources and N more at random

A payload is attack traffic: `show` prints a hex dump, never the raw bytes (a terminal would act on control characters
hidden in them). Do not save a payload to a file or open it in a browser or editor.
"""
from __future__ import annotations

import argparse
import logging
import random
import re
import sys
from datetime import date
from pathlib import Path
from typing import Iterator

from dotenv import load_dotenv

load_dotenv(dotenv_path=Path(__file__).parent.parent.parent / ".env")

from src.db import get_client
from src.payloads.backfill import TMP_DIR, Backfill, BackfillError, Report, distinct_contents, table_sizes
from src.payloads.features import EXTRACTOR_VERSION, printable
from src.payloads.messages import Busy, MessageBuilder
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


def _day(text: str) -> date:
    try:
        return date.fromisoformat(text)
    except ValueError:
        raise argparse.ArgumentTypeError(f"expected a day as YYYY-MM-DD, not {text!r}")


def _messages(db, args) -> int:
    builder = MessageBuilder(db, SensorRegistry(db))
    files, built = builder.chosen(args.first, args.last)
    done = sum(1 for f in files if f.key in built)
    span = f"{files[0].ts_min:%Y-%m-%d} to {files[-1].ts_min:%Y-%m-%d}" if files else "none"
    print(f"ingested files chosen: {len(files)} ({span}), built before: {done}, never built: {len(files) - done}")
    if args.dry_run or not files:
        return 0

    def progress(i, f, r):
        if i % 50 == 0 or i == len(files):
            print(f"  {i}/{len(files)} files, last {f.sensor_id}/{f.name}: {r.messages} messages")

    try:
        total = builder.rebuild(files, progress)
    except Busy:
        print("error: the service is building messages right now, try again in a few minutes", file=sys.stderr)
        return 1
    share = f" ({100 * total.truncated / total.messages:.1f} %)" if total.messages else ""
    print(f"DONE: {len(files)} files, {total.messages} messages, {total.truncated} truncated{share}")
    return 0


def _templates(db, args) -> int:
    if (args.first is None) != (args.last is None):
        print("error: give both --from and --to, or neither", file=sys.stderr)
        return 1
    if args.first is not None and args.first > args.last:
        print("error: --from is after --to", file=sys.stderr)
        return 1
    if args.first is not None:
        where = ("m.ts >= toDateTime({first:Date}, 'UTC') AND m.ts < toDateTime({last:Date}, 'UTC') + INTERVAL 1 DAY")
        span = f"of {args.first} to {args.last} (UTC)"
    else:
        where = "m.ts >= now() - INTERVAL {d:UInt32} DAY"
        span = f"of the last {args.days} days"
    if args.protocol:
        where += " AND f.protocol = {p:String}"
    rows = db.query(
        "SELECT toString(f.template_id) AS tid, any(f.protocol), uniqExact(m.src_ip) AS sources, count() AS messages, any(f.preview) "
        "FROM payload_messages AS m INNER JOIN (SELECT sha256, template_id, protocol, preview FROM payload_features FINAL "
        "WHERE extractor_version = {v:UInt16}) AS f ON m.sha256 = f.sha256 "
        f"WHERE {where} GROUP BY tid ORDER BY tid",
        parameters={"v": EXTRACTOR_VERSION, "p": args.protocol or "",
                    **({"first": args.first, "last": args.last} if args.first is not None else {"d": args.days})},
    ).result_rows
    if not rows:
        print(f"No templates {span}")
        return 0
    rnd = random.Random(args.seed)
    frequent = [r for r in rows if r[2] >= args.min_sources]
    chosen = rnd.sample(frequent, min(args.frequent, len(frequent)))
    picked = {r[0] for r in chosen}
    rest = [r for r in rows if r[0] not in picked]
    sample = sorted(chosen, key=lambda r: -r[2]) + sorted(rnd.sample(rest, min(args.sample, len(rest))), key=lambda r: -r[2])
    texts = dict(db.query(
        "SELECT toString(template_id) AS tid, any(template) FROM payload_templates WHERE extractor_version = {v:UInt16} "
        "AND tid IN {ids:Array(String)} GROUP BY tid",
        parameters={"v": EXTRACTOR_VERSION, "ids": [r[0] for r in sample]},
    ).result_rows)
    print(f"{len(rows)} templates {span} (extractor version {EXTRACTOR_VERSION}, seed {args.seed}): "
          f"{len(chosen)} of the {len(frequent)} with at least {args.min_sources} sources, then {len(sample) - len(chosen)} "
          f"of the other {len(rest)} at random; most sources first in each part\n")
    for i, (tid, protocol, sources, messages, preview) in enumerate(sample, 1):
        if i == len(chosen) + 1:
            print("--- random from the rest ---\n")
        print(f"[{i}] {printable(tid)}  {printable(protocol)}  sources {sources}  messages {messages}")
        for line in texts.get(tid, "").split("\n"):
            print(f"      {printable(line)}")
        print(f"    example: {printable(preview)}\n")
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

    m = sub.add_parser("messages", help="build the messages of the ingested files again")
    m.add_argument("--from", dest="first", type=_day, help="first day (UTC) of the files, YYYY-MM-DD")
    m.add_argument("--to", dest="last", type=_day, help="last day (UTC) of the files, YYYY-MM-DD")
    m.add_argument("--dry-run", action="store_true", help="only count the files")
    m.set_defaults(fn=_messages)

    t = sub.add_parser("templates", help="a random sample of templates to check by hand (defanged)")
    t.add_argument("--frequent", type=int, default=30, help="how many templates with at least --min-sources sources (default 30)")
    t.add_argument("--min-sources", type=int, default=10, help="sources of a frequent template (default 10)")
    t.add_argument("--sample", type=int, default=20, help="how many more templates at random from the rest (default 20)")
    t.add_argument("--days", type=int, default=7, help="templates of messages from the last N days (default 7)")
    t.add_argument("--from", dest="first", type=_day, help="first day (UTC) of the messages, YYYY-MM-DD (instead of --days)")
    t.add_argument("--to", dest="last", type=_day, help="last day (UTC) of the messages, YYYY-MM-DD")
    t.add_argument("--protocol", help="only this protocol (http, tls, ssh, rdp, smb, rtsp, http2, other)")
    t.add_argument("--seed", type=int, default=1, help="the random sample's seed (default 1)")
    t.set_defaults(fn=_templates)

    args = p.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    return args.fn(get_client(), args)


if __name__ == "__main__":
    sys.exit(main())
