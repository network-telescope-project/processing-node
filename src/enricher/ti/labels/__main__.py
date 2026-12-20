"""Evidence and labels of the sources:

    python -m src.enricher.ti.labels evidence [--from DAY] [--to DAY]   compute the days (default: yesterday, UTC)

A day is computed only when its data is complete. Recomputing a day replaces its rows; when the day already has its
daily activity groups (nt-ti), the members inherit from them again.
"""
from __future__ import annotations

import argparse
import logging
import sys
import time
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

from dotenv import load_dotenv

load_dotenv(dotenv_path=Path(__file__).parents[4] / ".env")

from src.db import ensure_schema, get_client
from src.enricher.ti.groups import inherit
from src.enricher.ti.labels.generator import LabelGenerator
from src.enricher.ti.labels.rules import LABELS, RULESET_VERSION


def _day(text: str) -> date:
    try:
        return date.fromisoformat(text)
    except ValueError:
        raise argparse.ArgumentTypeError(f"not a day (YYYY-MM-DD): {text}")


def _evidence(db, args) -> int:
    yesterday = datetime.now(timezone.utc).date() - timedelta(days=1)
    first = args.first or args.last or yesterday
    last = args.last or args.first or yesterday
    if last < first:
        print("error: --to is before --from", file=sys.stderr)
        return 1
    generator = LabelGenerator(db)
    skipped = 0
    print(f"ruleset version {RULESET_VERSION}, {(last - first).days + 1} days", flush=True)
    day = first
    while day <= last:
        check = generator.completeness(day)
        for note in check.notes:
            print(f"{day}: note: {note}", flush=True)
        if not check.ok:
            skipped += 1
            print(f"{day}: SKIPPED, not complete: {'; '.join(check.waiting)}", flush=True)
        else:
            started = time.monotonic()
            result = generator.compute(day)
            groups = inherit.from_db(db, day)
            inherited = generator.inherit(result, groups) if groups else None
            generator.write(result)
            counts = result.label_counts()
            labels = ", ".join(f"{label} {counts[label]}" for label in LABELS if counts[label]) or "-"
            print(f"{day}: {result.sources} sources, {len(result.evidence)} evidence rows, labels: {labels}"
                  + (f", from the day's groups: {dict(inherited)}" if groups else "")
                  + f" ({time.monotonic() - started:.1f} s)", flush=True)
        day += timedelta(days=1)
    if skipped:
        print(f"{skipped} days skipped", flush=True)
    return 1 if skipped else 0


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="python -m src.enricher.ti.labels", description=__doc__.split("\n\n")[0])
    sub = p.add_subparsers(dest="cmd", required=True)
    e = sub.add_parser("evidence", help="compute the evidence and labels of the days")
    e.add_argument("--from", dest="first", type=_day, help="first day (UTC), YYYY-MM-DD")
    e.add_argument("--to", dest="last", type=_day, help="last day (UTC), YYYY-MM-DD")
    e.set_defaults(fn=_evidence)

    args = p.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    db = get_client()
    ensure_schema(db)
    return args.fn(db, args)


if __name__ == "__main__":
    sys.exit(main())
