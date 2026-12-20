"""Activity groups:

    python -m src.enricher.ti.groups run [--from DAY] [--to DAY]    the daily groups of the days (default: yesterday, UTC)
"""
from __future__ import annotations

import argparse
import logging
import sys
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

from dotenv import load_dotenv

load_dotenv(dotenv_path=Path(__file__).parents[4] / ".env")

from src.db import ensure_schema, get_client
from src.enricher.ti.labels.generator import LabelGenerator
from src.enricher.ti.groups.params import PARAMS_VERSION
from src.enricher.ti.groups.runner import Run, cluster, daily_as_of, write


def _day(text: str) -> date:
    try:
        return date.fromisoformat(text)
    except ValueError:
        raise argparse.ArgumentTypeError(f"not a day (YYYY-MM-DD): {text}")


def _run(db, args) -> int:
    yesterday = datetime.now(timezone.utc).date() - timedelta(days=1)
    first = args.first or args.last or yesterday
    last = args.last or args.first or yesterday
    if last < first:
        print("error: --to is before --from", file=sys.stderr)
        return 1
    completeness = LabelGenerator(db)
    skipped = failed = 0
    print(f"params version {PARAMS_VERSION}, {(last - first).days + 1} days", flush=True)
    day = first
    while day <= last:
        check = completeness.completeness(day)
        for note in check.notes:
            print(f"{day}: note: {note}", flush=True)
        if not check.ok:
            skipped += 1
            print(f"{day}: SKIPPED, not complete: {'; '.join(check.waiting)}", flush=True)
            day += timedelta(days=1)
            continue
        as_of = daily_as_of(day)
        try:
            run = cluster(db, as_of)
        except Exception as e:
            logging.exception(f"{day}: the run failed")
            run = Run("daily", as_of, 24, error=f"{type(e).__name__}: {e}"[:1000])
            failed += 1
        write(db, run)
        for note in run.notes:
            print(f"{day}: note: {note}", flush=True)
        s = run.stats
        if not run.error:
            print(f"{day}: {s['sources']} sources, {s['groups']} groups (strong {s['strong']}, medium {s['medium']}, "
                  f"weak {s['weak']}), remainder {s['remainder']}, noise {s['noise']}, "
                  f"too little data {s['too_little_data']}; "
                  f"payload {s['payload_vectors']}/{s['payload_sources']} sources in {s['payload_clusters']} clusters, "
                  f"behaviour {s['behaviour_sources']} in {s['behaviour_clusters']}; templates {s['templates']} "
                  f"(+{s['templates_skipped']} over the limit) in {s['families']} families, weight 0: "
                  f"{s['families_rare']} rare, {s['families_common']} common ({run.duration_s:.1f} s)", flush=True)
        day += timedelta(days=1)
    if skipped:
        print(f"{skipped} days skipped", flush=True)
    return 1 if failed else 0


def main() -> int:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    parser = argparse.ArgumentParser(prog="python -m src.enricher.ti.groups", description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)
    r = sub.add_parser("run", help="compute the daily groups of the days")
    r.add_argument("--from", dest="first", type=_day, help="first day (UTC), YYYY-MM-DD")
    r.add_argument("--to", dest="last", type=_day, help="last day (UTC), YYYY-MM-DD")
    args = parser.parse_args()
    db = get_client()
    ensure_schema(db)
    return _run(db, args)


if __name__ == "__main__":
    sys.exit(main())
