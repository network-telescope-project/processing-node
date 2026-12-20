"""Activity groups (computed by the nt-ti service):

    python -m src.enricher.ti.groups run [--from DAY] [--to DAY] [--set NAME=VALUE ...]
        trial runs for tuning: the groups of whole days (default: yesterday, UTC), optionally with changed settings
        (names from params.py, e.g. --set FAMILY_MAX_DISTANCE=0.3); kind 'trial', no lasting ids, no inheritance
    python -m src.enricher.ti.groups replay --from DAY[THH]
        computes the chain again from that hour (UTC) up to now, with the day's labels at each midnight; the service
        waits meanwhile. An hour older than GROUPS_HOURLY_KEEP_DAYS - 14 days is refused: then replay the whole chain.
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
from src.enricher.ti.groups import chain, params as P
from src.enricher.ti.groups.inherit import group_name
from src.enricher.ti.groups.runner import Run, cluster, daily_as_of, write
from src.enricher.ti.labels.generator import LabelGenerator


def _day(text: str) -> date:
    try:
        return date.fromisoformat(text)
    except ValueError:
        raise argparse.ArgumentTypeError(f"not a day (YYYY-MM-DD): {text}")


def _hour(text: str) -> datetime:
    try:
        t = datetime.strptime(text, "%Y-%m-%dT%H") if "T" in text else datetime.strptime(text, "%Y-%m-%d")
    except ValueError:
        raise argparse.ArgumentTypeError(f"not a day or an hour (YYYY-MM-DD or YYYY-MM-DDTHH, UTC): {text}")
    return t.replace(tzinfo=timezone.utc)


def _summary(run: Run) -> str:
    s = run.stats
    return (f"{s['sources']} sources, {s['groups']} groups (strong {s['strong']}, medium {s['medium']}, "
            f"weak {s['weak']}), remainder {s['remainder']}, noise {s['noise']}, "
            f"too little data {s['too_little_data']}; "
            f"payload {s['payload_vectors']}/{s['payload_sources']} sources in {s['payload_clusters']} clusters, "
            f"behaviour {s['behaviour_sources']} in {s['behaviour_clusters']}; templates {s['templates']} "
            f"(+{s['templates_skipped']} over the limit) in {s['families']} families, weight 0: "
            f"{s['families_rare']} rare, {s['families_common']} common ({run.duration_s:.1f} s)")


def _run(db, args) -> int:
    try:
        overrides = P.parse(args.set or [])
    except ValueError as e:
        print(f"error: {e}", file=sys.stderr)
        return 1
    yesterday = datetime.now(timezone.utc).date() - timedelta(days=1)
    first = args.first or args.last or yesterday
    last = args.last or args.first or yesterday
    if last < first:
        print("error: --to is before --from", file=sys.stderr)
        return 1
    completeness = LabelGenerator(db)
    skipped = failed = 0
    variant = P.variant(overrides)
    print(f"params version {P.PARAMS_VERSION}, {(last - first).days + 1} days, trial"
          + (f" variant {variant}: {overrides}" if overrides else " with the frozen settings"), flush=True)
    day = first
    while day <= last:
        as_of = daily_as_of(day)
        check = completeness.ready(as_of - timedelta(hours=P.WINDOW_HOURS), as_of)
        for note in check.notes:
            print(f"{day}: note: {note}", flush=True)
        if not check.ok:
            skipped += 1
            print(f"{day}: SKIPPED, not complete: {'; '.join(check.waiting)}", flush=True)
            day += timedelta(days=1)
            continue
        try:
            run = cluster(db, as_of, kind="trial", overrides=overrides, silent=check.silent)
        except Exception as e:
            logging.exception(f"{day}: the run failed")
            run = Run("trial", as_of, P.WINDOW_HOURS, variant, error=f"{type(e).__name__}: {e}"[:1000])
            failed += 1
        write(db, run)
        for note in run.notes:
            print(f"{day}: note: {note}", flush=True)
        if not run.error:
            print(f"{day}: {_summary(run)}", flush=True)
        day += timedelta(days=1)
    if skipped:
        print(f"{skipped} days skipped", flush=True)
    return 1 if failed else 0


def _replay(db, args) -> int:
    start = chain.floor_hour(args.start)
    now = datetime.now(timezone.utc)
    print(f"waiting for the lock {chain.LOCK_FILE} (the service finishes its run first) ...", flush=True)
    handle = chain.lock(wait=True)
    try:
        first = chain.first_run(db)
        oldest = now - timedelta(days=chain.keep_days() - P.LOOKBACK_DAYS)
        if first is not None and first < start < oldest:
            print(f"error: {start:%Y-%m-%d %H}:00 is older than {chain.keep_days() - P.LOOKBACK_DAYS} days: the runs "
                  f"of the {P.LOOKBACK_DAYS} days before it are deleted, the tracking would differ. Replay the whole "
                  f"chain: --from {first:%Y-%m-%dT%H}", file=sys.stderr)
            return 1
        chain.delete_from(db, start)
        print(f"params version {P.PARAMS_VERSION}: chain runs from {start:%Y-%m-%d %H}:00 UTC deleted, computing",
              flush=True)
        labels = LabelGenerator(db)
        as_of, failed = start, 0
        while True:
            ready = chain.readiness(labels, as_of)
            if not ready.ok:
                print(f"{as_of:%Y-%m-%d %H:%M}: not complete yet ({'; '.join(ready.waiting)}): the service goes on "
                      f"from here", flush=True)
                break
            run, inherited = chain.step(db, labels, as_of, ready.silent)
            if run.error:
                failed += 1
                print(f"{run.kind} {as_of:%Y-%m-%d %H:%M}: FAILED: {run.error}", flush=True)
            else:
                states = {}
                for st in run.states:
                    states[st.state] = states.get(st.state, 0) + 1
                print(f"{run.kind} {as_of:%Y-%m-%d %H:%M}: {_summary(run)}; states {states}, highest id "
                      f"{group_name(run.max_group_id)}" + (f"; inherited {dict(inherited)}" if inherited else ""),
                      flush=True)
            as_of += chain.HOUR
        return 1 if failed else 0
    finally:
        handle.close()


def main() -> int:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    parser = argparse.ArgumentParser(prog="python -m src.enricher.ti.groups", description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)
    r = sub.add_parser("run", help="trial runs of whole days (tuning)")
    r.add_argument("--from", dest="first", type=_day, help="first day (UTC), YYYY-MM-DD")
    r.add_argument("--to", dest="last", type=_day, help="last day (UTC), YYYY-MM-DD")
    r.add_argument("--set", action="append", metavar="NAME=VALUE", help="change a setting of params.py (repeatable)")
    p = sub.add_parser("replay", help="compute the chain again from an hour")
    p.add_argument("--from", dest="start", type=_hour, required=True, help="YYYY-MM-DD or YYYY-MM-DDTHH (UTC)")
    args = parser.parse_args()
    db = get_client()
    ensure_schema(db)
    return _run(db, args) if args.command == "run" else _replay(db, args)


if __name__ == "__main__":
    sys.exit(main())
