from __future__ import annotations

import logging
import os
import signal
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

from dotenv import load_dotenv

load_dotenv(dotenv_path=Path(__file__).parents[3] / ".env")

from src.db import ensure_schema, get_client
from src.enricher.ti.groups import chain
from src.enricher.ti.groups.inherit import group_name
from src.enricher.ti.labels.generator import COMPLETE_AFTER, LabelGenerator
from src.enricher.ti.labels.rules import RULESET_VERSION
from src.health import alerts

logger = logging.getLogger("nt-ti")

GROUPS_ENABLED = os.environ.get("GROUPS_ENABLED", "true").strip().lower() not in ("0", "false", "no", "off")
POLL_SECONDS = 300
SLOW_RUN_SECONDS = 15 * 60
BEHIND = timedelta(hours=3)


class Service:
    def __init__(self, db, groups_enabled: bool = GROUPS_ENABLED):
        self.db = db
        self.groups_enabled = groups_enabled
        self.labels = LabelGenerator(db)
        self.stopping = False
        self.checked_ingest = datetime.now(timezone.utc)
        self.behind_alerted = False

    def round(self, now: datetime | None = None) -> int:
        """Computes what is ready; returns the number of runs (or label days) done"""
        try:
            handle = chain.lock(wait=False)
        except chain.Busy as e:
            logger.info(f"skipped: {e} (a replay is running)")
            return 0
        try:
            done = self._groups(now) if self.groups_enabled else self._labels(now)
            self._late_data()
            return done
        finally:
            handle.close()

    def _groups(self, now: datetime | None) -> int:
        last = chain.last_run(self.db)
        as_of = last + chain.HOUR if last else chain.start_hour(now or datetime.now(timezone.utc))
        done = 0
        current = now or datetime.now(timezone.utc)
        while not self.stopping:
            current = now or datetime.now(timezone.utc)
            ready = chain.readiness(self.labels, as_of, now=current)
            if not ready.ok:
                logger.info(f"{as_of:%Y-%m-%d %H:%M}: waiting: {'; '.join(ready.waiting)}")
                break
            if current - as_of > BEHIND + COMPLETE_AFTER and not self.behind_alerted:
                alerts.send(f"nt-ti is behind: computing {as_of:%Y-%m-%d %H:%M} UTC at {current:%Y-%m-%d %H:%M} UTC "
                            f"(catching up after a stop, or a run takes longer than an hour)")
                self.behind_alerted = True
            run, inherited = chain.step(self.db, self.labels, as_of, ready.silent)
            done += 1
            self._report(run, inherited)
            as_of += chain.HOUR
        if self.behind_alerted and current - as_of <= BEHIND + COMPLETE_AFTER:
            self.behind_alerted = False
        return done

    def _report(self, run, inherited) -> None:
        s = run.stats
        if run.error:
            alerts.send(f"nt-ti: the run {run.as_of:%Y-%m-%d %H:%M} UTC failed: {run.error}", logging.ERROR)
            return
        new = sum(1 for st in run.states if st.state == "candidate" and st.runs_in_row == 1)
        ended = sum(1 for st in run.states if st.state == "ended")
        logger.info(f"{run.kind} {run.as_of:%Y-%m-%d %H:%M}: {s['sources']} sources, {s['groups']} groups "
                    f"(strong {s['strong']}, medium {s['medium']}, weak {s['weak']}), {new} new, {ended} ended, "
                    f"highest id {group_name(run.max_group_id)}"
                    + (f", inherited {dict(inherited)}" if inherited else "") + f" ({run.duration_s:.0f} s)")
        for note in run.notes:
            logger.info(f"{run.as_of:%Y-%m-%d %H:%M}: note: {note}")
        if run.duration_s > SLOW_RUN_SECONDS:
            # TODO in this case: store template distances (MAX_TEMPLATES)
            alerts.send(f"nt-ti: the run {run.as_of:%Y-%m-%d %H:%M} UTC took {run.duration_s / 60:.0f} min (it must fit in an hour).")

    def _labels(self, now: datetime | None) -> int:
        """Without groups: the labels of every complete day after the newest computed one"""
        current = now or datetime.now(timezone.utc)
        newest = self.db.query("SELECT max(as_of_day), count() FROM indicators WHERE ruleset_version = {v:UInt16}",
                               parameters={"v": RULESET_VERSION}).first_row
        day = newest[0] + timedelta(days=1) if newest[1] else (current - COMPLETE_AFTER).date() - timedelta(days=1)
        done = 0
        while not self.stopping and self.labels.completeness(day, now=now).ok:
            result = self.labels.compute(day)
            self.labels.write(result)
            logger.info(f"labels {day}: {result.sources} sources, {dict(result.label_counts())}")
            done += 1
            day += timedelta(days=1)
        return done

    def _late_data(self) -> None:
        checked, self.checked_ingest = self.checked_ingest, datetime.now(timezone.utc)
        done = chain.computed(self.db, labels_only=not self.groups_enabled)
        late = chain.late_files(self.db, checked, done)
        if not late:
            return
        last = max(end for end, _ in done)
        first = late[0][3]
        files = ", ".join(f"{k} {f} ({s}, from {t:%Y-%m-%d %H:%M})" for k, s, f, t in late[:5])
        if self.groups_enabled:
            advice = chain.replay_advice(self.db, first, datetime.now(timezone.utc))
        else:
            advice = f"python -m src.enricher.ti.labels evidence --from {first:%Y-%m-%d} (and the 6 days after it)"
        alerts.send(f"nt-ti: {len(late)} files arrived with data older than the results already computed "
                    f"(up to {last:%Y-%m-%d %H:%M} UTC): {files}. They are not in those results. To include them, "
                    f"run as the service user: {advice}")

    def run_forever(self) -> None:
        while not self.stopping:
            try:
                self.round()
            except Exception as e:
                logger.exception("a round failed")
                alerts.send(f"nt-ti: a round failed: {type(e).__name__}: {e}"[:1000], logging.ERROR)
            for _ in range(POLL_SECONDS):
                if self.stopping:
                    break
                time.sleep(1)


def main() -> int:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    db = get_client()
    ensure_schema(db)
    service = Service(db)
    if service.groups_enabled:
        days = chain.keep_days()
        chain.apply_retention(db, days)
        logger.info(f"groups on: hourly results kept {days} days, chain from "
                    f"{chain.last_run(db) or 'the newest complete hour'}")
    else:
        logger.info("GROUPS_ENABLED is off: only the daily labels")

    def _stop(sig, _frame):
        logger.info(f"signal {sig}: stopping after the current run")
        service.stopping = True

    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)
    service.run_forever()
    alerts.flush()
    return 0


if __name__ == "__main__":
    sys.exit(main())
