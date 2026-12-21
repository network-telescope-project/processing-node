"""Checks of the activity groups:

    python -m evaluation groups --from DAY --to DAY [--set NAME=VALUE ...] [--repeats 20] [--drop 0.2] --out DIR
        clustering quality checks (the daily groups of each day with the frozen settings);
        writes summary.md and CSV tables to DIR.
        --repeats 0 leaves out the groups stability check.
"""
from __future__ import annotations

import argparse
import csv
import json
import math
import sys
import time
from collections import Counter
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

from dotenv import load_dotenv

load_dotenv(dotenv_path=Path(__file__).parents[1] / ".env")

from src.db import get_client
from src.enricher.ti.groups import params as P
from src.enricher.ti.groups.data import WindowQueries
from src.enricher.ti.groups.runner import daily_as_of
from evaluation import checks
from evaluation.known import header_features, known_sources
from evaluation.pipeline import run, top_ports

import numpy as np

PURITY_MIN = 0.8
ALPHA = 0.01
JACCARD_STABLE = 0.75
MAJORITY = 0.5

_t0 = time.monotonic()


def log(text: str) -> None:
    print(f"[{time.monotonic() - _t0:7.1f} s] {text}", file=sys.stderr, flush=True)


def _day(text: str) -> date:
    try:
        return date.fromisoformat(text)
    except ValueError:
        raise argparse.ArgumentTypeError(f"not a day (YYYY-MM-DD): {text}")


def check_day(db, day: date, overrides: dict, repeats: int, drop: float) -> dict:
    as_of = daily_as_of(day)
    start = as_of - timedelta(hours=P.WINDOW_HOURS)
    data = WindowQueries(db).collect(start, as_of)
    base = run(data)
    log(f"{day}: {len(data.sources)} sources, {len(base.groups)} groups")
    out: dict = {"day": day, "sources": len(data.sources), "groups": len(base.groups),
                 "statuses": Counter(m.status for m in base.members.values())}
    assignment = base.assignment()
    link_of = {ip: base.members[ip].link for ip in assignment}
    tops = top_ports(data.activity)

    # 1. purity
    truth, out["known_counts"] = known_sources(db, day, data.sources)
    rows = [dict(view="groups", link="all", **checks.purity(assignment, truth)),
            dict(view="same top port", link="all", **checks.purity({ip: tops.get(ip, -1) for ip in assignment}, truth))]
    for link in ("strong", "medium", "weak"):
        part = {ip: g for ip, g in assignment.items() if link_of[ip] == link}
        rows.append(dict(view="groups", link=link, **checks.purity(part, truth)))
    out["purity"] = rows
    out["spread"] = checks.spread(assignment, truth)

    # 2. agreement in what the groups did not use
    rng = np.random.default_rng([P.SEED, day.toordinal()])
    groups = {g.run_group: g.members for g in base.groups}
    link_by_group = {g.run_group: g.link for g in base.groups}
    out["agreement"] = {}
    entered = set(base.pv.cluster) | set(base.bv.cluster)          # sources with a payload or a behavior vector
    for name, feature in header_features(db, start, as_of).items():
        rows = checks.agreement(groups, feature, tops, rng, eligible=entered)
        for r in rows:
            r["link"] = link_by_group[r["group"]]
        out["agreement"][name] = rows
        log(f"{day}: check 2 {name}: {sum(r['tested'] for r in rows)} groups tested")

    # 3. stability
    out["resampled"] = {}
    out["shifts"] = []
    if repeats:
        scores = checks.resampled(data, base, repeats, drop, seed=[P.SEED, day.toordinal(), 3], log=log)
        out["resampled"] = {g: s for g, s in scores.items() if s}
        base_sets = base.sets()
        for name, value in checks.shifts(overrides):
            with P.overridden({name: value}):
                shifted = run(data)
            j = checks.best_jaccard(base_sets, shifted.sets())
            left_out = checks.cannot_exist(base, name, value)
            out["shifts"].append({"setting": name, "value": value, "groups": len(shifted.groups), "jaccard_all": j,
                                  "jaccard": {g: v for g, v in j.items() if g not in left_out},
                                  "left_out": len(left_out & j.keys())})
            log(f"{day}: shift {name}={value}: {len(shifted.groups)} groups")
    out["link_by_group"] = link_by_group
    out["size_by_group"] = {g: len(m) for g, m in groups.items()}

    # measurements for tuning
    out["links"] = checks.links(base)
    out["payload_groups"] = checks.payload_groups(base)
    out["without_vector"] = checks.without_vector(data, base)
    out["without_vector_total"] = base.pv.without_vector
    out["payload_sources"] = base.pv.sources
    return out


def _f(x) -> str:
    if isinstance(x, bool):
        return "yes" if x else "no"
    if isinstance(x, float):
        return "–" if math.isnan(x) else f"{x:.3f}"
    return str(x)


def _table(rows: list[dict], columns: list[str]) -> list[str]:
    lines = ["| " + " | ".join(columns) + " |", "|" + "---|" * len(columns)]
    lines += ["| " + " | ".join(_f(r.get(c, "")) for c in columns) + " |" for r in rows]
    return lines + [""]


def _csv(path: Path, rows: list[dict]) -> None:
    if not rows:
        return
    columns = list(dict.fromkeys(c for r in rows for c in r))
    with path.open("w", newline="") as f:
        w = csv.DictWriter(f, columns)
        w.writeheader()
        w.writerows({c: (f"{v:.6g}" if isinstance(v, float) else v) for c, v in r.items()} for r in rows)


def _share(part: int, whole: int) -> str:
    return f"{part} of {whole} ({part / whole:.0%})" if whole else "0 of 0"


def write(results: list[dict], skipped: list[str], overrides: dict, repeats: int, drop: float, out: Path) -> dict:
    out.mkdir(parents=True, exist_ok=True)
    purity_rows, spread_rows, agree_rows, stab_rows, shift_rows, link_rows, pg_rows, wv_rows = ([] for _ in range(8))
    for r in results:
        d = str(r["day"])
        purity_rows += [dict(day=d, **x) for x in r["purity"]]
        spread_rows += [dict(day=d, **x) for x in r["spread"]]
        for name, rows in r["agreement"].items():
            agree_rows += [dict(day=d, feature=name, **x) for x in rows]
        for g, s in r["resampled"].items():
            stab_rows.append(dict(day=d, group=g, link=r["link_by_group"][g], size=r["size_by_group"][g],
                                  repeats=len(s), mean_jaccard=float(np.mean(s)),
                                  min_jaccard=float(np.min(s)), result=checks.stability_class(float(np.mean(s)))))
        for s in r["shifts"]:
            vals = list(s["jaccard"].values())
            every = list(s["jaccard_all"].values())
            shift_rows.append(dict(day=d, setting=s["setting"], value=s["value"], groups_after=s["groups"],
                                   groups=len(vals), stable=sum(v >= JACCARD_STABLE for v in vals),
                                   mean_jaccard=float(np.mean(vals)) if vals else math.nan,
                                   left_out=s["left_out"], groups_all=len(every),
                                   stable_all=sum(v >= JACCARD_STABLE for v in every)))
        link_rows += [dict(day=d, **x) for x in r["links"]]
        pg_rows += [dict(day=d, **x) for x in r["payload_groups"]]
        reasons, protocols = r["without_vector"]
        wv_rows += [dict(day=d, **x) for x in protocols]
        r["_reasons"] = reasons
    for name, rows in (("purity", purity_rows), ("purity_spread", spread_rows), ("agreement", agree_rows),
                       ("stability", stab_rows), ("stability_shifts", shift_rows), ("links", link_rows),
                       ("payload_groups", pg_rows), ("without_vector", wv_rows)):
        _csv(out / f"{name}.csv", rows)

    # verdicts over all days together
    ours = [x for x in purity_rows if x["view"] == "groups" and x["link"] == "all"]
    base = [x for x in purity_rows if x["view"] == "same top port"]
    known, base_known = sum(x["known"] for x in ours), sum(x["known"] for x in base)
    p_ours = sum(x["majority"] for x in ours) / known if known else math.nan
    p_base = sum(x["majority"] for x in base) / base_known if base_known else math.nan
    summary = {"purity": p_ours, "purity_baseline": p_base, "purity_known": known,
               "check1": bool(known) and p_ours >= PURITY_MIN and p_ours > p_base}
    lines = ["# Activity groups: checks 1-3 (CLUSTERING.md ch. 12.2)", "",
             f"- params version {P.PARAMS_VERSION}, " + (f"variant {P.variant(overrides)}: `{json.dumps(overrides, sort_keys=True)}`"
                                                        if overrides else "the frozen settings"),
             f"- days: {', '.join(str(r['day']) for r in results) or 'none'}"
             + (f"; skipped (not complete): {', '.join(skipped)}" if skipped else ""),
             f"- check 2: random groups per group = max(1000, 200 x tested groups of the day), each member replaced by a "
             f"source with its top port that entered the clustering (or is in a group); Holm per day and feature",
             f"- check 3: {repeats} repeats leaving out {drop:.0%} of the sources; one run per shifted setting, a raised "
             f"minimum cluster size leaves out the smaller groups of its view (they cannot exist; stability_shifts.csv "
             f"keeps the counts over all groups)"
             if repeats else "- check 3: left out (--repeats 0)",
             f"- computed {datetime.now(timezone.utc):%Y-%m-%d %H:%M} UTC", "",
             "## Verdicts (criteria fixed 11. 12., before the first result)", "",
             "| check | criterion | result | met |", "|---|---|---|---|",
             f"| 1 purity | >= {PURITY_MIN} among known members and above the same-top-port baseline | "
             f"{_f(p_ours)} vs {_f(p_base)} ({known} known members) | {_f(summary['check1'])} |"]
    for name in ("header", "asn"):
        tested = [x for x in agree_rows if x["feature"] == name and x["tested"]]
        hits = sum(x["p_holm"] < ALPHA for x in tested)
        met = bool(tested) and hits > MAJORITY * len(tested)
        summary[f"check2_{name}"] = met
        lines.append(f"| 2 agreement: {name} | p < {ALPHA} after Holm in > 50 % of groups | {_share(hits, len(tested))} "
                     f"| {_f(met)} |")
    if repeats:
        stable = sum(x["mean_jaccard"] >= JACCARD_STABLE for x in stab_rows)
        met = bool(stab_rows) and stable > MAJORITY * len(stab_rows)
        summary["check3"] = met
        lines.append(f"| 3 stability (resampling) | mean Jaccard >= {JACCARD_STABLE} in > 50 % of groups | "
                     f"{_share(stable, len(stab_rows))} | {_f(met)} |")
        by_shift: dict = {}
        for x in shift_rows:
            k = (x["setting"], x["value"])
            by_shift.setdefault(k, [0, 0, 0])
            by_shift[k][0] += x["stable"]
            by_shift[k][1] += x["groups"]
            by_shift[k][2] += x["left_out"]
        for (name, value), (s, n, e) in by_shift.items():
            lines.append(f"| 3 stability: {name}={value} | Jaccard >= {JACCARD_STABLE} in > 50 % of groups | "
                         f"{_share(s, n)}{f' ({e} smaller groups left out)' if e else ''} "
                         f"| {_f(bool(n) and s > MAJORITY * n)} |")
    lines += ["", "A criterion not met is a result, not a failure; the limits are not changed afterwards.", ""]

    for r in results:
        d = str(r["day"])
        st = r["statuses"]
        lines += [f"## {d}", "",
                  f"{r['sources']} sources, {r['groups']} groups; grouped {st['grouped']}, remainder {st['remainder']}, "
                  f"noise {st['noise']}, too little data {st['too_little_data']}", "",
                  "### Link strength (sources per origin of their group)", ""]
        lines += _table([x for x in link_rows if x["day"] == d], ["origin", "link", "groups", "sources"])
        pg = [x for x in pg_rows if x["day"] == d]
        weak = [x for x in pg if x["link"] == "weak"]
        lines += [f"Payload groups: {len(pg)}, weak {len(weak)}; of the weak ones "
                  f"{sum(x['medium_if_counted_over_vectors'] for x in weak)} would be medium if the agreement share "
                  f"were counted over the members with a behaviour vector only (payload_groups.csv). Members with a "
                  f"behaviour vector: {sum(x['with_behaviour_vector'] for x in pg)} of {sum(x['size'] for x in pg)}.", "",
                  "### Sources with payload but without a payload vector", "",
                  f"{r['without_vector_total']} of {r['payload_sources']} sources with payload "
                  f"(+ {r['_reasons'].get('no family (truncated TLS only)', 0)} with truncated TLS only)", ""]
        lines += _table([{"reason": k, "sources": v} for k, v in r["_reasons"].most_common()], ["reason", "sources"])
        lines += _table([x for x in wv_rows if x["day"] == d][:15],
                        ["protocol", "sources_with_payload", "without_vector", "share"])
        lines += ["### Check 1: purity", "",
                  "known sources: " + ", ".join(f"{k} {v}" for k, v in r["known_counts"].items()), ""]
        lines += _table([x for x in purity_rows if x["day"] == d],
                        ["view", "link", "members", "known", "unknown_share", "groups_with_known", "purity",
                         "groups_2plus_known", "purity_2plus"])
        lines += _table([x for x in spread_rows if x["day"] == d][:30],
                        ["label", "sources", "grouped", "groups", "largest_group"])
        lines += ["### Check 2: agreement in what the groups did not use", ""]
        rows = []
        for name in ("header", "asn"):
            tested = [x for x in agree_rows if x["day"] == d and x["feature"] == name and x["tested"]]
            diffs = [x["difference"] for x in tested]
            rows.append({"feature": name, "groups_tested": len(tested),
                         "significant": sum(x["p_holm"] < ALPHA for x in tested),
                         "median_observed": float(np.median([x["observed"] for x in tested])) if tested else math.nan,
                         "median_random": float(np.median([x["null_mean"] for x in tested])) if tested else math.nan,
                         "median_difference": float(np.median(diffs)) if diffs else math.nan,
                         "rounds": tested[0]["rounds"] if tested else 0})
        lines += _table(rows, ["feature", "groups_tested", "significant", "median_observed", "median_random",
                               "median_difference", "rounds"])
        if repeats:
            s = [x for x in stab_rows if x["day"] == d]
            c = Counter(x["result"] for x in s)
            lines += ["### Check 3: stability", "",
                      f"resampling: {c['stable']} stable (>= 0.75), {c['hint']} a hint (0.6-0.75), "
                      f"{c['unstable']} unstable (< 0.6) of {len(s)} groups", ""]
            lines += _table([x for x in shift_rows if x["day"] == d],
                            ["setting", "value", "groups_after", "groups", "stable", "mean_jaccard", "left_out"])
    (out / "summary.md").write_text("\n".join(lines) + "\n")
    return summary


def evaluate(db, days: list[date], overrides: dict, out: Path, repeats: int = 20, drop: float = 0.2,
             ready=None) -> dict:
    results, skipped = [], []
    with P.overridden(overrides):
        for day in days:
            if ready is not None:
                as_of = daily_as_of(day)
                check = ready(as_of - timedelta(hours=P.WINDOW_HOURS), as_of)
                if not check.ok:
                    log(f"{day}: SKIPPED, not complete: {'; '.join(check.waiting)}")
                    skipped.append(str(day))
                    continue
            results.append(check_day(db, day, overrides, repeats, drop))
        summary = write(results, skipped, overrides, repeats, drop, out)
    log(f"written to {out}")
    return summary


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m evaluation",
                                     description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)
    g = sub.add_parser("groups", help="checks 1-3 of the activity groups")
    g.add_argument("--from", dest="first", type=_day, required=True)
    g.add_argument("--to", dest="last", type=_day)
    g.add_argument("--set", action="append", metavar="NAME=VALUE")
    g.add_argument("--repeats", type=int, default=20)
    g.add_argument("--drop", type=float, default=0.2)
    g.add_argument("--out", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        overrides = P.parse(args.set or [])
    except ValueError as e:
        print(f"error: {e}", file=sys.stderr)
        return 1
    last = args.last or args.first
    if last < args.first:
        print("error: --to is before --from", file=sys.stderr)
        return 1
    days = [args.first + timedelta(days=i) for i in range((last - args.first).days + 1)]
    from src.enricher.ti.labels.generator import LabelGenerator
    db = get_client()
    summary = evaluate(db, days, overrides, args.out, args.repeats, args.drop, ready=LabelGenerator(db).ready)
    print(json.dumps(summary, default=str))
    return 0


if __name__ == "__main__":
    sys.exit(main())
