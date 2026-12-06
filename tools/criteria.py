#!/usr/bin/env python3
"""Coverage acceptance criteria for sw-audit.

Usage: criteria.py --out DIR --policy FILE

Reads the verifier policy's [criteria.coverage] table through
policy_config.load and the coverage metrics of
<out>/records/cov.json, evaluates every set criterion against the
report totals and writes <out>/logs/criteria-summary.txt.

ГОСТ Р МЭК 60880-2010, 8.2.1 «План верификации», п. 8.2.1.6
(paraphrase: the tests must give an extensive check of the software;
among the criteria the plan includes, test coverage criteria are the
most important)

A criterion is met exactly when covered*100 >= target*total, computed
on Decimal arithmetic taken from the policy value - never a float
comparison. The displayed percent is covered*10000//total truncated
to two decimals, so 99.999 % never prints as 100.00. A metric counts
as measured only from a cov record whose verdict is OK or FAIL; a
metric without a measurement (absent cov record, any other verdict,
no metrics, or a missing pair) and no criterion is reported as such;
with a criterion it cannot be evaluated and the verdict is ERROR. A
cov verdict of FAIL still has metrics: they are evaluated - the cov
step's own verdict already says the tests failed.

Prints "<VERDICT>\t<detail>" then "<metric>\t<int>" lines - metrics
only on OK and FAIL - and exits 0 when a verdict was reached, 2 on
bad arguments or an unreadable policy.
"""

import argparse
import json
import os
import sys
from decimal import Decimal

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import policy_config  # noqa: E402


def _cov_metrics(path):
    """-> the metrics object of <out>/records/cov.json, or None when
    the record is absent, unreadable, carries no metrics, or its
    verdict is not OK or FAIL - an ERROR record's totals are not a
    measurement."""
    try:
        with open(path, encoding="utf-8") as fh:
            rec = json.load(fh)
    except (OSError, ValueError):
        return None
    if not isinstance(rec, dict):
        return None
    if rec.get("verdict") not in ("OK", "FAIL"):
        return None
    metrics = rec.get("metrics")
    return metrics if isinstance(metrics, dict) else None


def _pair(metrics, key):
    """-> (covered, total) of the cov record's metrics for key, or
    None when the pair is absent or not two non-negative integers."""
    if metrics is None:
        return None
    covered = metrics.get(key + "_covered")
    total = metrics.get(key + "_total")
    if type(covered) is not int or type(total) is not int \
            or covered < 0 or total < 0:
        return None
    return covered, total


def _percent(covered, total):
    """'C/T (P.PP %)' with the percent truncated to two decimals by
    integer arithmetic."""
    p = covered * 10000 // total
    return f"{covered}/{total} ({p // 100}.{p % 100:02d} %)"


def _met(covered, total, target):
    """covered/total*100 >= target, exact: Decimal from the policy
    value's string form, no float comparison."""
    return Decimal(covered) * 100 >= Decimal(str(target)) * total


def evaluate(policy, metrics):
    """-> (summary lines without the header, verdict, detail,
    metrics dict or None). summary lines are the per-criterion lines
    plus the closing counts line."""
    criteria = policy["criteria"]["coverage"]
    lines = []
    cannot = []
    set_n = met_n = unmet_n = 0
    for key in policy_config.COVERAGE_KEYS:
        target = criteria[key]
        pair = _pair(metrics, key)
        label = f"coverage {key}"
        if target is not None:
            set_n += 1
        if pair is None:
            if target is None:
                lines.append(f"{label}: no measurement, no criterion")
            else:
                lines.append(
                    f"{label}: no measurement, criterion >= "
                    f"{policy_config._num(target)} %: cannot evaluate")
                cannot.append(label)
        else:
            covered, total = pair
            if total == 0:
                if target is None:
                    lines.append(f"{label}: 0/0: measurement, no criterion")
                else:
                    lines.append(
                        f"{label}: 0/0, criterion >= "
                        f"{policy_config._num(target)} %: cannot evaluate")
                    cannot.append(label)
            elif target is None:
                lines.append(
                    f"{label}: {_percent(covered, total)}: "
                    "measurement, no criterion")
            elif _met(covered, total, target):
                met_n += 1
                lines.append(
                    f"{label}: {_percent(covered, total)}, criterion >= "
                    f"{policy_config._num(target)} %: met")
            else:
                unmet_n += 1
                lines.append(
                    f"{label}: {_percent(covered, total)}, criterion >= "
                    f"{policy_config._num(target)} %: not met")
    lines.append(f"criteria set: {set_n}, met: {met_n}, "
                 f"not met: {unmet_n}")
    if cannot:
        return lines, "ERROR", "cannot evaluate: " + ", ".join(cannot), None
    if unmet_n:
        return (lines, "FAIL",
                f"criteria not met: {unmet_n} of {set_n}",
                {"criteria_set": set_n, "criteria_met": met_n,
                 "criteria_unmet": unmet_n})
    if set_n == 0:
        return (lines, "OK", "no criterion set",
                {"criteria_set": 0, "criteria_met": 0,
                 "criteria_unmet": 0})
    return (lines, "OK", f"criteria met: {met_n} of {set_n}",
            {"criteria_set": set_n, "criteria_met": met_n,
             "criteria_unmet": unmet_n})


def main(argv):
    ap = argparse.ArgumentParser(
        prog="criteria.py",
        description="Coverage acceptance criteria of the verifier "
                    "policy against the cov step's totals")
    ap.add_argument("--out", required=True,
                    help="run output directory (records/cov.json, "
                         "logs/criteria-summary.txt)")
    ap.add_argument("--policy", required=True,
                    help="policy.toml file (may be absent)")
    args = ap.parse_args(argv)

    try:
        policy = policy_config.load(args.policy)
    except policy_config.ConfigError as exc:
        print(exc, file=sys.stderr)
        return 2

    metrics = _cov_metrics(os.path.join(args.out, "records", "cov.json"))
    lines, verdict, detail, metric_lines = evaluate(policy, metrics)

    logdir = os.path.join(args.out, "logs")
    try:
        os.makedirs(logdir, exist_ok=True)
        with open(os.path.join(logdir, "criteria-summary.txt"),
                  "w", encoding="utf-8") as fh:
            fh.write("criteria summary\n" + "\n".join(lines) + "\n")
    except OSError as exc:
        print(f"criteria.py: cannot write summary: {exc}",
              file=sys.stderr)
        return 2

    sys.stdout.write(f"{verdict}\t{detail}\n")
    if metric_lines:
        for name in ("criteria_set", "criteria_met", "criteria_unmet"):
            sys.stdout.write(f"{name}\t{metric_lines[name]}\n")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
