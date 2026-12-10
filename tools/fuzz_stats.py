#!/usr/bin/env python3
"""Metrics of one AFL++ run from its fuzzer_stats and plot_data.

Usage: fuzz_stats.py <fuzzer_stats> <plot_data>

Prints one 'name<TAB>integer' line per metric on stdout. Every
required fuzzer_stats key must be present with a parseable value - a
missing key or a malformed value is an error naming the key (exit 2),
never a default. Optional keys (written only by some AFL++ versions)
omit their metric when absent; a present but malformed value is still
an error. plot_data is comma-separated with a header row; the
optional 'crashing_execs' metric is the total_crashes column of its
last row and is absent when the header has no such column.

Field semantics of the installed AFL++ (4.33c): last_find,
last_update and start_time are epoch seconds; run_time and
time_wo_finds are seconds. time_wo_finds is documented as the LONGEST
time without a new path, not the time since the last one - that is
why 'seconds_without_new_path' is computed as last_update - last_find
instead of being read from a field. AFL++ 4.09c (Ubuntu 24.04) writes
no total_tmout key and its plot_data has no total_crashes column, so
'timeouts' and 'crashing_execs' are absent there.
"""

import sys

# fuzzer_stats keys the metrics need; a missing one is an error
REQUIRED = (
    "start_time", "last_update", "run_time", "last_find",
    "time_wo_finds", "execs_done", "execs_per_sec", "corpus_count",
    "corpus_found", "stability", "saved_crashes", "saved_hangs",
    "edges_found", "total_edges",
)

# keys only some AFL++ versions write; absent -> the metric is absent
OPTIONAL = ("total_tmout",)


def _fail(msg):
    print(f"fuzz_stats.py: {msg}", file=sys.stderr)
    return 2


def _num(stats, key, kind=float):
    """-> the numeric value of a required key; exit-2 error naming the
    key when absent or unparseable."""
    if key not in stats:
        raise KeyError(key)
    raw = stats[key]
    # some fields carry a unit suffix: 'stability : 92.53%'
    if isinstance(raw, str) and raw.endswith("%"):
        raw = raw[:-1]
    try:
        return kind(raw)
    except (TypeError, ValueError):
        raise ValueError(f"{key}: {raw!r} is not a number")


def _read_stats(path):
    """-> {key: value-string} of a fuzzer_stats file."""
    stats = {}
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                line = line.strip()
                if not line or ":" not in line:
                    continue
                key, _, value = line.partition(":")
                stats[key.strip()] = value.strip()
    except OSError as exc:
        raise ValueError(f"cannot read {path}: {exc}")
    return stats


def _read_plot(path):
    """-> the field names and the last non-empty row of plot_data."""
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            lines = [ln.strip() for ln in fh if ln.strip()]
    except OSError as exc:
        raise ValueError(f"cannot read {path}: {exc}")
    if not lines:
        raise ValueError(f"{path}: empty plot_data")
    header = [c.strip() for c in lines[0].split(",")]
    row = lines[-1].split(",")
    return header, row


def metrics(stats_path, plot_path):
    """-> [(name, int)] of the run's metrics; raises KeyError/ValueError
    naming the offending key."""
    stats = _read_stats(stats_path)
    vals = {}
    for key in REQUIRED:
        try:
            vals[key] = _num(stats, key)
        except KeyError:
            raise KeyError(f"{stats_path}: missing key {key}")
        except ValueError as exc:
            raise ValueError(f"{stats_path}: {exc}")
    for key in OPTIONAL:
        if key not in stats:
            continue
        try:
            vals[key] = _num(stats, key)
        except ValueError as exc:
            raise ValueError(f"{stats_path}: {exc}")
    run_time = int(vals["run_time"])
    last_find = int(vals["last_find"])
    last_update = int(vals["last_update"])
    corpus_count = int(vals["corpus_count"])
    corpus_found = int(vals["corpus_found"])
    out = [
        ("run_seconds", run_time),
        ("seconds_without_new_path",
         last_update - last_find if last_find > 0 else run_time),
        ("longest_seconds_without_new_path",
         int(vals["time_wo_finds"])),
        ("execs", int(vals["execs_done"])),
        ("execs_per_second", int(vals["execs_per_sec"])),
        ("corpus_seed", corpus_count - corpus_found),
        ("corpus_final", corpus_count),
        ("edges_found", int(vals["edges_found"])),
        ("edges_total", int(vals["total_edges"])),
        ("stability_bp", int(round(vals["stability"] * 100))),
        ("saved_crashes", int(vals["saved_crashes"])),
        ("saved_hangs", int(vals["saved_hangs"])),
    ]
    if "total_tmout" in vals:
        out.append(("timeouts", int(vals["total_tmout"])))
    header, row = _read_plot(plot_path)
    if "total_crashes" in header:
        idx = header.index("total_crashes")
        try:
            crashing = int(row[idx])
        except (IndexError, ValueError):
            raise ValueError(
                f"{plot_path}: total_crashes: "
                f"{row[idx] if idx < len(row) else ''!r} "
                "is not a number")
        out.append(("crashing_execs", crashing))
    return out


def main(argv):
    if len(argv) != 2:
        return _fail("usage: fuzz_stats.py <fuzzer_stats> <plot_data>")
    try:
        rows = metrics(argv[0], argv[1])
    except KeyError as exc:
        return _fail(str(exc))
    except ValueError as exc:
        return _fail(str(exc))
    for name, value in rows:
        sys.stdout.write(f"{name}\t{value}\n")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
