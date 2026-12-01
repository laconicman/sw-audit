#!/usr/bin/env python3
"""Print "file:line" for every zero-count line in a gcovr JSON report.

usage: cov_unexecuted.py <gcovr.json>
exit 0 on success (possibly with no output), 1 when the report cannot
be read or parsed, 2 on bad usage.
"""

import json
import sys


def main():
    if len(sys.argv) != 2:
        print("usage: cov_unexecuted.py <gcovr.json>", file=sys.stderr)
        return 2
    try:
        with open(sys.argv[1], encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, ValueError) as exc:
        print("cannot read %s: %s" % (sys.argv[1], exc), file=sys.stderr)
        return 1
    for entry in data.get("files") or []:
        name = entry.get("file") or "?"
        for ln in entry.get("lines") or []:
            if ln.get("count", 0) == 0:
                print("%s:%s" % (name, ln.get("line_number", 0)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
