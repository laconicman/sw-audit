#!/usr/bin/env python3
"""Citation lint: every GOST citation in tracked text files must match
norms/gost-r-iec-60880-2010.tsv, and every steps/*.sh must carry one.

Citation grammar (one line):
    ГОСТ Р МЭК 60880-2010, <section> «<heading>»[, п. <clause>[, <clause>…]]

The checker file itself is excluded from the repository scan: its
negative self-tests contain deliberately invalid citations.
"""

import os
import re
import subprocess
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
NORM_TSV = os.path.join(ROOT, "norms", "gost-r-iec-60880-2010.tsv")
SELF = os.path.abspath(__file__)

CITATION_RE = re.compile(
    r"ГОСТ Р МЭК 60880-2010,\s*(\d+(?:\.\d+)*)\s*«([^»]+)»"
    r"(?:,\s*п\.\s*(\d+(?:\.\d+)*(?:\s*,\s*\d+(?:\.\d+)*)*))?"
)


def load_table(path=NORM_TSV):
    """number -> heading ('' for untitled clauses)."""
    table = {}
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            line = line.rstrip("\n")
            if not line or line.startswith("#"):
                continue
            num, _, heading = line.partition("\t")
            table[num] = heading
    return table


def find_violations(text, table):
    """Violations for every citation in text."""
    violations = []
    for m in CITATION_RE.finditer(text):
        section, heading, clauses = m.group(1), m.group(2), m.group(3)
        want = table.get(section)
        if want is None:
            violations.append(f"unknown section {section}")
        elif want != heading:
            violations.append(
                f"section {section}: heading «{heading}» != table «{want}»")
        if clauses:
            for cl in re.split(r"\s*,\s*", clauses.strip()):
                if cl not in table:
                    violations.append(
                        f"clause {cl} (section {section}) not in table")
                if not cl.startswith(section + "."):
                    violations.append(
                        f"clause {cl} does not start with {section}.")
        # ", п." right after the match means a clause list was started
        # but not consumed - it is malformed (", п. abc", bare "п.", or
        # a repeated "п." inside the list)
        if re.match(r"\s*,\s*п\.", text[m.end():]):
            violations.append("malformed clause list")
    return violations


def tracked_files(root):
    """Tracked text files: git ls-files when root is a repo toplevel,
    else a walk of the tree minus .git."""
    try:
        top = subprocess.run(
            ["git", "-C", root, "rev-parse", "--show-toplevel"],
            capture_output=True, text=True, timeout=15)
        if top.returncode == 0 \
                and os.path.realpath(top.stdout.strip()) \
                == os.path.realpath(root):
            out = subprocess.run(
                ["git", "-C", root, "ls-files"],
                capture_output=True, text=True, timeout=15)
            if out.returncode == 0:
                return [os.path.join(root, p)
                        for p in out.stdout.splitlines() if p.strip()]
    except Exception:
        pass
    files = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d != ".git"]
        for fn in filenames:
            files.append(os.path.join(dirpath, fn))
    return files


def is_text(path):
    try:
        with open(path, "rb") as fh:
            data = fh.read()
    except OSError:
        return None
    if b"\x00" in data:
        return None
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return None


class CheckerTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.table = load_table()

    def test_table_loads(self):
        self.assertGreater(len(self.table), 400)
        self.assertEqual(self.table["5.6"], "Управление конфигурацией")
        self.assertEqual(self.table["14.3.2"],
                         "Аттестация инструментальных программ")
        self.assertEqual(self.table["14.3.3"],
                         "Управление конфигурацией инструментальной программы")

    def test_valid_citations(self):
        text = (
            "ГОСТ Р МЭК 60880-2010, 5.6 «Управление конфигурацией», "
            "п. 5.6.4, 5.6.5\n"
            "ГОСТ Р МЭК 60880-2010, 14.3.3 «Управление конфигурацией "
            "инструментальной программы», п. 14.3.3.1\n"
            "ГОСТ Р МЭК 60880-2010, 15 «Аттестация ранее разработанного "
            "программного обеспечения», п. 15.3.3.2\n"
        )
        self.assertEqual(find_violations(text, self.table), [])

    def test_wrong_heading_flagged(self):
        text = ("ГОСТ Р МЭК 60880-2010, 5.6 «Wrong heading», "
                "п. 5.6.4\n")
        self.assertTrue(find_violations(text, self.table))

    def test_unknown_clause_flagged(self):
        text = ("ГОСТ Р МЭК 60880-2010, 5.6 «Управление конфигурацией», "
                "п. 5.6.999\n")
        self.assertTrue(any("not in table" in v
                            for v in find_violations(text, self.table)))

    def test_clause_outside_section_flagged(self):
        text = ("ГОСТ Р МЭК 60880-2010, 5.6 «Управление конфигурацией», "
                "п. 14.3.3.1\n")
        self.assertTrue(any("does not start" in v
                            for v in find_violations(text, self.table)))

    def test_unknown_section_flagged(self):
        text = ("ГОСТ Р МЭК 60880-2010, 99.9 «Whatever», п. 99.9.1\n")
        self.assertTrue(any("unknown section" in v
                            for v in find_violations(text, self.table)))

    def test_malformed_clause_list_flagged(self):
        for tail in ("п. abc", "п.", "п. 5.6.4, п. 5.6.5"):
            text = ("ГОСТ Р МЭК 60880-2010, 5.6 «Управление конфигурацией», "
                    + tail + "\n")
            self.assertTrue(
                any("malformed clause list" in v
                    for v in find_violations(text, self.table)),
                tail)


class RepoScanTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.table = load_table()
        cls.violations = []
        cls.steps_missing = []
        for path in tracked_files(ROOT):
            if os.path.realpath(path) == SELF:
                continue  # the checker file holds synthetic citations
            text = is_text(path)
            if text is None:
                continue
            for v in find_violations(text, cls.table):
                cls.violations.append(f"{path}: {v}")
        steps_dir = os.path.join(ROOT, "steps")
        required = [os.path.join(steps_dir, fn)
                    for fn in sorted(os.listdir(steps_dir))
                    if fn.endswith(".sh")]
        required.append(os.path.join(ROOT, "lib", "reference.sh"))
        for path in required:
            text = is_text(path) or ""
            if not CITATION_RE.search(text):
                cls.steps_missing.append(path)

    def test_no_citation_violations(self):
        self.assertEqual(self.violations, [])

    def test_every_step_has_a_citation(self):
        self.assertEqual(self.steps_missing, [])


if __name__ == "__main__":
    unittest.main()
