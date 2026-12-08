"""record/compare command tests: references of finished runs."""

import os
import subprocess
import tempfile
import unittest

from helpers import (
    FIXTURE_TREE, FIXTURE_VAV, REFERENCE_FILES, ROOT,
    STATUS_STEP_NAMES, EngineTestCase, bash_major, make_run_out,
    snapshot, write_file)


@unittest.skipUnless(bash_major() >= 4, "sw-audit needs bash >= 4")
class ReferenceTest(EngineTestCase):
    """sw-audit record saves a finished run's deterministic summaries;
    sw-audit compare diffs a run against a recorded reference."""

    def record(self, out, ref):
        return self.run_engine("record", "--out", out, "--ref", ref)

    def compare(self, out, ref):
        return self.run_engine("compare", "--out", out, "--ref", ref)

    def make_pair(self, td):
        """A fabricated finished run and the path of a reference that
        does not exist yet."""
        out = make_run_out(td)
        return out, os.path.join(td, "ref")

    def test_record_then_compare_same_run(self):
        with tempfile.TemporaryDirectory() as td:
            out, ref = self.make_pair(td)
            before = snapshot(out)
            r = self.record(out, ref)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertIn(ref, r.stdout)
            r = self.compare(out, ref)
            self.assertEqual(r.returncode, 0, r.stderr + r.stdout)
            self.assertIn(f"{len(REFERENCE_FILES)} of "
                          f"{len(REFERENCE_FILES)} identical", r.stdout)
            self.assertEqual(snapshot(out), before)
            got = sorted(
                os.path.relpath(os.path.join(d, f), ref)
                for d, _, fs in os.walk(ref) for f in fs)
            self.assertEqual(got, sorted(["basis.txt"] + REFERENCE_FILES))

    def test_compare_reports_differing_summary(self):
        with tempfile.TemporaryDirectory() as td:
            out, ref = self.make_pair(td)
            self.assertEqual(self.record(out, ref).returncode, 0)
            write_file(os.path.join(out, "logs", "tidy-summary.txt"),
                       "tidy summary\n1 diagnostics\n")
            r = self.compare(out, ref)
            self.assertEqual(r.returncode, 1, r.stderr + r.stdout)
            self.assertIn("DIFFERS   logs/tidy-summary.txt", r.stdout)
            self.assertIn("-0 diagnostics", r.stdout)
            self.assertIn("+1 diagnostics", r.stdout)
            self.assertIn(f"{len(REFERENCE_FILES) - 1} of "
                          f"{len(REFERENCE_FILES)} identical", r.stdout)
            self.assertNotIn(td, r.stdout)
            self.assertNotIn(td, r.stderr)

    def test_tool_version_change_is_not_comparable(self):
        with tempfile.TemporaryDirectory() as td:
            out, ref = self.make_pair(td)
            self.assertEqual(self.record(out, ref).returncode, 0)
            vf = os.path.join(out, "logs", "versions.txt")
            with open(vf, encoding="utf-8") as fh:
                write_file(vf, fh.read().replace("Cppcheck 2.19.0",
                                                  "Cppcheck 2.20.0"))
            r = self.compare(out, ref)
            self.assertEqual(r.returncode, 2, r.stdout)
            self.assertIn("not comparable", r.stderr)
            self.assertIn("Cppcheck 2.20.0", r.stderr)

    def test_excluded_basis_parts_do_not_matter(self):
        """date, uname, the tool path column, JOBS, the run id and the
        provenance run id are outside the basis."""
        with tempfile.TemporaryDirectory() as td:
            out, ref = self.make_pair(td)
            self.assertEqual(self.record(out, ref).returncode, 0)
            vf = os.path.join(out, "logs", "versions.txt")
            with open(vf, encoding="utf-8") as fh:
                lines = fh.read().splitlines(keepends=True)
            lines[0] = "2026-02-02T02:02:02Z\n"  # date
            lines[1] = "Linux 7.0.0-44-generic x86_64\n"  # uname
            lines[4] = lines[4].replace("/usr/bin/gcc",
                                        "/opt/gcc-15/bin/gcc")
            lines = [l.replace("  JOBS=4\n", "  JOBS=99\n")
                     for l in lines]
            write_file(vf, "".join(lines))
            write_file(os.path.join(out, "run-id"),
                       "another-run-id\n")
            write_file(os.path.join(out, "provenance.txt"),
                       "run id another-run-id\nengine git %s\n"
                       % ("d" * 40))
            r = self.compare(out, ref)
            self.assertEqual(r.returncode, 0, r.stderr + r.stdout)

    def test_accepted_block_is_not_a_tool_line(self):
        """The tab-separated entries of the 'accepted findings:'
        block are basis content, not tool lines: ref_basis must not
        pick them up as name/version pairs."""
        with tempfile.TemporaryDirectory() as td:
            out, ref = self.make_pair(td)
            vf = os.path.join(out, "logs", "versions.txt")
            with open(vf, encoding="utf-8") as fh:
                text = fh.read()
            fp = "a" * 32
            text = text.replace(
                "accepted findings:\n  no accepted list\n",
                "accepted findings:\n  %s\tcppcheck\tzerodiv\t"
                "defects/defects.c\tdefect\treason-sha256:0123456789ab\n"
                % fp)
            write_file(vf, text)
            self.assertEqual(self.record(out, ref).returncode, 0)
            with open(os.path.join(ref, "basis.txt"),
                      encoding="utf-8") as fh:
                basis = fh.read()
            tools, _, rest = basis.partition("project description:")
            self.assertNotIn(fp, tools)
            self.assertIn(fp, rest)

    def test_basis_change_is_not_comparable(self):
        with tempfile.TemporaryDirectory() as td:
            out, ref = self.make_pair(td)
            self.assertEqual(self.record(out, ref).returncode, 0)
            inf = os.path.join(out, "inputs")
            with open(inf, encoding="utf-8") as fh:
                write_file(inf, fh.read().replace("a" * 64, "e" * 64))
            r = self.compare(out, ref)
            self.assertEqual(r.returncode, 2, r.stdout)
            self.assertIn("not comparable", r.stderr)
        with tempfile.TemporaryDirectory() as td:
            out, ref = self.make_pair(td)
            self.assertEqual(self.record(out, ref).returncode, 0)
            vf = os.path.join(out, "logs", "versions.txt")
            with open(vf, encoding="utf-8") as fh:
                write_file(vf, fh.read().replace("SAN_FLAGS=-O1",
                                                  "SAN_FLAGS=-O2"))
            r = self.compare(out, ref)
            self.assertEqual(r.returncode, 2, r.stdout)
            self.assertIn("not comparable", r.stderr)
        # a build-environment line is part of the basis
        with tempfile.TemporaryDirectory() as td:
            out, ref = self.make_pair(td)
            self.assertEqual(self.record(out, ref).returncode, 0)
            vf = os.path.join(out, "logs", "versions.txt")
            with open(vf, encoding="utf-8") as fh:
                write_file(vf, fh.read().replace(
                    "  CXXFLAGS=\n", "  CXXFLAGS=-O2 -DPROBE=1\n"))
            r = self.compare(out, ref)
            self.assertEqual(r.returncode, 2, r.stdout)
            self.assertIn("not comparable", r.stderr)
            self.assertIn("CXXFLAGS", r.stderr)

    def test_unsealed_run_is_refused(self):
        """record/compare accept only the --out of one 'all'
        invocation: without the seal both refuse."""
        with tempfile.TemporaryDirectory() as td:
            out, ref = self.make_pair(td)
            seal = os.path.join(out, "sealed")
            os.remove(seal)
            r = self.record(out, ref)
            self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
            self.assertIn("not a complete 'all' run", r.stderr)
            self.assertFalse(os.path.exists(ref))
            # re-seal, record, then unseal: compare refuses too
            write_file(seal, "")
            self.assertEqual(self.record(out, ref).returncode, 0)
            os.remove(seal)
            r = self.compare(out, ref)
            self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
            self.assertIn("not a complete 'all' run", r.stderr)

    def test_step_rerun_removes_seal(self):
        """A single-step rerun into a sealed --out removes the seal;
        the run is then neither recordable nor comparable."""
        tools = os.path.join(ROOT, "config", "tools.sh")
        common = os.path.join(ROOT, "lib", "common.sh")
        script = ('. "%s"; . "%s"; '
                  'printf "tree %%s\\n" "$(dir_digest "%s")"; '
                  'printf "vav %%s\\n" "$(dir_digest "%s")"'
                  % (tools, common, FIXTURE_TREE, FIXTURE_VAV))
        r = subprocess.run(["bash", "-c", script], capture_output=True,
                           text=True, timeout=60)
        self.assertEqual(r.returncode, 0, r.stderr)
        digests = dict(line.split(" ", 1)
                       for line in r.stdout.splitlines())
        with tempfile.TemporaryDirectory() as td:
            out = make_run_out(td)
            ref = os.path.join(td, "ref")
            # real digests so bind_inputs accepts the fabricated out
            write_file(os.path.join(out, "inputs"),
                       "tree sha256 %s\nvav sha256 %s\n"
                       % (digests["tree"], digests["vav"]))
            work = os.path.join(td, "work")
            r = self.run_engine(
                "provenance", *self.fixture_args(out, work))
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertFalse(os.path.exists(
                os.path.join(out, "sealed")))
            r = self.record(out, ref)
            self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
            self.assertIn("not a complete 'all' run", r.stderr)

    def test_missing_files_are_refused(self):
        with tempfile.TemporaryDirectory() as td:
            out, ref = self.make_pair(td)
            self.assertEqual(self.record(out, ref).returncode, 0)
            os.remove(os.path.join(out, "logs", "tidy-summary.txt"))
            r = self.compare(out, ref)
            self.assertEqual(r.returncode, 2, r.stdout)
            self.assertIn("logs/tidy-summary.txt", r.stderr)
        with tempfile.TemporaryDirectory() as td:
            out, ref = self.make_pair(td)
            self.assertEqual(self.record(out, ref).returncode, 0)
            os.remove(os.path.join(ref, "logs", "tidy-summary.txt"))
            r = self.compare(out, ref)
            self.assertEqual(r.returncode, 2, r.stdout)
            self.assertIn("logs/tidy-summary.txt", r.stderr)
        with tempfile.TemporaryDirectory() as td:
            out = make_run_out(td)
            ref = os.path.join(td, "ref")
            os.makedirs(ref)
            r = self.compare(out, ref)
            self.assertEqual(r.returncode, 2, r.stdout)
            self.assertIn("basis.txt", r.stderr)

    def test_record_refusals_leave_ref_untouched(self):
        # a non-empty --ref
        with tempfile.TemporaryDirectory() as td:
            out, ref = self.make_pair(td)
            os.makedirs(ref)
            write_file(os.path.join(ref, "keep.txt"), "x\n")
            r = self.record(out, ref)
            self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
            self.assertTrue(os.path.exists(
                os.path.join(ref, "keep.txt")))
            self.assertFalse(os.path.exists(
                os.path.join(ref, "basis.txt")))
        # a step ERROR in status.txt
        with tempfile.TemporaryDirectory() as td:
            out, ref = self.make_pair(td)
            sp = os.path.join(out, "status.txt")
            with open(sp, encoding="utf-8") as fh:
                text = fh.read()
            text = text.replace("OK\n", "ERROR\n", 1)
            text = text.replace("%-10s OK \n" % "san",
                                "%-10s ERROR test failed\n" % "san")
            write_file(sp, text)
            r = self.record(out, ref)
            self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
            self.assertFalse(os.path.exists(ref))
        # a step line missing from status.txt
        with tempfile.TemporaryDirectory() as td:
            out, ref = self.make_pair(td)
            sp = os.path.join(out, "status.txt")
            with open(sp, encoding="utf-8") as fh:
                text = fh.read()
            write_file(sp, text.replace("%-10s OK \n" % "symbols", ""))
            r = self.record(out, ref)
            self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
            self.assertFalse(os.path.exists(ref))
        # a missing summary file
        with tempfile.TemporaryDirectory() as td:
            out, ref = self.make_pair(td)
            os.remove(os.path.join(out, "logs", "tidy-summary.txt"))
            r = self.record(out, ref)
            self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
            self.assertFalse(os.path.exists(ref))
        # missing inputs
        with tempfile.TemporaryDirectory() as td:
            out, ref = self.make_pair(td)
            os.remove(os.path.join(out, "inputs"))
            r = self.record(out, ref)
            self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
            self.assertFalse(os.path.exists(ref))

    def test_location_and_usage_errors(self):
        with tempfile.TemporaryDirectory() as td:
            out, ref = self.make_pair(td)
            # --ref inside --out, --out inside --ref, --ref == --out
            for cmd in ("record", "compare"):
                r = self.run_engine(cmd, "--out", out,
                                    "--ref", os.path.join(out, "ref"))
                self.assertEqual(r.returncode, 2, (cmd, r.stderr))
                r = self.run_engine(cmd, "--out", out, "--ref", out)
                self.assertEqual(r.returncode, 2, (cmd, r.stderr))
            ref3 = os.path.join(td, "ref3")
            os.makedirs(ref3)
            out3 = make_run_out(ref3)  # <ref3>/out lies inside <ref3>
            for cmd in ("record", "compare"):
                r = self.run_engine(cmd, "--out", out3, "--ref", ref3)
                self.assertEqual(r.returncode, 2, (cmd, r.stderr))
            # a control character in --ref
            for cmd in ("record", "compare"):
                r = self.run_engine(cmd, "--out", out,
                                    "--ref", "bad\nref")
                self.assertEqual(r.returncode, 2, (cmd, r.stderr))
            # missing --ref, missing --out, an extra --tree
            for cmd in ("record", "compare"):
                r = self.run_engine(cmd, "--out", out)
                self.assertEqual(r.returncode, 2, (cmd, r.stderr))
                r = self.run_engine(cmd, "--ref", ref)
                self.assertEqual(r.returncode, 2, (cmd, r.stderr))
                r = self.run_engine(cmd, "--out", out, "--ref", ref,
                                    "--tree", "x")
                self.assertEqual(r.returncode, 2, (cmd, r.stderr))
            # a step command does not take --ref
            r = self.run_engine("versions", "--ref", ref)
            self.assertEqual(r.returncode, 2, r.stderr)

    def test_helper_lists_match_common_sh(self):
        """helpers.STATUS_STEP_NAMES and helpers.REFERENCE_FILES equal
        the bash arrays of lib/common.sh, order included."""
        common = os.path.join(ROOT, "lib", "common.sh")
        script = ('. "%s"; printf "%%s\\n" "${STATUS_STEPS[@]}"; '
                  'printf "@@@\\n"; printf "%%s\\n" '
                  '"${REFERENCE_FILES[@]}"' % common)
        r = subprocess.run(["bash", "-c", script], capture_output=True,
                           text=True, timeout=30)
        self.assertEqual(r.returncode, 0, r.stderr)
        steps, refs = r.stdout.split("@@@\n")
        self.assertEqual(steps.splitlines(), STATUS_STEP_NAMES)
        self.assertEqual(refs.splitlines(), REFERENCE_FILES)

    def test_committed_reference_matches_sample(self):
        """The committed reference's basis still describes the
        committed sample: the tree/vav digests via the engine's own
        dir_digest and the project description via project_config.py
        --show, indented two spaces as versions.sh writes it."""
        basis = os.path.join(ROOT, "seeded-defects-sample", "reference",
                             "ubuntu-26.04", "basis.txt")
        if not os.path.isfile(basis):
            self.skipTest("no committed reference")
        msg = "the sample changed: re-record the reference " \
            "(docs/references.md)"
        tools = os.path.join(ROOT, "config", "tools.sh")
        common = os.path.join(ROOT, "lib", "common.sh")
        sample = os.path.join(ROOT, "seeded-defects-sample")
        script = ('. "%s"; . "%s"; '
                  'printf "tree %%s\\n" "$(dir_digest "%s/tree")"; '
                  'printf "vav %%s\\n" "$(dir_digest "%s/vav")"'
                  % (tools, common, sample, sample))
        r = subprocess.run(["bash", "-c", script], capture_output=True,
                           text=True, timeout=60)
        self.assertEqual(r.returncode, 0, r.stderr)
        digests = dict(line.split(" ", 1)
                       for line in r.stdout.splitlines())
        with open(basis, encoding="utf-8") as fh:
            blines = fh.read().splitlines()
        basis_digests = {}
        for line in blines:
            p = line.split()
            if len(p) == 3 and p[1] == "sha256":
                basis_digests[p[0]] = p[2]
        self.assertEqual(basis_digests.get("tree"),
                         digests.get("tree"), msg)
        self.assertEqual(basis_digests.get("vav"),
                         digests.get("vav"), msg)
        i = blines.index("project description:")
        j = blines.index("environment:")
        block = "\n".join(blines[i:j]) + "\n"
        show = subprocess.run(
            ["python3",
             os.path.join(ROOT, "tools", "project_config.py"),
             os.path.join(sample, "vav", "project.toml"), "--show"],
            capture_output=True, text=True, timeout=30)
        self.assertEqual(show.returncode, 0, show.stderr)
        pshow = subprocess.run(
            ["python3",
             os.path.join(ROOT, "tools", "policy_config.py"),
             os.path.join(sample, "vav", "policy.toml"), "--show"],
            capture_output=True, text=True, timeout=30)
        self.assertEqual(pshow.returncode, 0, pshow.stderr)
        ashow = subprocess.run(
            ["python3",
             os.path.join(ROOT, "tools", "accepted_config.py"),
             os.path.join(sample, "vav", "accepted.toml"), "--show"],
            capture_output=True, text=True, timeout=30)
        self.assertEqual(ashow.returncode, 0, ashow.stderr)
        expected = ("project description:\n" + "".join(
            "  " + line
            for line in show.stdout.splitlines(keepends=True))
            + "verifier policy:\n" + "".join(
                "  " + line
                for line in pshow.stdout.splitlines(keepends=True))
            + "accepted findings:\n" + "".join(
                "  " + line
                for line in ashow.stdout.splitlines(keepends=True)))
        self.assertEqual(block, expected, msg)

    def test_reference_files_are_step_evidence(self):
        """Every REFERENCE_FILES entry but status.txt is evidence some
        step owns (status.txt is engine-level)."""
        common = os.path.join(ROOT, "lib", "common.sh")
        script = ('. "%s"; OUT=/x; for s in "${STATUS_STEPS[@]}"; do '
                  'evidence_of "$s"; printf "%%s\\n" '
                  '"${EVIDENCE_PATHS[@]#/x/}"; done' % common)
        r = subprocess.run(["bash", "-c", script], capture_output=True,
                           text=True, timeout=30)
        self.assertEqual(r.returncode, 0, r.stderr)
        owned = [l for l in r.stdout.splitlines() if l.strip()]
        for f in REFERENCE_FILES:
            if f == "status.txt":
                continue
            self.assertTrue(
                any(f == p or f.startswith(p + "/") for p in owned),
                "%s is not evidence of any step" % f)
