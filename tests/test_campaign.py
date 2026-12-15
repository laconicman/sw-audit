#!/usr/bin/env python3
"""Tests for the campaign command: the --out guards, the config
checks, tools/fuzz_stats.py and tools/fuzz_campaign.py, and the
campaign flow itself (driven by a stub afl-fuzz where a real fuzzer
is not needed)."""

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, HERE)
from helpers import (  # noqa: E402
    EngineTestCase, io_args, read_status, tools_on_path, write_file,
    write_shim)
from test_fuzz import (  # noqa: E402
    make_fuzz_project, status_rows, read_text, write_bin)

STATS = os.path.join(ROOT, "tools", "fuzz_stats.py")
CAMPAIGN_TOOL = os.path.join(ROOT, "tools", "fuzz_campaign.py")

# the grounds a set [criteria.fuzz] criterion requires
GROUNDS = 'date = 2026-12-15\nreason = "campaign grounds"\n'

AFL_TOOLS = ("afl-fuzz", "afl-clang-fast")

STATS_TXT = """\
start_time : 1700000000
last_update : 1700000600
run_time : 600
last_find : 1700000400
time_wo_finds : 200
execs_done : 50000
execs_per_sec : 83.3
corpus_count : 30
corpus_found : 25
stability : 92.5
saved_crashes : 1
saved_hangs : 1
total_tmout : 0
edges_found : 400
total_edges : 500
"""

PLOT_TXT = "#,unix_time,run_time,total_crashes\n1,1700000000,0,0\n2,1700000600,600,3\n"

# the shape AFL++ 4.09c (Ubuntu 24.04) writes: no total_tmout key and
# no total_crashes column in plot_data
STATS_409C = "\n".join(
    ln for ln in STATS_TXT.splitlines()
    if not ln.startswith("total_tmout")) + "\n"
PLOT_409C = ("# relative_time, cycles_done, cur_item, corpus_count, "
             "pending_total, pending_favs, map_size, saved_crashes, "
             "saved_hangs, max_depth, execs_per_sec, total_execs, "
             "edges_found\n"
             "1,0,0,30,0,0,0,1,1,0,83.3,50000,400\n")


def write_stats(td, stats=STATS_TXT, plot=PLOT_TXT):
    sp = os.path.join(td, "fuzzer_stats")
    pp = os.path.join(td, "plot_data")
    write_file(sp, stats)
    write_file(pp, plot)
    return sp, pp


class FuzzStatsTest(unittest.TestCase):
    """tools/fuzz_stats.py on sample texts: the metric arithmetic,
    the never-found path and every rejection."""

    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.addCleanup(self.td.cleanup)

    def run_stats(self, stats=STATS_TXT, plot=PLOT_TXT):
        sp, pp = write_stats(self.td.name, stats, plot)
        return subprocess.run(
            [sys.executable, STATS, sp, pp],
            capture_output=True, text=True, timeout=30)

    def metrics(self, r):
        self.assertEqual(r.returncode, 0, r.stderr)
        return dict(ln.split("\t") for ln in r.stdout.splitlines())

    def test_metrics(self):
        m = self.metrics(self.run_stats())
        self.assertEqual(m["run_seconds"], "600")
        self.assertEqual(m["seconds_without_new_path"], "200")
        self.assertEqual(m["longest_seconds_without_new_path"], "200")
        self.assertEqual(m["execs"], "50000")
        self.assertEqual(m["execs_per_second"], "83")
        self.assertEqual(m["corpus_seed"], "5")
        self.assertEqual(m["corpus_final"], "30")
        self.assertEqual(m["edges_found"], "400")
        self.assertEqual(m["edges_total"], "500")
        self.assertEqual(m["stability_bp"], "9250")
        self.assertEqual(m["saved_crashes"], "1")
        self.assertEqual(m["saved_hangs"], "1")
        self.assertEqual(m["timeouts"], "0")
        self.assertEqual(m["crashing_execs"], "3")

    def test_percent_suffix_is_accepted(self):
        # AFL++ writes 'stability : 92.50%'
        m = self.metrics(self.run_stats(
            STATS_TXT.replace("stability : 92.5",
                              "stability : 92.50%")))
        self.assertEqual(m["stability_bp"], "9250")

    def test_never_found_uses_run_time(self):
        m = self.metrics(self.run_stats(
            STATS_TXT.replace("last_find : 1700000400",
                              "last_find : 0")))
        self.assertEqual(m["seconds_without_new_path"], "600")

    def test_missing_key_is_error(self):
        for key in ("run_time", "stability", "total_edges"):
            with self.subTest(key=key):
                r = self.run_stats(
                    "\n".join(ln for ln in STATS_TXT.splitlines()
                              if not ln.startswith(key + " ")) + "\n")
                self.assertEqual(r.returncode, 2)
                self.assertIn(key, r.stderr)

    def test_malformed_value_is_error(self):
        r = self.run_stats(STATS_TXT.replace(
            "run_time : 600", "run_time : abc"))
        self.assertEqual(r.returncode, 2)
        self.assertIn("run_time", r.stderr)

    def test_plot_without_total_crashes(self):
        m = self.metrics(self.run_stats(
            plot="#,unix_time,run_time\n1,1700000000,0\n"))
        self.assertNotIn("crashing_execs", m)

    def test_afl_409c_shape(self):
        # no total_tmout key, no total_crashes column: the metrics
        # are absent, never zero
        m = self.metrics(self.run_stats(
            stats=STATS_409C, plot=PLOT_409C))
        self.assertNotIn("timeouts", m)
        self.assertNotIn("crashing_execs", m)
        self.assertEqual(m["run_seconds"], "600")
        self.assertEqual(m["stability_bp"], "9250")
        self.assertEqual(m["seconds_without_new_path"], "200")

    def test_malformed_optional_is_error(self):
        r = self.run_stats(STATS_TXT.replace(
            "total_tmout : 0", "total_tmout : abc"))
        self.assertEqual(r.returncode, 2)
        self.assertIn("total_tmout", r.stderr)


class FuzzCampaignToolTest(unittest.TestCase):
    """tools/fuzz_campaign.py with a stub afl-fuzz: seeds, spec,
    per-target results and --jobs."""

    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.addCleanup(self.td.cleanup)
        self.root = os.path.join(self.td.name, "camp")
        self.shim = os.path.join(self.td.name, "shim")
        os.makedirs(self.shim)
        self.log = os.path.join(self.shim, "afl-log")
        write_shim(self.shim, "afl-fuzz", """#!/usr/bin/env bash
# the versions probe greps the banner line for 'afl-fuzz++'
echo "afl-fuzz++9.9 stub" >&2
out='' inp='' binary=''
while [ $# -gt 0 ]; do
    case $1 in
        -o) out=$2; shift 2 ;;
        -i) inp=$2; shift 2 ;;
        --) binary=$2; shift 2; break ;;
        *) shift ;;
    esac
done
echo "stub afl-fuzz $binary" >> "$AFL_STUB_LOG"
echo run > stray.txt
mkdir -p "$out/default/queue" "$out/default/crashes" "$out/default/hangs"
cp "$inp"/* "$out/default/queue/" 2>/dev/null || true
: > "$out/default/crashes/id:000000"
printf 'start_time : 1\\nlast_update : 2\\nrun_time : 1\\nlast_find : 0\\ntime_wo_finds : 1\\nexecs_done : 1\\nexecs_per_sec : 1.0\\ncorpus_count : 1\\ncorpus_found : 0\\nstability : 100.0\\nsaved_crashes : 0\\nsaved_hangs : 0\\ntotal_tmout : 0\\nedges_found : 1\\ntotal_edges : 1\\n' > "$out/default/fuzzer_stats"
printf 'total_crashes\\n0\\n' > "$out/default/plot_data"
exit "${AFL_STUB_RC:-0}"
""")
        env = dict(os.environ)
        env["PATH"] = self.shim + os.pathsep + env["PATH"]
        env["AFL_STUB_LOG"] = self.log
        self.env = env

    def run_tool(self, spec_text, *extra):
        spec = os.path.join(self.td.name, "spec.tsv")
        write_file(spec, spec_text)
        return subprocess.run(
            [sys.executable, CAMPAIGN_TOOL, "--root", self.root,
             "--jobs", "2", "--spec", spec, *extra],
            capture_output=True, text=True, timeout=60, env=self.env)

    def test_two_targets_stub(self):
        c1 = os.path.join(self.td.name, "c1")
        c2 = os.path.join(self.td.name, "c2")
        for c in (c1, c2):
            os.makedirs(c)
            write_file(os.path.join(c, "s"), "x")
        r = self.run_tool(
            "t1\t%s\t%s\t\n"
            "t2\t%s\t%s\t\n" % ("/bin/true", c1, "/bin/true", c2))
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.stdout.splitlines(),
                         ["t1\t0", "t2\t0"])
        for t, c in (("t1", c1), ("t2", c2)):
            self.assertTrue(os.path.isfile(
                os.path.join(self.root, t, "seeds", "s")))
            self.assertTrue(os.path.isfile(
                os.path.join(self.root, t, "afl", "default",
                             "fuzzer_stats")))
            self.assertTrue(os.path.exists(
            os.path.join(self.root, t, "afl.log")))

    def test_no_seeds_and_spawn_error(self):
        empty = os.path.join(self.td.name, "empty")
        os.makedirs(empty)
        write_file(os.path.join(empty, "zero"), "")
        r = self.run_tool("t1\t/bin/true\t%s\t\n" % empty)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.stdout.strip(), "t1\tno-seeds")

    def test_fuzzer_cwd_is_scratch_dir(self):
        # the stub writes stray.txt relative to its cwd: it must land
        # in <root>/<target>/cwd, not in the launch directory
        launch = os.path.join(self.td.name, "launch")
        os.makedirs(launch)
        c1 = os.path.join(self.td.name, "c1")
        os.makedirs(c1)
        write_file(os.path.join(c1, "s"), "x")
        spec = os.path.join(self.td.name, "spec.tsv")
        write_file(spec, "t1\t%s\t%s\t\n" % ("/bin/true", c1))
        r = subprocess.run(
            [sys.executable, CAMPAIGN_TOOL, "--root", self.root,
             "--jobs", "1", "--spec", spec],
            capture_output=True, text=True, timeout=60,
            env=self.env, cwd=launch)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertTrue(os.path.isfile(os.path.join(
            self.root, "t1", "cwd", "stray.txt")))
        self.assertFalse(os.path.exists(
            os.path.join(launch, "stray.txt")))

    def test_spec_errors(self):
        spec = os.path.join(self.td.name, "bad.tsv")
        write_file(spec, "only\ttwo\n")
        r = subprocess.run(
            [sys.executable, CAMPAIGN_TOOL, "--root", self.root,
             "--jobs", "1", "--spec", spec],
            capture_output=True, text=True, timeout=30, env=self.env)
        self.assertEqual(r.returncode, 2)
        self.assertIn("tab-separated", r.stderr)


class CampaignGuardTest(EngineTestCase):
    """The campaign invocation guards: dies before any build."""

    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.addCleanup(self.td.cleanup)
        self.tree, self.vav = make_fuzz_project(self.td.name)
        self.out = os.path.join(self.td.name, "out")
        self.work = os.path.join(self.td.name, "work")

    def args(self, out=None, work=None):
        return io_args(self.tree, self.vav,
                       out or self.out, work or self.work)

    def write_policy(self, text):
        write_file(os.path.join(self.vav, "policy.toml"), text)

    def test_no_stop_rule_dies(self):
        r = self.run_engine("campaign", *self.args())
        self.assertEqual(r.returncode, 2)
        self.assertIn("stop rule", r.stderr)
        self.assertIn(
            "sw-audit: campaign needs a stop rule: set "
            "[criteria.fuzz] no_new_path_seconds in policy.toml "
            "or FUZZ_MAX_SECONDS", r.stderr)

    def test_no_fuzz_entries_dies(self):
        vav = os.path.join(self.td.name, "vav-nofuzz")
        os.makedirs(vav)
        write_file(os.path.join(vav, "project.toml"),
                   'name = "x"\nanalyse = ["src"]\n')
        write_file(os.path.join(vav, "policy.toml"),
                   "[criteria.fuzz]\nno_new_path_seconds = 5\n" + GROUNDS)
        r = self.run_engine("campaign", *io_args(
            self.tree, vav, self.out, self.work))
        self.assertEqual(r.returncode, 2)
        self.assertIn("[[fuzz]]", r.stderr)

    def test_required_not_declared_dies_for_all_commands(self):
        self.write_policy(
            "[criteria.fuzz]\nno_new_path_seconds = 5\n"
            'required = ["ghost"]\n' + GROUNDS)
        for cmd in ("all", "campaign", "versions"):
            with self.subTest(cmd=cmd):
                out = os.path.join(self.td.name, "out-" + cmd)
                work = os.path.join(self.td.name, "work-" + cmd)
                r = self.run_engine(cmd, *io_args(
                    self.tree, self.vav, out, work))
                self.assertEqual(r.returncode, 2)
                self.assertIn("ghost", r.stderr)
                self.assertIn("[[fuzz]]", r.stderr)
                self.assertIn(
                    "sw-audit: criteria.fuzz.required: 'ghost' is not "
                    "a declared [[fuzz]] target", r.stderr)

    def test_excluded_target_not_declared_dies_for_all_commands(self):
        self.write_policy(
            "[criteria.fuzz]\nno_new_path_seconds = 5\n" + GROUNDS + "\n"
            "[[criteria.fuzz.excluded]]\ntarget = \"ghost\"\n"
            "file = \"src/lib.c\"\nline = 3\nreason = \"r\"\n"
            "date = 2026-12-15\n")
        for cmd in ("all", "campaign", "versions"):
            with self.subTest(cmd=cmd):
                out = os.path.join(self.td.name, "out-" + cmd)
                work = os.path.join(self.td.name, "work-" + cmd)
                r = self.run_engine(cmd, *io_args(
                    self.tree, self.vav, out, work))
                self.assertEqual(r.returncode, 2)
                self.assertIn(
                    "sw-audit: criteria.fuzz.excluded: 'ghost' is not "
                    "a declared [[fuzz]] target", r.stderr)

    def test_campaign_refuses_used_out(self):
        self.write_policy(
            "[criteria.fuzz]\nno_new_path_seconds = 5\n" + GROUNDS)
        os.makedirs(self.out)
        write_file(os.path.join(self.out, "junk"), "x")
        r = self.run_engine("campaign", *self.args())
        self.assertEqual(r.returncode, 2)
        self.assertIn("absent or empty", r.stderr)

    def test_all_refuses_campaign_out(self):
        # a fake campaign binding is enough for the guard
        self.write_policy(
            "[criteria.fuzz]\nno_new_path_seconds = 5\n" + GROUNDS)
        os.makedirs(self.out)
        write_file(os.path.join(self.out, "inputs"),
                   "tree sha256 0\nvav sha256 0\ncommand campaign\n")
        for cmd in ("all", "versions", "fuzz"):
            with self.subTest(cmd=cmd):
                r = self.run_engine(cmd, *self.args())
                self.assertEqual(r.returncode, 2)
                self.assertIn("campaign run", r.stderr)


@unittest.skipUnless(tools_on_path(list(AFL_TOOLS))
                     and tools_on_path(["gcc", "g++", "clang",
                                        "clang++", "cmake", "make",
                                        "python3", "gcov", "gcovr"]),
                     "AFL++ toolchain not on PATH")
class CampaignRunTest(EngineTestCase):
    """The campaign flow end to end with a stub afl-fuzz: builds are
    real, the fuzzer is scripted."""

    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.addCleanup(self.td.cleanup)
        self.tree, self.vav = make_fuzz_project(self.td.name)
        self.out = os.path.join(self.td.name, "out")
        self.work = os.path.join(self.td.name, "work")
        self.shim = os.path.join(self.td.name, "shim")
        os.makedirs(self.shim)
        self.stub_log = os.path.join(self.td.name, "stub.log")
        write_file(os.path.join(self.vav, "policy.toml"),
                   "[criteria.fuzz]\nno_new_path_seconds = 100\n" + GROUNDS)
        # the vav's declared crashes stay out of the campaign: the
        # stub decides what afl 'finds'
        toml = read_text(os.path.join(self.vav, "project.toml"))
        write_file(os.path.join(self.vav, "project.toml"),
                   toml.replace('crashes = "fuzz/demo/crashes"\n', ""))
        shutil.rmtree(os.path.join(self.vav, "fuzz", "demo",
                                   "crashes"), ignore_errors=True)

    def write_stub(self, mode):
        write_shim(self.shim, "afl-fuzz", """#!/usr/bin/env bash
# the versions probe greps the banner line for 'afl-fuzz++'
echo "afl-fuzz++9.9 stub" >&2
mode=%s
out='' inp='' binary=''
while [ $# -gt 0 ]; do
    case $1 in
        -o) out=$2; shift 2 ;;
        -i) inp=$2; shift 2 ;;
        --) binary=$2; shift 2; break ;;
        *) shift ;;
    esac
done
echo "stub $mode $binary" >> "$AFL_STUB_LOG"
mkdir -p "$out/default/queue"
cp "$inp"/* "$out/default/queue/" 2>/dev/null || true
if [ "$mode" != nothing ]; then
    printf 'start_time : 1700000000\\nlast_update : 1700000600\\nrun_time : 600\\nlast_find : 1700000400\\ntime_wo_finds : 200\\nexecs_done : 50000\\nexecs_per_sec : 83.3\\ncorpus_count : 30\\ncorpus_found : 25\\nstability : 92.5\\nsaved_crashes : 1\\nsaved_hangs : 1\\ntotal_tmout : 0\\nedges_found : 400\\ntotal_edges : 500\\n' > "$out/default/fuzzer_stats"
    printf '#,unix_time,run_time,total_crashes\\n1,1700000000,0,0\\n2,1700000600,600,3\\n' > "$out/default/plot_data"
    echo 'cmdline' > "$out/default/cmdline"
    case $mode in
        badstats)
            grep -v '^run_time' "$out/default/fuzzer_stats" \
                > "$out/default/fs.tmp" \
                && mv "$out/default/fs.tmp" "$out/default/fuzzer_stats" ;;
        lowstab)
            sed 's/^stability : .*/stability : 80.0/' \
                "$out/default/fuzzer_stats" > "$out/default/fs.tmp" \
                && mv "$out/default/fs.tmp" "$out/default/fuzzer_stats" ;;
        stab8004)
            sed 's/^stability : .*/stability : 80.04/' \
                "$out/default/fuzzer_stats" > "$out/default/fs.tmp" \
                && mv "$out/default/fs.tmp" "$out/default/fuzzer_stats" ;;
    esac
fi
# the selfcheck's p_fuzz always 'finds' its defect unless the stub is
# told to find nothing; target runs follow the mode
if [ "$mode" != nothing ] \
        && { [ "$mode" = crash ] || [[ $binary == */p_fuzz ]]; }; then
    mkdir -p "$out/default/crashes" "$out/default/hangs"
    printf '\\x00' > "$out/default/crashes/id:000000"
    printf '\\x00' > "$out/default/hangs/id:000000"
elif [ "$mode" = clean ]; then
    mkdir -p "$out/default/crashes" "$out/default/hangs"
fi
exit "${AFL_STUB_RC:-0}"
""" % mode)

    def run_campaign(self, mode="crash", env_extra=None,
                     policy=None, cwd=None):
        self.write_stub(mode)
        if policy is not None:
            write_file(os.path.join(self.vav, "policy.toml"), policy)
        env = dict(os.environ)
        env["PATH"] = self.shim + os.pathsep + env["PATH"]
        env["AFL_STUB_LOG"] = self.stub_log
        if env_extra:
            env.update(env_extra)
        return self.run_engine("campaign", *io_args(
            self.tree, self.vav, self.out, self.work), env=env,
            cwd=cwd)

    def test_stub_campaign_findings_and_guards(self):
        r = self.run_campaign("crash")
        self.assertEqual(r.returncode, 1, r.stderr)
        first, rows = status_rows(self.out)
        self.assertEqual(rows["versions"][0], "OK")
        self.assertEqual(rows["selfcheck"][0], "OK")
        self.assertIn("probe defect", rows["selfcheck"][1])
        self.assertEqual(rows["fuzz-demo"][0], "FINDINGS")
        # the not-reproduced rows: the stub's benign crash and hang
        # replay clean, so each yields one unlocated row
        findings = [json.loads(ln) for ln in read_text(os.path.join(
            self.out, "campaign", "demo", "findings.jsonl")
        ).splitlines()]
        rules = sorted(f["rule"] for f in findings)
        self.assertEqual(rules, ["not-reproduced", "not-reproduced"],
                         findings)
        tdir = os.path.join(self.out, "campaign", "demo")
        for f in ("fuzzer_stats", "plot_data", "cmdline",
                  "afl-log.txt", "replay.log", "findings.jsonl",
                  "summary.txt"):
            self.assertTrue(os.path.isfile(os.path.join(tdir, f)), f)
        for d in ("queue", "crashes", "hangs"):
            self.assertTrue(os.path.isdir(os.path.join(tdir, d)), d)
        summary = read_text(os.path.join(tdir, "summary.txt"))
        self.assertIn("no_new_path_seconds=100", summary)
        self.assertIn("cap=none", summary)
        self.assertIn("ended by: no-new-path criterion", summary)
        self.assertIn("stability", summary)
        self.assertIn("criterion no_new_path_seconds: measured 200s "
                      "without a new path, required 100s", summary)
        # inputs binding carries the command marker
        self.assertIn("command campaign\n",
                      read_text(os.path.join(self.out, "inputs")))
        # record and compare refuse the unsealed campaign --out
        ref = os.path.join(self.td.name, "ref")
        for cmd in ("record", "compare"):
            with self.subTest(cmd=cmd):
                rr = self.run_engine(cmd, "--out", self.out,
                                     "--ref", ref)
                self.assertEqual(rr.returncode, 2)
        # a second campaign on the same --out is refused too
        rr = self.run_engine("campaign", *io_args(
            self.tree, self.vav, self.out, self.work))
        self.assertEqual(rr.returncode, 2)
        self.assertIn("absent or empty", rr.stderr)

    def test_stub_campaign_clean_ok(self):
        r = self.run_campaign("clean")
        self.assertEqual(r.returncode, 0, r.stderr)
        first, rows = status_rows(self.out)
        self.assertEqual(rows["fuzz-demo"][0], "OK")
        self.assertIn("corpus", rows["fuzz-demo"][1])
        # metrics landed in the step record
        rec = json.loads(read_text(os.path.join(
            self.out, "records", "fuzz-demo.json")))
        metrics = rec.get("metrics", {})
        self.assertEqual(metrics.get("run_seconds"), 600)
        self.assertEqual(metrics.get("stopped_by_cap"), 0)
        self.assertEqual(metrics.get("findings"), 0)

    def test_criterion_fail_and_cap_metric(self):
        # no_new_path 400 > measured 200 -> FAIL; cap below run time
        r = self.run_campaign(
            "clean",
            env_extra={"FUZZ_MAX_SECONDS": "100"},
            policy="[criteria.fuzz]\nno_new_path_seconds = 400\n" + GROUNDS)
        self.assertEqual(r.returncode, 1, r.stderr)
        first, rows = status_rows(self.out)
        self.assertEqual(rows["fuzz-demo"][0], "FAIL")
        self.assertIn("no new path", rows["fuzz-demo"][1])
        rec = json.loads(read_text(os.path.join(
            self.out, "records", "fuzz-demo.json")))
        self.assertEqual(
            rec.get("metrics", {}).get("stopped_by_cap"), 1)

    def test_missing_harness_file_errors_every_target(self):
        # the overlay's regular-file check names the file; every
        # fuzz-<target> row is ERROR 'build failed: ...'
        os.remove(os.path.join(self.vav, "fuzz", "demo",
                               "harness.c"))
        r = self.run_campaign("clean")
        first, rows = status_rows(self.out)
        fuzz_rows = {k: v for k, v in rows.items()
                     if k.startswith("fuzz-")}
        self.assertTrue(fuzz_rows, rows)
        for name, (status, detail) in fuzz_rows.items():
            with self.subTest(row=name):
                self.assertEqual(status, "ERROR")
                self.assertIn(
                    "fuzz file not a regular file in --vav: "
                    "fuzz/demo/harness.c", detail)

    def test_missing_dict_errors_every_target(self):
        # the campaign checks the dictionary itself: a declared but
        # absent dict fails every fuzz-<target> row naming the file
        toml = read_text(os.path.join(self.vav, "project.toml"))
        write_file(os.path.join(self.vav, "project.toml"),
                   toml.replace('corpus = "fuzz/demo/corpus"\n',
                                'corpus = "fuzz/demo/corpus"\n'
                                'dict = "fuzz/demo/dict.txt"\n'))
        r = self.run_campaign("clean")
        first, rows = status_rows(self.out)
        fuzz_rows = {k: v for k, v in rows.items()
                     if k.startswith("fuzz-")}
        self.assertTrue(fuzz_rows, rows)
        for name, (status, detail) in fuzz_rows.items():
            with self.subTest(row=name):
                self.assertEqual(status, "ERROR")
                self.assertIn(
                    "fuzz file not a regular file in --vav: "
                    "fuzz/demo/dict.txt", detail)

    def test_fuzzer_build_failure_names_stage(self):
        # link names no CMake target: the overlay's NOT TARGET guard
        # fails the fuzzer build at configure
        toml = read_text(os.path.join(self.vav, "project.toml"))
        write_file(os.path.join(self.vav, "project.toml"),
                   toml.replace('link = "fuzzlib"', 'link = "m"'))
        r = self.run_campaign("clean")
        first, rows = status_rows(self.out)
        self.assertEqual(rows["fuzz-demo"][0], "ERROR")
        self.assertIn("fuzzer build failed: configure",
                      rows["fuzz-demo"][1])

    def test_stats_not_understood_names_key(self):
        # the stub's fuzzer_stats lacks run_time: the ERROR detail
        # names the missing key
        r = self.run_campaign("badstats")
        first, rows = status_rows(self.out)
        self.assertEqual(rows["fuzz-demo"][0], "ERROR")
        self.assertIn("fuzzer stats not understood",
                      rows["fuzz-demo"][1])
        self.assertIn("run_time", rows["fuzz-demo"][1])

    def test_stability_criterion_unmet(self):
        # stability 80.00% < required 95%: FAIL, detail has both the
        # measured basis points and the required percent
        r = self.run_campaign(
            "lowstab",
            policy="[criteria.fuzz]\nno_new_path_seconds = 100\n"
                   "stability = 95\n" + GROUNDS)
        self.assertEqual(r.returncode, 1, r.stderr)
        first, rows = status_rows(self.out)
        self.assertEqual(rows["fuzz-demo"][0], "FAIL")
        self.assertIn("8000bp", rows["fuzz-demo"][1])
        self.assertIn("required 95 percent", rows["fuzz-demo"][1])

    def test_nonzero_fuzzer_exit_is_error(self):
        # valid evidence but afl-fuzz exited 1: ERROR, metrics and
        # findings are not judged as a completed run
        r = self.run_campaign("clean",
                              env_extra={"AFL_STUB_RC": "1"})
        first, rows = status_rows(self.out)
        self.assertEqual(rows["fuzz-demo"][0], "ERROR")
        self.assertIn("afl-fuzz exited with status 1",
                      rows["fuzz-demo"][1])
        # the evidence was still copied before the verdict
        self.assertTrue(os.path.isfile(os.path.join(
            self.out, "campaign", "demo", "fuzzer_stats")))
        self.assertTrue(os.path.isfile(os.path.join(
            self.out, "campaign", "demo", "afl-log.txt")))

    def test_stability_bp_threshold(self):
        # measured stability is 8004 bp; the required percent is
        # compared as an integer threshold rounded up, so equal is
        # met and anything above 8004 bp is unmet
        cases = [
            ("80.04", "OK"),    # equal -> met
            ("80.05", "FAIL"),  # 8005 bp required
            ("80.041", "FAIL"),  # ceil(8004.1) = 8005
            ("80.039", "OK"),   # ceil(8003.9) = 8004
        ]
        for i, (pct, want) in enumerate(cases):
            with self.subTest(stability=pct):
                self.out = os.path.join(self.td.name, "out-bp-%d" % i)
                self.work = os.path.join(self.td.name,
                                         "work-bp-%d" % i)
                r = self.run_campaign(
                    "stab8004",
                    policy="[criteria.fuzz]\n"
                           "no_new_path_seconds = 100\n"
                           "stability = %s\n" % pct + GROUNDS)
                first, rows = status_rows(self.out)
                self.assertEqual(rows["fuzz-demo"][0], want,
                                 rows["fuzz-demo"])
                if want == "FAIL":
                    self.assertIn("8004bp", rows["fuzz-demo"][1])
                    self.assertIn("required %s percent" % pct,
                                  rows["fuzz-demo"][1])

    def test_selfcheck_ignores_stale_workspace(self):
        # a second campaign on the same --work must not pass on the
        # first run's saved crash: the selfcheck dir is wiped and the
        # stub that writes nothing gives ERROR
        r1 = self.run_campaign("crash")
        self.assertEqual(r1.returncode, 1, r1.stderr)
        first, rows = status_rows(self.out)
        self.assertEqual(rows["selfcheck"][0], "OK")
        self.write_stub("nothing")
        out2 = os.path.join(self.td.name, "out2")
        env = dict(os.environ)
        env["PATH"] = self.shim + os.pathsep + env["PATH"]
        env["AFL_STUB_LOG"] = self.stub_log
        r2 = self.run_engine("campaign", *io_args(
            self.tree, self.vav, out2, self.work), env=env)
        self.assertEqual(r2.returncode, 2, r2.stderr)
        first, rows = status_rows(out2)
        self.assertEqual(rows["selfcheck"][0], "ERROR")

    def test_selfcheck_refuses_symlinked_scratch(self):
        # <work>/campaign/selfcheck -> a sibling dir inside --work:
        # the wipe must not follow the link; the row is ERROR and the
        # sibling's file survives
        camp = os.path.join(self.work, "campaign")
        decoy = os.path.join(camp, "decoy")
        os.makedirs(decoy)
        keep = os.path.join(decoy, "keep.txt")
        write_file(keep, "x\n")
        os.symlink(decoy, os.path.join(camp, "selfcheck"))
        r = self.run_campaign("clean")
        self.assertEqual(r.returncode, 2, r.stderr)
        first, rows = status_rows(self.out)
        self.assertEqual(rows["selfcheck"][0], "ERROR")
        self.assertIn("not a plain directory under --work",
                      rows["selfcheck"][1])
        # the rest of the run is unaffected
        self.assertEqual(rows["fuzz-demo"][0], "OK")
        self.assertEqual(sorted(os.listdir(decoy)), ["keep.txt"])

    def test_symlinked_target_dir_is_error(self):
        # <work>/campaign/demo -> a sibling dir: the tool refuses
        # before wiping through the link; the row is ERROR and the
        # sibling is untouched
        camp = os.path.join(self.work, "campaign")
        decoy = os.path.join(camp, "decoy")
        os.makedirs(decoy)
        keep = os.path.join(decoy, "keep.txt")
        write_file(keep, "x\n")
        os.symlink(decoy, os.path.join(camp, "demo"))
        r = self.run_campaign("clean")
        self.assertEqual(r.returncode, 2, r.stderr)
        first, rows = status_rows(self.out)
        self.assertEqual(rows["fuzz-demo"][0], "ERROR")
        self.assertIn("work dir is a symlink", rows["fuzz-demo"][1])
        self.assertEqual(rows["selfcheck"][0], "OK")
        self.assertEqual(sorted(os.listdir(decoy)), ["keep.txt"])

    def test_relative_path_entry_still_finds_afl(self):
        # afl-fuzz found through a PATH entry relative to the launch
        # directory: the per-target cwd must not dangle the resolved
        # path - the stub still runs and the row is judged normally
        r = self.run_campaign(
            "clean", cwd=self.td.name,
            env_extra={"PATH": "shim" + os.pathsep
                       + os.environ["PATH"]})
        self.assertEqual(r.returncode, 0, r.stderr)
        first, rows = status_rows(self.out)
        self.assertEqual(rows["fuzz-demo"][0], "OK", rows["fuzz-demo"])
        self.assertIn("swa-fuzz-demo", read_text(self.stub_log))

    def test_selfcheck_error_stub(self):
        r = self.run_campaign("nothing")
        self.assertEqual(r.returncode, 2, r.stderr)
        first, rows = status_rows(self.out)
        self.assertEqual(rows["selfcheck"][0], "ERROR")
        # the target rows are still attempted
        self.assertEqual(rows["fuzz-demo"][0], "ERROR")
        self.assertIn("stats", rows["fuzz-demo"][1])

    def test_fuzz_jobs_two_targets(self):
        # a second trivial clean target in a temp vav
        toml = read_text(os.path.join(self.vav, "project.toml"))
        c2 = os.path.join(self.vav, "fuzz", "clean", "corpus")
        os.makedirs(c2)
        write_bin(os.path.join(c2, "s"), b"\x00")
        write_file(os.path.join(self.vav, "fuzz", "clean",
                                "harness.c"),
                   'int LLVMFuzzerTestOneInput(const unsigned char*d,'
                   'unsigned long s){(void)d;(void)s;return 0;}\n')
        write_file(os.path.join(self.vav, "project.toml"), toml + """
[[fuzz]]
target = "clean"
harness = ["fuzz/clean/harness.c"]
link = "fuzzlib"
corpus = "fuzz/clean/corpus"
""")
        r = self.run_campaign("clean",
                              env_extra={"FUZZ_JOBS": "2"})
        self.assertEqual(r.returncode, 0, r.stderr)
        first, rows = status_rows(self.out)
        self.assertEqual(rows["fuzz-demo"][0], "OK")
        self.assertEqual(rows["fuzz-clean"][0], "OK")
        # both targets ran through the tool
        stub = read_text(self.stub_log)
        self.assertIn("swa-fuzz-demo", stub)
        self.assertIn("swa-fuzz-clean", stub)

    def test_growth_met_and_coverage_metrics(self):
        # growth = 2: the stub's corpus 30 >= 2*5 -> met; the row
        # carries the corpus coverage metrics and evidence, and the
        # cov step's own outputs stay absent - corpus coverage is
        # not test coverage
        r = self.run_campaign(
            "clean",
            policy="[criteria.fuzz]\nno_new_path_seconds = 100\n"
                   "growth = 2\n" + GROUNDS)
        self.assertEqual(r.returncode, 0, r.stderr)
        first, rows = status_rows(self.out)
        self.assertEqual(rows["fuzz-demo"][0], "OK", rows["fuzz-demo"])
        rec = json.loads(read_text(os.path.join(
            self.out, "records", "fuzz-demo.json")))
        metrics = rec.get("metrics", {})
        for name in ("seed_cov_lines_covered", "seed_cov_lines_total",
                     "seed_cov_branches_covered",
                     "seed_cov_branches_total",
                     "seed_cov_functions_covered",
                     "seed_cov_functions_total",
                     "final_cov_lines_covered",
                     "final_cov_lines_total",
                     "final_cov_branches_covered",
                     "final_cov_branches_total",
                     "final_cov_functions_covered",
                     "final_cov_functions_total",
                     "excluded_lines", "stale_exclusions"):
            self.assertIn(name, metrics)
        self.assertGreater(int(metrics["final_cov_lines_total"]), 0)
        tdir = os.path.join(self.out, "campaign", "demo")
        for f in ("coverage-seed.json", "coverage-final.json",
                  "coverage-summary.txt"):
            self.assertTrue(os.path.isfile(os.path.join(tdir, f)), f)
        summary = read_text(os.path.join(tdir, "summary.txt"))
        self.assertIn("corpus coverage", summary)
        self.assertIn("criterion growth (met)", summary)
        # the campaign never writes the cov step's outputs
        self.assertFalse(os.path.exists(
            os.path.join(self.out, "coverage")))
        self.assertFalse(os.path.exists(
            os.path.join(self.out, "records", "cov.json")))

    def test_growth_unmet_fails(self):
        # growth = 7 needs 35 > the stub's corpus 30: FAIL naming
        # the measured ratio and the growth
        r = self.run_campaign(
            "clean",
            policy="[criteria.fuzz]\nno_new_path_seconds = 100\n"
                   "growth = 7\n" + GROUNDS)
        self.assertEqual(r.returncode, 1, r.stderr)
        first, rows = status_rows(self.out)
        self.assertEqual(rows["fuzz-demo"][0], "FAIL")
        self.assertIn("corpus 30/5", rows["fuzz-demo"][1])
        self.assertIn("growth 7", rows["fuzz-demo"][1])

    def test_growth_waived_by_lines(self):
        # growth unmet but growth_waived_at_lines = 0: any measured
        # line coverage waives it; the detail says waived
        r = self.run_campaign(
            "clean",
            policy="[criteria.fuzz]\nno_new_path_seconds = 100\n"
                   "growth = 7\n"
                   "growth_waived_at_lines = 0\n" + GROUNDS)
        self.assertEqual(r.returncode, 0, r.stderr)
        first, rows = status_rows(self.out)
        self.assertEqual(rows["fuzz-demo"][0], "OK", rows["fuzz-demo"])
        self.assertIn("growth waived", rows["fuzz-demo"][1])

    def test_growth_waiver_not_reached_fails(self):
        # waived_at_lines = 100 needs every line covered; main() of
        # the tree is never run by the harness, so the waiver cannot
        # be reached and the row FAILs with the waiver detail
        r = self.run_campaign(
            "clean",
            policy="[criteria.fuzz]\nno_new_path_seconds = 100\n"
                   "growth = 7\n"
                   "growth_waived_at_lines = 100\n" + GROUNDS)
        self.assertEqual(r.returncode, 1, r.stderr)
        first, rows = status_rows(self.out)
        self.assertEqual(rows["fuzz-demo"][0], "FAIL")
        self.assertIn("waiver", rows["fuzz-demo"][1])

    def test_unlinked_tree_target_counts_in_denominator(self):
        # the coverage build compiles the tree's own targets too:
        # with no functions declared the denominator is everything
        # gcovr reports for the analyse directories, so an
        # independent target's never-executed lines count and the
        # 90 % waiver is not reached even though every linked line
        # is covered (src/lib.c:6 left out: no seed is empty)
        write_file(os.path.join(self.tree, "src", "other.c"), """\
#include <stddef.h>
#include <stdint.h>

int other_fn(const uint8_t *buf, size_t len) {
    if (len == 0)
        return -1;
    int sum = 0;
    for (size_t i = 0; i < len; i++)
        sum += buf[i];
    if (sum > 100)
        return sum;
    return -sum;
}
""")
        cm = read_text(os.path.join(self.tree, "CMakeLists.txt"))
        write_file(os.path.join(self.tree, "CMakeLists.txt"),
                   cm + "add_library(otherlib STATIC src/other.c)\n")
        policy = ("[criteria.fuzz]\nno_new_path_seconds = 100\n"
                  "growth = 7\n"
                  "growth_waived_at_lines = 90\n"
                  + GROUNDS +
                  "[[criteria.fuzz.excluded]]\n"
                  'target = "demo"\n'
                  'file = "src/lib.c"\n'
                  "line = 6\n"
                  'reason = "unreachable: inputs are never empty"\n'
                  "date = 2026-12-15\n")
        r = self.run_campaign("clean", policy=policy)
        self.assertEqual(r.returncode, 1, r.stderr)
        first, rows = status_rows(self.out)
        self.assertEqual(rows["fuzz-demo"][0], "FAIL")
        self.assertIn("waiver", rows["fuzz-demo"][1])
        summary = read_text(os.path.join(
            self.out, "campaign", "demo", "coverage-summary.txt"))
        self.assertIn("src/other.c", summary)

    def test_symlinked_excluded_tsv_is_error(self):
        # a file the campaign writes under --work must not follow a
        # pre-existing symlink: excluded.tsv linked to a decoy keeps
        # the decoy's content and every target row is ERROR
        decoy = os.path.join(self.td.name, "decoy.txt")
        write_file(decoy, "keep me\n")
        os.makedirs(os.path.join(self.work, "campaign"))
        os.symlink(decoy, os.path.join(self.work, "campaign",
                                       "excluded.tsv"))
        r = self.run_campaign("clean")
        self.assertEqual(r.returncode, 2, r.stderr)
        first, rows = status_rows(self.out)
        self.assertEqual(rows["fuzz-demo"][0], "ERROR")
        self.assertIn("work file is a symlink", rows["fuzz-demo"][1])
        self.assertIn("excluded.tsv", rows["fuzz-demo"][1])
        self.assertEqual(read_text(decoy), "keep me\n")

    def test_symlinked_target_file_is_error(self):
        # same for a per-target file: metrics.tsv linked to a decoy
        # - that row is ERROR and the decoy keeps its content
        decoy = os.path.join(self.td.name, "decoy.txt")
        write_file(decoy, "keep me\n")
        tdir = os.path.join(self.work, "campaign", "demo")
        os.makedirs(tdir)
        os.symlink(decoy, os.path.join(tdir, "metrics.tsv"))
        r = self.run_campaign("clean")
        self.assertEqual(r.returncode, 2, r.stderr)
        first, rows = status_rows(self.out)
        self.assertEqual(rows["fuzz-demo"][0], "ERROR")
        self.assertIn("work file is a symlink", rows["fuzz-demo"][1])
        self.assertIn("metrics.tsv", rows["fuzz-demo"][1])
        self.assertEqual(read_text(decoy), "keep me\n")

    def test_stale_exclusion_fails(self):
        # an excluded line that is not an instrumented line is stale:
        # the row FAILs naming it, whatever else the run showed
        policy = ("[criteria.fuzz]\nno_new_path_seconds = 100\n"
                  + GROUNDS +
                  "[[criteria.fuzz.excluded]]\n"
                  'target = "demo"\n'
                  'file = "src/lib.c"\n'
                  "line = 1\n"
                  'reason = "not a real line"\n'
                  "date = 2026-12-15\n")
        r = self.run_campaign("clean", policy=policy)
        self.assertEqual(r.returncode, 1, r.stderr)
        first, rows = status_rows(self.out)
        self.assertEqual(rows["fuzz-demo"][0], "FAIL")
        self.assertIn("stale exclusion", rows["fuzz-demo"][1])
        self.assertIn("src/lib.c:1", rows["fuzz-demo"][1])

    def test_functions_restrict_the_denominator(self):
        # functions = ["demo_sum"]: only that function's lines are
        # the denominator - one function, its lines only
        toml = read_text(os.path.join(self.vav, "project.toml"))
        write_file(os.path.join(self.vav, "project.toml"),
                   toml.replace('corpus = "fuzz/demo/corpus"\n',
                                'corpus = "fuzz/demo/corpus"\n'
                                'functions = ["demo_sum"]\n'))
        r = self.run_campaign(
            "clean",
            policy="[criteria.fuzz]\nno_new_path_seconds = 100\n" + GROUNDS)
        self.assertEqual(r.returncode, 0, r.stderr)
        first, rows = status_rows(self.out)
        self.assertEqual(rows["fuzz-demo"][0], "OK", rows["fuzz-demo"])
        rec = json.loads(read_text(os.path.join(
            self.out, "records", "fuzz-demo.json")))
        metrics = rec.get("metrics", {})
        self.assertEqual(metrics.get("final_cov_functions_total"), 1)
        self.assertEqual(metrics.get("final_cov_functions_covered"), 1)
        self.assertGreater(int(metrics.get("final_cov_lines_total")), 0)

    def test_declared_function_absent_is_error(self):
        # a declared function the report does not carry is an ERROR
        # naming it - the denominator cannot be measured
        toml = read_text(os.path.join(self.vav, "project.toml"))
        write_file(os.path.join(self.vav, "project.toml"),
                   toml.replace('corpus = "fuzz/demo/corpus"\n',
                                'corpus = "fuzz/demo/corpus"\n'
                                'functions = ["no_such_fn"]\n'))
        r = self.run_campaign(
            "clean",
            policy="[criteria.fuzz]\nno_new_path_seconds = 100\n" + GROUNDS)
        self.assertEqual(r.returncode, 2, r.stderr)
        first, rows = status_rows(self.out)
        self.assertEqual(rows["fuzz-demo"][0], "ERROR")
        self.assertIn("no_such_fn", rows["fuzz-demo"][1])

    def test_coverage_build_failure_errors_targets(self):
        # CC/CXX reach only the campaign-cov build - the fuzzer and
        # replay builds name their compilers: a broken default
        # compiler fails every fuzz-<target> row
        r = self.run_campaign(
            "clean",
            env_extra={"CC": "/nonexistent-cc",
                       "CXX": "/nonexistent-cxx"})
        self.assertEqual(r.returncode, 2, r.stderr)
        first, rows = status_rows(self.out)
        self.assertEqual(rows["selfcheck"][0], "OK")
        self.assertEqual(rows["fuzz-demo"][0], "ERROR")
        self.assertIn("coverage build failed",
                      rows["fuzz-demo"][1])

    def test_real_campaign_finds_d11(self):
        # the genuine fuzzer on the sample: D11 must be found within
        # the cap. No stub on PATH here - run_engine inherits the
        # real environment.
        sample_vav = os.path.join(ROOT, "seeded-defects-sample", "vav")
        sample_tree = os.path.join(ROOT, "seeded-defects-sample",
                                   "tree")
        out = os.path.join(self.td.name, "sample-out")
        work = os.path.join(self.td.name, "sample-work")
        env = dict(os.environ)
        env["FUZZ_MAX_SECONDS"] = "45"
        env["FUZZ_JOBS"] = "1"
        env["SAN_TIMEOUT"] = "10"
        r = self.run_engine("campaign", *io_args(
            sample_tree, sample_vav, out, work), env=env)
        self.assertEqual(r.returncode, 1, r.stderr)
        first, rows = status_rows(out)
        row = rows.get("fuzz-def-fuzz", ("?", ""))
        self.assertIn(row[0], ("FINDINGS", "FAIL"), row)
        findings = read_text(os.path.join(
            out, "campaign", "def-fuzz", "findings.jsonl"))
        self.assertIn("defects/defects.c", findings)
        # the corpus coverage denominator is def_fuzz_read alone:
        # one matched function and a non-empty line count
        rec = json.loads(read_text(os.path.join(
            out, "records", "fuzz-def-fuzz.json")))
        metrics = rec.get("metrics", {})
        self.assertGreater(int(metrics.get("final_cov_lines_total", 0)),
                           0)
        self.assertEqual(metrics.get("final_cov_functions_total"), 1)
        self.assertTrue(os.path.isfile(os.path.join(
            out, "campaign", "def-fuzz", "coverage-summary.txt")))


if __name__ == "__main__":
    unittest.main()
