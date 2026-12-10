# shellcheck shell=bash disable=SC2034
# Tool arguments and environment knobs for sw-audit. No tool versions are
# pinned: the engine uses what is on PATH and records what it found in
# logs/versions.txt. clang-tidy is the first candidate found on PATH;
# $CLANG_TIDY overrides the search.

# Tools every step may rely on: the presence check and the version loop
# in steps/versions.sh use this one list. clang-tidy is resolved
# separately through CLANG_TIDY_CANDIDATES, the sanitizer compilers
# through SAN_CC/SAN_CXX.
REQUIRED_TOOLS=(gcc g++ gcov cmake ctest make python3 nm readelf cppcheck gcovr)

# cppcheck arguments, always on: all checks including inconclusive
# ones, unix64 only; missing system includes are not reported.
CPPCHECK_ARGS=(--platform=unix64 --enable=all --inconclusive
    --suppress=missingIncludeSystem)
# Optional cppcheck arguments, appended only when the installed
# cppcheck accepts them (cppcheck_supports probes; there is no version
# query): --check-level=exhaustive exists from cppcheck 2.11.
CPPCHECK_OPT_ARGS=(--check-level=exhaustive)

# clang-tidy checks for the tidy step's audit run: the engine's own
# set, independent of the tree's .clang-tidy (the project run uses
# the tree's configuration instead).
TIDY_AUDIT_CHECKS='-*,bugprone-*,cert-*,clang-analyzer-*'

# Coverage build flags: no optimisation, with debug info.
COV_FLAGS='-O0 -g --coverage -fprofile-update=atomic'

# Sanitizer build flags for the project under test: optimisation kept
# low but frame pointers on, address+undefined sanitizers, no recovery.
SAN_FLAGS='-O1 -g -fno-omit-frame-pointer -fsanitize=address,undefined -fno-sanitize-recover=all'

# Sanitizer build flags for the probes: no optimisation, halt on error.
PROBE_SAN_FLAGS='-O0 -g -fno-omit-frame-pointer -fsanitize=address,undefined -fno-sanitize-recover=all'
# Probes built with the address sanitizer only: for p_oob both UBSan
# (bounds, object-size) and ASan fire, UBSan reports first, and with
# halt_on_error it would hide the ASan report.
PROBE_SAN_ADDR_ONLY=(p_oob)

# Probe compile flags: C17, warnings and the GCC static analyzer.
PROBE_CFLAGS=(-std=c17 -Wall -Wextra -Wpedantic -fanalyzer)

# Sanitizer compilers and run environment. SAN_LEAKS=0 disables
# LeakSanitizer - for diagnostics, to separate its failure from the rest.
SAN_CC=${SAN_CC:-gcc}
SAN_CXX=${SAN_CXX:-g++}
SAN_LEAKS=${SAN_LEAKS:-1}
SAN_ENV=("ASAN_OPTIONS=detect_leaks=$SAN_LEAKS:abort_on_error=1"
    "UBSAN_OPTIONS=print_stacktrace=1:halt_on_error=1")
# Time limit per probe or test under sanitizers: a hung binary must not
# stall the run.
SAN_TIMEOUT=${SAN_TIMEOUT:-60}
# Time limit per unit test in the plain (non-sanitizer) run.
TEST_TIMEOUT=${TEST_TIMEOUT:-300}
# Parallel jobs for builds; recorded in versions.txt.
JOBS=${JOBS:-$(nproc 2>/dev/null || echo 2)}

# AFL++ campaign knobs (the campaign command): the compilers of the
# fuzzer and replay builds, the optional per-target wall-clock cap in
# seconds (empty = no cap) and the number of targets fuzzed at a time.
# All are recorded in versions.txt for every run so the reference
# basis sees them.
FUZZ_CC=${FUZZ_CC:-afl-clang-fast}
FUZZ_CXX=${FUZZ_CXX:-afl-clang-fast++}
FUZZ_REPLAY_CC=${FUZZ_REPLAY_CC:-clang}
FUZZ_REPLAY_CXX=${FUZZ_REPLAY_CXX:-clang++}
FUZZ_MAX_SECONDS=${FUZZ_MAX_SECONDS:-}
FUZZ_JOBS=${FUZZ_JOBS:-1}

# Build inputs inherited from the caller's environment: versions.txt
# records each of these (empty when unset) plus every CMAKE_* variable,
# so the run basis sees them.
BUILD_ENV_VARS=(CC CXX CFLAGS CXXFLAGS CPPFLAGS LDFLAGS CPATH
    C_INCLUDE_PATH CPLUS_INCLUDE_PATH LIBRARY_PATH)

# clang-tidy candidates on PATH, in preference order.
if [ -n "${CLANG_TIDY:-}" ]; then
    CLANG_TIDY_CANDIDATES=("$CLANG_TIDY")
else
    CLANG_TIDY_CANDIDATES=(clang-tidy clang-tidy-21 clang-tidy-20
        clang-tidy-19 clang-tidy-18 clang-tidy-17 clang-tidy-16
        clang-tidy-15 clang-tidy-14)
fi
