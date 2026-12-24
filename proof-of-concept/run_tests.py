#!/usr/bin/env python3
"""Run the proof-of-concept tests with the standard library only.

pytest is not installed in this environment, and the test files are
plain `test_*` functions (not unittest.TestCase classes), so
`python3 -m unittest` silently runs ZERO tests — the "41/41 passing"
claim in the research logs was only verifiable with pytest, which
isn't here. This runner discovers every `test_*.py` in this directory and in
`../app/` (the local app is a front end over this core, so its tests
belong to the same suite and the same count, never a second number
nobody adds up), calls each `test_*` function, and reports a real
pass/fail count with a non-zero exit code on any failure.

TestCase classes are collected too (round 212): a module written in
unittest style used to be silently skipped by the plain-function
scan above — its tests existed, passed under unittest, and never
entered this count. Each TestCase method now runs through the real
unittest machinery (setUp/tearDown included) and counts once.

Usage:
    python3 run_tests.py            # all tests
    python3 run_tests.py -v         # also print each test name as it runs
"""

import importlib
import sys
import traceback
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent


def collect() -> list:
    sys.path.insert(0, str(HERE))
    sys.path.insert(0, str(HERE.parent / "app"))
    tests = []
    for path in sorted(HERE.glob("test_*.py")) + sorted(
            (HERE.parent / "app").glob("test_*.py")):
        module = importlib.import_module(path.stem)
        for name in sorted(dir(module)):
            if name.startswith("test_"):
                fn = getattr(module, name)
                if callable(fn) and not (
                        isinstance(fn, type)
                        and issubclass(fn, unittest.TestCase)):
                    tests.append((f"{path.stem}::{name}", fn))
        for case in _iter_test_cases(
                unittest.TestLoader().loadTestsFromModule(module)):
            tests.append((f"{path.stem}::{case.id().split('.')[-1]}",
                          _case_runner(case)))
    return tests


def _iter_test_cases(suite):
    for item in suite:
        if isinstance(item, unittest.TestSuite):
            yield from _iter_test_cases(item)
        else:
            yield item


def _case_runner(case):
    def run() -> None:
        result = unittest.TestResult()
        case.run(result)
        if not result.wasSuccessful():
            details = "".join(
                tb for _, tb in result.failures + result.errors)
            raise AssertionError(
                f"unittest case failed:\n{details}")
    return run


def main() -> int:
    verbose = "-v" in sys.argv or "--verbose" in sys.argv
    tests = collect()
    if not tests:
        print("no tests found")
        return 1
    passed, failed = 0, []
    for label, fn in tests:
        try:
            fn()
        except Exception:
            failed.append(label)
            print(f"FAIL {label}")
            traceback.print_exc()
        else:
            passed += 1
            if verbose:
                print(f"PASS {label}")
    print(f"\n{passed} passed, {len(failed)} failed, {len(tests)} total")
    if failed:
        print("failed:")
        for label in failed:
            print(f"  {label}")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
