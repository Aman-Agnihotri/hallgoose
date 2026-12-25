"""Run the normal discovery suite, requiring evidence integration coverage in CI."""

import argparse
import sys
import unittest

SLOW_TESTS = (
    "test_adapters.EveryCaseThroughEveryWrapper.test_wrappers_agree_with_the_engine",
    "test_policy_cases.PolicyCases.test_cases_through_the_cli",
)


class RequiredEvidence(unittest.TextTestResult):
    ran_evidence = False

    def startTest(self, test):
        super().startTest(test)
        if test.id().startswith("test_evidence.Evidence."):
            self.ran_evidence = True


def flatten_tests(suite):
    """Return all unittest.TestCase leaves from a suite in discovery order."""
    if isinstance(suite, unittest.TestCase):
        return [suite]
    tests = []
    for item in suite:
        tests.extend(flatten_tests(item))
    return tests


def partition_tests(all_tests, slow_ids=SLOW_TESTS):
    """Validate and partition discovered tests into (core_tests, slow_tests)."""
    if not all_tests:
        raise ValueError("Discovered test suite is empty.")

    failed = [t.id() for t in all_tests if t.id().startswith("unittest.loader._FailedTest")]
    if failed:
        raise ValueError(f"Test discovery failed: {', '.join(failed)}")

    seen = set()
    duplicates = []
    for test_id in slow_ids:
        if test_id in seen:
            duplicates.append(test_id)
        seen.add(test_id)
    if duplicates:
        raise ValueError(f"Duplicate slow test ID(s): {', '.join(duplicates)}")

    discovered_ids = {t.id() for t in all_tests}
    missing = [test_id for test_id in slow_ids if test_id not in discovered_ids]
    if missing:
        raise ValueError(f"Slow test ID(s) not found in discovered suite: {', '.join(missing)}")

    slow_set = set(slow_ids)
    slow_tests = [t for t in all_tests if t.id() in slow_set]
    core_tests = [t for t in all_tests if t.id() not in slow_set]

    if len(slow_tests) != len(slow_ids):
        raise ValueError(f"Expected {len(slow_ids)} slow test(s), matched {len(slow_tests)}.")
    if not core_tests:
        raise ValueError("Core test partition is empty.")
    if len(core_tests) + len(slow_tests) != len(all_tests):
        raise ValueError("Test partition counts do not sum to total.")

    return core_tests, slow_tests


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--group",
        choices=("all", "core", "slow"),
        default="all",
        help="Subset of discovered tests to run (default: all).",
    )
    args = parser.parse_args(argv)
    group = args.group

    suite = unittest.defaultTestLoader.discover("tests")
    all_tests = flatten_tests(suite)
    try:
        core_tests, slow_tests = partition_tests(all_tests)
    except ValueError as exc:
        sys.exit(str(exc))

    if group == "all":
        selected = all_tests
    elif group == "core":
        selected = core_tests
    else:
        selected = slow_tests
    if not selected:
        sys.exit(f"No tests selected for group {group!r}.")

    print(
        f"run_ci: group={group} selected={len(selected)} "
        f"(core={len(core_tests)} + slow={len(slow_tests)} = total={len(all_tests)})",
        flush=True,
    )

    result = unittest.TextTestRunner(verbosity=2, resultclass=RequiredEvidence).run(
        unittest.TestSuite(selected)
    )
    if group == "slow":
        if result.skipped:
            skipped_ids = ", ".join(test.id() for test, _ in result.skipped)
            sys.exit(f"Slow test group must not skip any test: {skipped_ids}")
        if result.testsRun != len(selected):
            sys.exit(f"Expected {len(selected)} slow tests to run, but ran {result.testsRun}.")
    else:
        for test, reason in result.skipped:
            # Class skips have IDs like "setUpClass (test_evidence.Evidence)".
            if test.id().startswith("test_evidence.") or "(test_evidence." in test.id():
                sys.exit(f"Required evidence coverage skipped: {test.id()} ({reason})")
        if not result.ran_evidence:
            sys.exit("No evidence integration tests ran.")
        if result.testsRun == 0:
            sys.exit("No tests ran.")
    sys.exit(0 if result.wasSuccessful() else 1)


if __name__ == "__main__":
    main()
