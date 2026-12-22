"""Run the normal discovery suite, requiring evidence integration coverage in CI."""

import sys
import unittest


class RequiredEvidence(unittest.TextTestResult):
    ran_evidence = False

    def startTest(self, test):
        super().startTest(test)
        if test.id().startswith("test_evidence.Evidence."):
            self.ran_evidence = True


if __name__ == "__main__":
    suite = unittest.defaultTestLoader.discover("tests")
    result = unittest.TextTestRunner(verbosity=2, resultclass=RequiredEvidence).run(suite)
    for test, reason in result.skipped:
        # Class skips have IDs like "setUpClass (test_evidence.Evidence)".
        if test.id().startswith("test_evidence.") or "(test_evidence." in test.id():
            sys.exit(f"Required evidence coverage skipped: {test.id()} ({reason})")
    if not result.ran_evidence:
        sys.exit("No evidence integration tests ran.")
    sys.exit(0 if result.wasSuccessful() else 1)
