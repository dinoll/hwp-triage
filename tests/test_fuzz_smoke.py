"""Short fuzz run inside the normal test suite. Longer runs: tests/fuzz/fuzz_mutate.py."""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "fuzz"))

import fuzz_mutate  # noqa: E402


def test_mutated_inputs_never_crash():
    assert fuzz_mutate.run(iterations=300, seed=1234, crash_dir=None) == 0
