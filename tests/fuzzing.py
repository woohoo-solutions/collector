"""Shared set-up of the property tests (tests/test_parser_fuzz.py).

hypothesis is a development-only dependency pinned in constraints/dev.txt.
Without it the property tests skip and say why; the regression tests beside
them are plain unittest and run either way.

Two profiles: the default is short and derandomised, so the suite stays
fast and a failure is the same failure on every run; NETSTATE_FUZZ=long
runs many more examples, randomised, and unlocks the tests marked
``long_fuzz``:

    NETSTATE_FUZZ=long python -m unittest tests.test_parser_fuzz

All input is synthetic: built here from documentation-space addresses,
made-up names and secrets, never taken from a device.
"""

from __future__ import annotations

import os
import unittest

try:
    from hypothesis import HealthCheck, settings
    from hypothesis import strategies as st
except ImportError:   # the suite runs without the dev tools; the properties skip
    HAVE_HYPOTHESIS = False
    st = None
else:
    HAVE_HYPOTHESIS = True
    # differing_executors: mutmut runs the suite in-process more than once, so
    # one property method meets a second TestCase instance. The properties
    # keep no state on the instance, which is what that check guards against.
    QUIET = [HealthCheck.too_slow, HealthCheck.data_too_large, HealthCheck.differing_executors]
    settings.register_profile(
        "netstate-short", max_examples=60, derandomize=True, deadline=None, database=None,
        suppress_health_check=QUIET,
    )
    settings.register_profile(
        "netstate-long", max_examples=3000, deadline=None, database=None,
        suppress_health_check=QUIET,
    )
    settings.load_profile("netstate-long" if os.environ.get("NETSTATE_FUZZ") == "long" else "netstate-short")

LONG = os.environ.get("NETSTATE_FUZZ") == "long"

requires_hypothesis = unittest.skipUnless(
    HAVE_HYPOTHESIS, "hypothesis is not installed (pip install -c constraints/dev.txt hypothesis)")
long_fuzz = unittest.skipUnless(LONG, "long fuzz run: set NETSTATE_FUZZ=long")
