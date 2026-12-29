"""These files belong to the verifier. The copies here must not drift away from it."""

import pytest

from paths import ROOT, VERIFIER


@pytest.mark.skipif(not VERIFIER.exists(), reason="no checkout of the verifier")
@pytest.mark.parametrize(
    ("copy", "original"),
    [
        ("docs/token.cddl", "docs/eat-profile/token.cddl"),
        ("tests/attsim.py", "tests/attsim.py"),
        ("tests/goverifier.py", "tests/goverifier.py"),
    ],
)
def test_same_as_in_the_verifier(copy, original):
    assert (ROOT / copy).read_text() == (VERIFIER / original).read_text()
