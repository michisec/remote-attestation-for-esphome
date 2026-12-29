"""These files belong to the verifier. The copies here must not drift away from it."""

import pytest

from paths import ROOT, VERIFIER


@pytest.mark.skipif(not VERIFIER.exists(), reason="no checkout of the verifier")
@pytest.mark.parametrize("name", ["docs/token.cddl", "tests/attsim.py", "tests/goverifier.py"])
def test_same_as_in_the_verifier(name):
    assert (ROOT / name).read_text() == (VERIFIER / name).read_text()
