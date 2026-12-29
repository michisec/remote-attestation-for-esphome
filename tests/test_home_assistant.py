"""Real Home Assistant with the real ESPHome integration, a virtual device and the Go verifier.

Needs remote-attestation-homeassistant next to this repository and an environment with homeassistant (Python 3.14):
HA_PYTHON=/path/to/python pytest tests/test_home_assistant.py
"""

import json
import os
import subprocess

import pytest

from goverifier import ADMIN
from paths import INTEGRATION
from virtualdevice import API_KEY, PORT

HA = os.environ.get("HA_PYTHON")


@pytest.mark.skipif(not HA, reason="HA_PYTHON is not set")
def test_home_assistant(verifier, virtual, project, tmp_path_factory):
    project.run("setup", "--verifier", verifier.url, "--token", ADMIN)
    assert "registered" in project.run("enroll", project.yaml, "--host", f"127.0.0.1:{PORT}")
    config = tmp_path_factory.mktemp("ha")
    args = [config, verifier.url, PORT, virtual.app, virtual.process.pid, API_KEY]
    p = subprocess.run(
        [HA, INTEGRATION / "tests_ha" / "e2e.py", *map(str, args)], capture_output=True, text=True, timeout=600
    )
    lines = [line for line in p.stdout.splitlines() if line.startswith("RESULT ")]
    assert lines, p.stdout[-2000:] + p.stderr[-6000:]
    out = json.loads(lines[0][7:])

    assert out["same_device"]
    # Not hardened and without runtime checks: valid, but not trusted
    for step in ("first", "again"):
        assert (out[step]["trusted"], out[step]["status"]) == ("off", "warning")
        assert "secure_boot_off" in out[step]["codes"]
    assert out["again"]["last_check"] >= out["first"]["last_check"]
    assert out["tampered"]["status"] == "untrusted" and "unknown_app" in out["tampered"]["codes"]
    assert (out["offline"]["trusted"], out["offline"]["status"]) == ("off", "no_response")
    assert out["offline"]["last_check"] == out["tampered"]["last_check"]
