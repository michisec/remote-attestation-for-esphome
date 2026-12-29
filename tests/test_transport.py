"""The whole path with attctl: verifier -> encrypted ESPHome API -> TEE code -> event -> verifier."""

import json
import os
import shutil
import subprocess
import time
import urllib.error
import urllib.request

import pytest

import bundle_tee
import devicekit
from goverifier import ADMIN, free_port
from paths import DASHBOARD, ROOT
from virtualdevice import API_KEY, EXAMPLE_BUILD, PORT

EXAMPLE = ROOT / "examples" / "esp32c6.yaml"

pytestmark = pytest.mark.skipif(not EXAMPLE_BUILD.exists(), reason="example is not built")


def flip(path):
    data = bytearray(path.read_bytes())
    data[50_000] ^= 1
    path.write_bytes(data)


def test_enroll_and_check(verifier, virtual, project):
    host = f"127.0.0.1:{PORT}"
    assert "attctl setup" in project.run("check", project.yaml, "--host", host, code=1)
    assert "Saved to" in project.run("setup", "--verifier", verifier.url, "--token", ADMIN)
    assert "not registered" in project.run("check", project.yaml, "--host", host, code=1)
    out = project.run("enroll", project.yaml, "--host", host)
    assert "valid, with limitations" in out and "Secure Boot is not active" in out
    # address, verifier and token are saved
    assert "valid" in project.run("check", project.yaml)
    assert "--replace" in project.run("enroll", project.yaml, code=1)
    assert "valid" in project.run("enroll", project.yaml, "--replace")
    flip(virtual.app)
    assert "NOT TRUSTED" in project.run("check", project.yaml, code=1)


def test_without_own_verifier(virtual, project):
    host = ("--host", f"127.0.0.1:{PORT}")
    assert "valid, with limitations" in project.run("test", project.yaml, *host)
    flip(virtual.tee)
    assert "Unknown TEE hash" in project.run("test", project.yaml, *host, code=1)


def test_connection_problems(project):
    host = ("--host", f"127.0.0.1:{PORT}")
    wrong = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
    assert "API key does not match" in project.run("test", project.yaml, *host, code=1, ESPHOME_API_KEY=wrong)
    assert "no connection to virtual-device.invalid" in project.run("test", project.yaml, code=1)
    project.yaml.write_text("api:\n")
    assert "--insecure" in project.run("test", project.yaml, *host, code=1)
    assert "requires encryption" in project.run("test", project.yaml, *host, "--insecure", code=1)
    project.yaml.write_text("api: {encryption: {key: !secret api_key}}\n")
    stored = project.folder / ".esphome/storage/device.yaml.json"
    stored.write_text(stored.read_text().replace('"name": "virtual-device"', '"name": "other"'))
    shutil.copy(project.build / "build" / "virtual-device.bin", project.build / "build" / "other.bin")
    assert '"virtual-device" answers at 127.0.0.1:16053, expected "other"' in project.run(
        "test", project.yaml, *host, code=1
    )


def test_deploy(verifier, virtual, project):
    """Order: build, register, upload, check. 'esphome' is a script here that installs the new firmware."""
    project.run("setup", "--verifier", verifier.url, "--token", ADMIN)
    project.run("enroll", project.yaml, "--replace", "--host", f"127.0.0.1:{PORT}")
    new = project.folder / "new.bin"
    new.write_bytes(virtual.app.read_bytes())
    flip(new)
    tools_dir = project.folder / "bin"
    log = project.folder / "log"
    project.file(
        "bin/esphome",
        f"""#!/bin/sh
echo "$@" >> {log}
if [ "$1" = compile ]; then cp {new} {project.build}/build/virtual-device.bin; fi
if [ "$1" = upload ]; then cp {new} {virtual.app}; fi
""",
    )
    (tools_dir / "esphome").chmod(0o755)
    path = f"{tools_dir}:{os.environ['PATH']}"
    out = project.run("deploy", project.yaml, "--replace", PATH=path)
    assert "valid, with limitations" in out and "Older firmware is no longer allowed" in out
    assert log.read_text().splitlines() == [f"compile {project.yaml}", f"upload {project.yaml} --device 127.0.0.1"]
    flip(virtual.app)  # back to the old firmware
    assert "Unknown app hash" in project.run("check", project.yaml, code=1)


def test_reads_real_build(cli, tmp_path):
    """attctl and the independent Python version read the same from the real build."""
    p = subprocess.run([cli, "firmware", EXAMPLE, "--dry-run"], capture_output=True, text=True,
                       env={"ATTCTL_CONFIG": str(tmp_path / "c")})  # fmt: skip
    assert p.returncode == 0, p.stderr
    assert json.loads(p.stdout) == devicekit.firmware(EXAMPLE_BUILD) | {"replace": False}


def test_wrong_firmware_is_untrusted(project):
    """The registered firmware is not the one running on the device."""
    flip(project.build / "build" / "virtual-device.bin")
    flip(project.build / "build" / "esp_tee" / "esp_tee.bin")
    assert "are unknown" in project.run("test", project.yaml, "--host", f"127.0.0.1:{PORT}", code=1)


@pytest.fixture
def dashboard(tmp_path_factory, verifier):
    """Dashboard server with the built UI, connected to the verifier."""
    if not (DASHBOARD / "web/dist/index.html").exists():
        pytest.skip(f"UI is not built: npm ci && npm run build in {DASHBOARD / 'web'}, or set ATT_DASHBOARD_REPO")
    out = tmp_path_factory.mktemp("dashboard") / "dashboard"
    subprocess.run(["go", "build", "-o", str(out), "."], cwd=DASHBOARD, check=True)
    address = f"127.0.0.1:{free_port()}"
    process = subprocess.Popen(
        [out], env={"DASH_VERIFIER": verifier.url, "DASH_LISTEN": address}, stderr=subprocess.DEVNULL
    )
    for _ in range(100):
        try:
            urllib.request.urlopen(f"http://{address}")
            break
        except OSError:
            time.sleep(0.05)
    yield f"http://{address}/api"
    process.kill()
    process.wait()


def request(url, body=None, token=ADMIN):
    headers = {"Authorization": f"Bearer {token}"} if token else {}
    data = body if body is None or isinstance(body, bytes) else json.dumps(body).encode()
    try:
        with urllib.request.urlopen(urllib.request.Request(url, data, headers), timeout=30) as r:
            return r.status, json.load(r)
    except urllib.error.HTTPError as e:
        return e.code, json.load(e)


def overview(dashboard, name="virtual-device"):
    status, answer = request(f"{dashboard}/devices", token=None)  # reading works without a token
    assert status == 200
    return next(d for d in answer["devices"] if d["device_id"] == name)


def ota_file(device):
    """firmware.ota.bin for the virtual device: app and TEE in one file."""
    return bundle_tee.bundle(device.app.read_bytes(), device.tee.read_bytes(), 1, (0, 0, 0, 0), 1 << 20)


def test_dashboard_needs_token(dashboard):
    for path in ("login", "enroll", "check", "learn", "firmware"):
        for token in (None, "wrong"):
            assert request(f"{dashboard}/{path}", {}, token)[0] == 401, path
    assert request(f"{dashboard}/login", {})[0] == 200


def test_dashboard_enrolls_and_registers(dashboard, virtual, verifier):
    target = {"address": f"127.0.0.1:{PORT}", "api_key": API_KEY}
    assert request(f"{dashboard}/enroll", target | {"replace": True}) == (200, {"device_id": "virtual-device"})
    assert request(f"{dashboard}/enroll", target)[0] == 409
    status, answer = request(f"{dashboard}/firmware?replace=1", ota_file(virtual))
    assert status == 200, answer
    assert (answer["device_id"], answer["version"]) == ("virtual-device", "2026.12.2")
    assert (answer["app_hash"], answer["tee_hash"]) == (
        devicekit.image_hash(virtual.app),
        devicekit.image_hash(virtual.tee),
    )
    assert request(f"{dashboard}/check", target)[1]["result"] == "warning"
    device = overview(dashboard)
    assert device["results"][0]["result"] == "warning" and len(device["firmware"]) == 1
    # A made-up token shows up as rejected, not as a result of the device
    verifier.post("/verify", {"device_id": "virtual-device", "token": "AAAA"})
    assert [r["result"] for r in overview(dashboard)["results"][:2]] == ["rejected", "warning"]


def test_dashboard_takes_firmware_from_device(dashboard, virtual, verifier):
    target = {"address": f"127.0.0.1:{PORT}", "api_key": API_KEY}
    assert request(f"{dashboard}/enroll", target | {"replace": True})[0] == 200
    for f in overview(dashboard)["firmware"]:  # left over from other tests
        body = {"device_id": "virtual-device", "app_hash": f["app_hash"], "tee_hash": f["tee_hash"]}
        urllib.request.urlopen(urllib.request.Request(f"{verifier.url}/reference-values", json.dumps(body).encode(),
                               {"Authorization": f"Bearer {ADMIN}"}, method="DELETE"))  # fmt: skip
    assert request(f"{dashboard}/learn", target) == (200, {"device_id": "virtual-device"})
    (f,) = overview(dashboard)["firmware"]
    assert (f["source"], f["version"]) == ("device", "2026.12.2")
    assert (f["app_hash"], f["tee_hash"]) == (devicekit.image_hash(virtual.app), devicekit.image_hash(virtual.tee))
    status, answer = request(f"{dashboard}/check", target)
    assert answer["result"] == "warning", answer
    assert "reference_from_device" in {r["code"] for r in answer["reasons"]}


def test_dashboard_firmware_files(dashboard):
    build = EXAMPLE_BUILD / "build"
    app = (build / "attestation-demo.bin").read_bytes()
    # readable, but the device for it is not enrolled
    for name in ("firmware.ota.bin", "firmware.factory.bin"):
        assert request(f"{dashboard}/firmware", (build / name).read_bytes())[0] == 404, name
        status, answer = request(f"{dashboard}/firmware?device=virtual-device", (build / name).read_bytes())
        assert status == 422 and "belongs to attestation-demo" in answer["error"]
    for body, text in (
        (b"x" * 1000, "not an ESPHome firmware file"),
        (b"", "not an ESPHome firmware file"),
        (app[: bundle_tee.image_end(app)], "no attestation in this file"),
        ((build / "esp_tee.ota.bin").read_bytes(), "no attestation in this file"),
    ):
        status, answer = request(f"{dashboard}/firmware", body)
        assert status == 422 and text in answer["error"], answer
