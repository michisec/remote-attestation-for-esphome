"""Fixtures that several test files share. Their helpers are in goverifier.py, teehost.py and virtualdevice.py."""

import os
import shutil
import socket
import subprocess
import sys
import time

import pytest

import bundle_tee
from goverifier import Verifier
from paths import ROOT, VERIFIER
from teehost import TeeDevice, build, image
from virtualdevice import PORT, Project, local_libraries


def build_verifier(out, package):
    if not VERIFIER.exists():
        pytest.fail(
            f"the verifier is missing: clone remote-attestation-verifier to {VERIFIER} or set ATT_VERIFIER_REPO"
        )
    subprocess.run(["go", "build", "-o", str(out), package], cwd=VERIFIER, check=True)
    return out


@pytest.fixture(scope="session")
def binary(tmp_path_factory):
    return build_verifier(tmp_path_factory.mktemp("bin") / "verifier", ".")


@pytest.fixture(scope="module")
def verifier(binary, tmp_path_factory):
    v = Verifier(binary, tmp_path_factory.mktemp("db") / "v.db")
    yield v
    v.stop()


@pytest.fixture(scope="session")
def cddl(tmp_path_factory):
    gems = subprocess.run(["ruby", "-e", "puts Gem.user_dir"], capture_output=True, text=True).stdout.strip()
    tool = shutil.which("cddl") or shutil.which("cddl", path=f"{gems}/bin")
    if not tool:
        pytest.fail("the cddl tool is missing: gem install cddl:0.12.14")
    path = tmp_path_factory.mktemp("cddl") / "token.cbor"

    def valid(token: bytes) -> bool:
        path.write_bytes(token)
        p = subprocess.run([tool, str(ROOT / "docs" / "token.cddl"), "validate", str(path)], capture_output=True)
        return p.returncode == 0

    return valid


@pytest.fixture(scope="session")
def tools(tmp_path_factory):
    d = tmp_path_factory.mktemp("tee")
    return build(d / "att_host", "att_host.c"), build(d / "services", "test_services.c")


@pytest.fixture(scope="session")
def cli(tmp_path_factory):
    return build_verifier(tmp_path_factory.mktemp("cli") / "attctl", "./cmd/attctl")


@pytest.fixture
def virtual(tools, tmp_path):
    config = ROOT / "tests" / "virtual_device.yaml"
    p = subprocess.run([sys.executable, "-m", "esphome", "-s", "libs", str(local_libraries()), "compile", str(config)],
                       capture_output=True, text=True)  # fmt: skip
    assert p.returncode == 0, p.stdout[-2000:]
    program = next((ROOT / "tests" / ".esphome" / "build" / "virtual-device").rglob("program"))
    device = TeeDevice(tools[0], tmp_path, app=image(300_001, 1, "virtual-device") + b"\xff" * 5000)
    device.device_id = "virtual-device"
    args = [tools[0], tmp_path / "state"]
    for path in (device.app, device.tee):
        args += [path, bundle_tee.image_end(path.read_bytes())]
    env = os.environ | {"ATT_HOST": " ".join(map(str, args)), "HOME": str(tmp_path)}
    process = subprocess.Popen([program], env=env, cwd=tmp_path, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    for _ in range(100):
        try:
            socket.create_connection(("127.0.0.1", PORT), 0.1).close()
            break
        except OSError:
            time.sleep(0.05)
    device.process = process
    yield device
    process.kill()
    process.wait()


@pytest.fixture
def project(cli, tmp_path_factory, virtual):
    return Project(cli, tmp_path_factory.mktemp("project"), virtual)
