"""ESPHome on the PC: the native API with the real TEE code behind it, see virtual_device.yaml."""

import json
import os
import shutil
import subprocess

from paths import ROOT, example_folder

PORT = 16053
API_KEY = "MDEyMzQ1Njc4OTAxMjM0NTY3ODkwMTIzNDU2Nzg5MDE="
EXAMPLE_BUILD = example_folder("esp32c6")


def local_libraries():
    """Noise library for the PC build, taken from the device build."""
    libs = ROOT / "tests" / ".esphome" / "libs"
    if not libs.exists():
        for name in ("noise-c", "libsodium"):
            shutil.copytree(EXAMPLE_BUILD / "managed_components" / f"esphome__{name}", libs / name)
        manifest = libs / "noise-c" / "library.json"
        content = json.loads(manifest.read_text())
        content.pop("dependencies")  # otherwise ESPHome looks for libsodium online
        manifest.write_text(json.dumps(content))
    return libs


class Project:
    """YAML file with build directory, as ESPHome would leave it for the virtual device."""

    def __init__(self, cli, folder, device):
        self.cli, self.folder, self.yaml = cli, folder, folder / "device.yaml"
        self.build = folder / ".esphome" / "build" / "virtual-device"
        self.yaml.write_text("api:\n  encryption:\n    key: !secret api_key\n")
        (folder / "secrets.yaml").write_text(f'api_key: "{API_KEY}"\n')
        self.file(".esphome/storage/device.yaml.json", json.dumps(
            {"name": "virtual-device", "address": "virtual-device.invalid", "build_path": "/elsewhere/build/virtual-device"}))  # fmt: skip
        self.firmware(device)

    def file(self, name, content):
        path = self.folder / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content if isinstance(content, bytes) else content.encode())

    def firmware(self, device):
        self.file(self.build / "build" / "virtual-device.bin", device.app.read_bytes())
        self.file(self.build / "build" / "esp_tee" / "esp_tee.bin", device.tee.read_bytes())

    def run(self, *args, code=0, **env):
        env = {"PATH": os.environ["PATH"], "ATTCTL_CONFIG": str(self.folder / "config.json")} | env
        p = subprocess.run([self.cli, *map(str, args)], env=env, capture_output=True, text=True, timeout=60)
        assert p.returncode == code, p.stdout + p.stderr
        return p.stdout + p.stderr
