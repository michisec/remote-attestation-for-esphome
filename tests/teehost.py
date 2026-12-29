"""Builds the real C code of the TEE on the PC and runs it as a simulated device."""

import hashlib
import os
import subprocess

import cbor2

import bundle_tee
import devicekit
from paths import COMPONENT, ROOT

TEE = COMPONENT / "tee" / "att_service"
HOST = ROOT / "tests" / "tee_host"
FUSES = {
    n: i
    for i, n in enumerate(("usb", "usb_serial", "pad", "download", "secure_download", "soft", "crypt", "version", "sb"))
}


def build(out, main, *flags):
    # These depend on the hardware, on ESP-IDF or on mbedTLS and are simulated in tee_stubs.c.
    sources = [p for p in TEE.glob("*.c") if p.name not in ("log_shim.c", "att_boot.c", "att_hw.c", "att_sha256.c")]
    subprocess.run(
        ["gcc", "-std=gnu17", "-g", "-Wall", "-Wextra", "-Werror", "-Wno-unused-value", "-fsanitize=address,undefined",
         "-fno-sanitize-recover", f"-I{HOST / 'stubs'}", f"-I{HOST}", f"-I{TEE}", f"-I{COMPONENT}",
         *flags, *map(str, sources), str(HOST / "tee_stubs.c"), str(HOST / main), "-lcrypto", "-o", str(out)],
        check=True,
    )  # fmt: skip
    return out


def image(size, fill, name=None):
    head = bytearray(24)
    head[0], head[1], head[23] = 0xE9, 1, 1
    body = bytes(head) + (0x42000020).to_bytes(4, "little") + size.to_bytes(4, "little") + bytes([fill]) * size
    if name:  # esp_app_desc_t: magic, version, project name
        body = (
            body[:0x20]
            + (0xABCD5432).to_bytes(4, "little")
            + bytes(12)
            + b"2026.12.2".ljust(32, b"\0")
            + name.encode().ljust(32, b"\0")
            + body[0x70:]
        )
    body = body.ljust((len(body) | 15) + 1, b"\0")
    return body + hashlib.sha256(body).digest()


class TeeDevice:
    """Like sim.SimDevice, but with the real TEE code."""

    def __init__(self, tool, folder, app=None, tee=None):
        self.device_id = f"tee-{os.urandom(4).hex()}"
        self.tool, self.folder, self.fuses, self.mac = tool, folder, {}, os.urandom(6)
        self.app, self.tee = folder / "app.bin", folder / "tee.bin"
        self.app.write_bytes(app or image(300_001, 1) + b"\xff" * 5000)  # with a trailer behind the image
        self.tee.write_bytes(tee or image(100_000, 2))

    def run(self, *commands):
        fuses = [f"fuse={FUSES[k]}:{v}" for k, v in self.fuses.items()]
        sizes = [str(bundle_tee.image_end(p.read_bytes())) for p in (self.app, self.tee)]
        p = subprocess.run(
            [self.tool, self.folder / "state", self.app, sizes[0], self.tee, sizes[1], *fuses,
             f"mac={self.mac.hex()}", *commands],
            capture_output=True, text=True,
        )  # fmt: skip
        assert p.returncode == 0, p.stderr
        return [bytes.fromhex(line) for line in p.stdout.split()]

    def attest(self, nonce):
        return self.run(f"token:{nonce.hex()}")[0]

    def registration(self):
        body = devicekit.device_from_identity(self.run("identity")[0])
        return body | {"device_id": self.device_id, "secure_boot": bool(self.fuses.get("sb"))}

    def reference(self):
        return {
            "device_id": self.device_id,
            "app_hash": devicekit.image_hash(self.app),
            "tee_hash": devicekit.image_hash(self.tee),
            "version": "1",
            "required_checks": [],
            "key_storage": "development",
        }


def claims(token):
    return cbor2.loads(cbor2.loads(token)[2])
