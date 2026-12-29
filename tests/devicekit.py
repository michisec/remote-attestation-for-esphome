"""What attctl reads from build and device, here independently in Python. The tests compare both."""

import hashlib
import json
from pathlib import Path
import struct

import cbor2
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa

from attsim import CHECKS
from bundle_tee import image_end


def image_hash(path: Path) -> str:
    """SHA-256 over the whole image including the appended hash, without signature and TEE trailer.

    This way the value differs from the appended hash and cannot simply be copied.
    """
    data = path.read_bytes()
    return hashlib.sha256(data[: image_end(data)]).hexdigest()


def firmware(project: Path) -> dict:
    build = project / "build"
    name = json.loads((build / "project_description.json").read_text())["project_name"]
    app = build / f"{name}.bin"
    release = "\nCONFIG_SECURE_TEE_SEC_STG_MODE_RELEASE=y" in (project / f"sdkconfig.{name}").read_text()
    data = app.read_bytes()
    magic, size = struct.unpack_from("<4sI", data, 0x120)
    assert magic == b"ATTP"
    magic, checks, interval, _ = struct.unpack_from("<4s3I", data, 0x120 + size)
    assert magic == b"ATTR"
    return {
        "device_id": name,
        "app_hash": image_hash(app),
        "tee_hash": image_hash(build / "esp_tee" / "esp_tee.bin"),
        "version": app.read_bytes()[48:80].rstrip(b"\0").decode(),  # esp_app_desc_t.version
        "key_storage": "release" if release else "development",
        "required_checks": [name for bit, name in enumerate(CHECKS) if checks >> bit & 1],
        "interval_max": interval,
    }


def device_from_identity(identity: bytes) -> dict:
    """Converts the identity from the TEE ([profile, COSE_Key, ueid, oemid]) into a registration."""
    uri, key, ueid, oemid = cbor2.loads(identity)
    if key[1] == 2:
        numbers = ec.EllipticCurvePublicNumbers(int.from_bytes(key[-2]), int.from_bytes(key[-3]), ec.SECP256R1())
    else:
        numbers = rsa.RSAPublicNumbers(int.from_bytes(key[-2]), int.from_bytes(key[-1]))
    pem = numbers.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    return {"profile": uri, "ueid": ueid.hex(), "oemid": oemid.hex(), "public_key": pem.decode()}
