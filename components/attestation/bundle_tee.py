"""Prepares app and TEE for ESPHome OTA.

ESPHome OTA writes one file into the inactive app slot. The running app installs the TEE
from there (tee_update.cpp). The trailer lies behind the end of the image and changes neither the
app hash nor a signature.

  Normal case:       app | 0xFF | header | TEE image
  App too large:     app | 0xFF | header          (requires a matching TEE that is already installed)
  Separate TEE file: TEE image | 0xFF | header   (always created: esp_tee.ota.bin)

The header ends at a 64 KB boundary.
"""

import argparse
import os
from pathlib import Path
import struct
import sys

ALIGN = 0x10000
SECTOR = 0x1000
HEADER = struct.Struct("<8I32s")
BUNDLE_MAGIC = 0x42545441
IMAGE_MAGIC = 0xE9
SIGNATURE_MAGIC = 0xE7
ELF_SHA_OFFSET = 24 + 8 + 144  # image header, segment header, then esp_app_desc_t.app_elf_sha256


def image_end(data: bytes) -> int:
    """End of the image including the appended hash, without the signature block."""
    if len(data) < 24 or data[0] != IMAGE_MAGIC:
        raise ValueError("not an ESP image")
    pos = 24
    for _ in range(data[1]):
        (_, size) = struct.unpack_from("<2I", data, pos)
        pos += 8 + size
    pos = (pos | 15) + 1  # the checksum is in the last byte of a 16-byte block
    if data[23] == 1:
        pos += 32
    if pos > len(data):
        raise ValueError("image is truncated")
    return pos


def app_end(data: bytes) -> int:
    """Like image_end(), but with the signature block if there is one."""
    pos = image_end(data)
    signature = -(-pos // SECTOR) * SECTOR
    if signature < len(data) and data[signature] == SIGNATURE_MAGIC:
        pos = signature + SECTOR
    return pos


def _with_header(image: bytes, tee: bytes, bundled: bool, abi: int, layout: tuple[int, int, int, int]) -> bytes:
    boundary = -(-(len(image) + HEADER.size) // ALIGN) * ALIGN
    sha = tee[ELF_SHA_OFFSET : ELF_SHA_OFFSET + 32]
    offset, size = (boundary, len(tee)) if bundled else (0, len(tee) if image == tee else 0)
    header = HEADER.pack(BUNDLE_MAGIC, abi, offset, size, *layout, sha)
    return image.ljust(boundary - HEADER.size, b"\xff") + header + (tee if bundled else b"")


def bundle(app: bytes, tee: bytes, abi: int, layout: tuple[int, int, int, int], slot_size: int) -> bytes:
    """App file for OTA, with the TEE as long as both fit into the slot."""
    if tee[:1] != bytes([IMAGE_MAGIC]):
        raise ValueError("TEE file is not an ESP image")
    app = app[: app_end(app)]
    for bundled in (True, False):
        out = _with_header(app, tee, bundled, abi, layout)
        if len(out) <= slot_size:
            return out
    raise ValueError(f"app ({len(app)} B) does not fit into the slot ({slot_size} B)")


def tee_only(tee: bytes, abi: int, layout: tuple[int, int, int, int]) -> bytes:
    """Separate OTA file for the TEE only."""
    return _with_header(tee, tee, False, abi, layout)


def write_if_changed(path: Path, data: bytes) -> None:
    if path.exists() and path.read_bytes() == data:
        return
    tmp = path.with_suffix(".tmp")
    tmp.write_bytes(data)
    os.replace(tmp, path)


def main() -> int:
    num = lambda v: int(v, 0)  # noqa: E731
    p = argparse.ArgumentParser()
    p.add_argument("--app", type=Path, required=True)
    p.add_argument("--tee", type=Path, required=True)
    p.add_argument("--tee-ota", type=Path, required=True)
    p.add_argument("--abi", type=num, required=True)
    p.add_argument("--layout", type=num, nargs=4, required=True, metavar=("IRAM", "DRAM", "IROM", "DROM"))
    p.add_argument("--slot-size", type=num, required=True)
    p.add_argument("--tee-slot-size", type=num, required=True)
    a = p.parse_args()

    tee = a.tee.read_bytes()
    try:
        if len(tee) > a.tee_slot_size:
            raise ValueError(f"TEE ({len(tee)} B) does not fit into its slot ({a.tee_slot_size} B)")
        out = bundle(a.app.read_bytes(), tee, a.abi, tuple(a.layout), a.slot_size)
    except ValueError as err:
        print(f"attestation: {err}", file=sys.stderr)
        return 1
    write_if_changed(a.app, out)
    write_if_changed(a.tee_ota, tee_only(tee, a.abi, tuple(a.layout)))
    if out.endswith(tee):
        print(f"attestation: OTA file contains app and TEE, {len(out)} of {a.slot_size} B used")
    else:
        print(
            f"attestation: app too large to include the TEE ({len(out)} of {a.slot_size} B used).\n"
            f"attestation: if the TEE has changed, upload it first: esphome upload <yaml> --file {a.tee_ota}"
        )
    return 0


if __name__ == "__main__":
    sys.exit(main())
