"""bundle_tee.py: structure of the OTA trailer."""

import struct

import pytest

import bundle_tee as b

LAYOUT = (0xB000, 0x5000, 0x20000, 0x10000)


def image(size: int, fill: int) -> bytes:
    header = bytearray(24)
    header[0], header[1], header[23] = b.IMAGE_MAGIC, 1, 1
    body = bytes(header) + struct.pack("<2I", 0x42000020, size) + bytes([fill]) * size
    return body.ljust((len(body) | 15) + 1, b"\0") + b"\xaa" * 32


def parse(data: bytes, boundary: int):
    return b.HEADER.unpack_from(data, boundary - b.HEADER.size)


SLOT = 0x180000
APP, TEE = image(1000, 1), image(500, 2)
SHA = TEE[b.ELF_SHA_OFFSET : b.ELF_SHA_OFFSET + 32]


def test_bundle_layout():
    out = b.bundle(APP, TEE, 7, LAYOUT, SLOT)
    assert out.startswith(APP)
    assert out[b.ALIGN :] == TEE
    assert parse(out, b.ALIGN) == (b.BUNDLE_MAGIC, 7, b.ALIGN, len(TEE), *LAYOUT, SHA)


def test_app_that_leaves_no_room_for_the_tee():
    app = image(b.ALIGN + 100, 1)
    out = b.bundle(app, TEE, 7, LAYOUT, 2 * b.ALIGN)
    assert len(out) == 2 * b.ALIGN and out.startswith(app)
    assert parse(out, 2 * b.ALIGN) == (b.BUNDLE_MAGIC, 7, 0, 0, *LAYOUT, SHA)
    with pytest.raises(ValueError, match="does not fit"):
        b.bundle(app, TEE, 7, LAYOUT, b.ALIGN)


def test_tee_only_file():
    out = b.tee_only(TEE, 7, LAYOUT)
    assert len(out) == b.ALIGN and out.startswith(TEE)
    assert parse(out, b.ALIGN) == (b.BUNDLE_MAGIC, 7, 0, len(TEE), *LAYOUT, SHA)


def test_bundle_is_idempotent_and_replaces_old_tee():
    first = b.bundle(APP, TEE, 7, LAYOUT, SLOT)
    assert b.bundle(first, TEE, 7, LAYOUT, SLOT) == first
    other = image(300, 3)
    assert b.bundle(first, other, 7, LAYOUT, SLOT) == b.bundle(APP, other, 7, LAYOUT, SLOT)


def test_header_moves_to_next_page_if_no_room():
    app = image(b.ALIGN - 24 - 8 - 32 - 16, 1)
    assert b.ALIGN - b.HEADER.size < len(app) <= b.ALIGN
    assert parse(b.bundle(app, TEE, 7, LAYOUT, SLOT), 2 * b.ALIGN)[0] == b.BUNDLE_MAGIC


def test_signature_block_is_kept():
    signed = APP.ljust(b.SECTOR, b"\xff") + bytes([b.SIGNATURE_MAGIC]) + b"\x02" * (b.SECTOR - 1)
    assert b.app_end(signed) == 2 * b.SECTOR
    assert b.image_end(signed) == len(APP)
    assert b.bundle(signed, TEE, 7, LAYOUT, SLOT).startswith(signed)


@pytest.mark.parametrize("data", [b"", b"\0" * 100, APP[:200]])
def test_bad_app_is_rejected(data):
    with pytest.raises(ValueError):
        b.bundle(data, TEE, 7, LAYOUT, SLOT)


def test_bad_tee_is_rejected():
    with pytest.raises(ValueError):
        b.bundle(APP, b"\0" * 100, 7, LAYOUT, SLOT)
