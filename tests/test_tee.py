"""The real C code of the TEE, built on the PC: services, tokens and end to end against the verifier."""

import json
import subprocess

import cbor2
from cryptography.hazmat.primitives.asymmetric import ec
import pytest

import attsim as sim
import devicekit
from goverifier import ADMIN
from paths import CHIP_FLAGS, EXAMPLES, example_folder
from teehost import TeeDevice, build, claims


@pytest.fixture
def device(tools, tmp_path):
    return TeeDevice(tools[0], tmp_path)


def test_services_reject_bad_input(tools):
    p = subprocess.run([tools[1]], capture_output=True, text=True)
    assert p.returncode == 0, p.stdout + p.stderr


def test_end_to_end(verifier, device):
    verifier.enroll(device)
    result, codes = verifier.verify(device, device.attest(verifier.nonce(device)))
    assert result == "warning"  # not hardened, runtime checks are missing
    assert codes == {"check_not_enabled", "secure_boot_off", "debug_enabled", "key_storage", "flash_encryption_off"}


def test_several_requests_in_one_boot(verifier, device):
    verifier.enroll(device)
    nonces = [verifier.nonce(device) for _ in range(3)]
    for token in device.run(*(f"token:{n.hex()}" for n in nonces)):
        assert verifier.verify(device, token)[0] == "warning"
    # then a restart
    assert verifier.verify(device, device.attest(verifier.nonce(device)))[0] == "warning"


@pytest.mark.parametrize("target, code", [("app", "unknown_app"), ("tee", "unknown_tee")])
def test_changed_flash_is_detected(verifier, device, target, code):
    verifier.enroll(device)
    path = getattr(device, target)
    data = bytearray(path.read_bytes())
    data[50_000] ^= 1  # the appended hash stays unchanged
    path.write_bytes(data)
    result, codes = verifier.verify(device, device.attest(verifier.nonce(device)))
    assert result == "untrusted" and code in codes


def test_token_matches_cddl_and_encoding(cddl, device):
    device.fuses = {"version": 3}
    for token in device.run(*[f"token:{bytes(32).hex()}"] * 3):
        assert cddl(token)
        outer = cbor2.loads(token)
        assert cbor2.dumps([outer[0], {}, outer[2], outer[3]], canonical=True) == token
        assert cbor2.dumps(claims(token), canonical=True) == outer[2]
        assert cbor2.dumps(cbor2.loads(outer[0]), canonical=True) == outer[0]


def test_c_and_python_encode_identically(device):
    """The same inputs give the same payload bytes in the TEE and in the simulator."""
    token = device.attest(bytes(range(32)))
    c = claims(token)
    twin = sim.SimDevice(ueid=c[256], oemid=c[258], secure_boot=False, debug_status=0, flash_encryption=False,
                         results=dict.fromkeys(sim.CHECKS, sim.ABSENT))  # fmt: skip
    twin.bootseed = c[268]
    twin.measure()
    expected = twin.claims(bytes(range(32)))
    expected[273] = [
        [295, sim.component("app", bytes.fromhex(devicekit.image_hash(device.app)))],
        [295, sim.component("tee", bytes.fromhex(devicekit.image_hash(device.tee)))],
    ]
    assert cbor2.loads(token)[2] == sim.encode(expected)


def test_identity_is_permanent(device):
    first = device.run("identity")[0]
    assert device.run("identity")[0] == first
    uri, key, ueid, oemid = cbor2.loads(first)
    assert (uri, key[1], key[-1], ueid, len(oemid)) == (sim.ES256.uri, 2, 1, b"\x02" + device.mac, 16)
    ec.EllipticCurvePublicNumbers(int.from_bytes(key[-2]), int.from_bytes(key[-3]), ec.SECP256R1()).public_key()


def test_ueid_survives_a_flash_erase(verifier, device):
    """RFC 9711, section 4.2.1.1: it must not change. The key does, so the device must be registered again."""
    verifier.enroll(device)
    _, key, ueid, _ = cbor2.loads(device.run("identity")[0])
    (device.folder / "state").unlink()
    _, new_key, new_ueid, _ = cbor2.loads(device.run("identity")[0])
    assert (new_ueid, new_key != key) == (ueid, True)
    assert verifier.verify(device, device.attest(verifier.nonce(device))) == ("untrusted", {"unknown_key"})
    assert verifier.post("/devices", device.registration() | {"replace": True}, ADMIN)[0] == 201
    assert verifier.verify(device, device.attest(verifier.nonce(device)))[0] == "warning"


def test_bootseed_stays_the_same_until_a_restart(device):
    first, second = (claims(t)[268] for t in device.run(*[f"token:{bytes(32).hex()}"] * 2))
    assert first == second != claims(device.attest(bytes(32)))[268]


@pytest.mark.parametrize(
    "fuses, expected",
    [
        ({}, (False, 0, False, 0)),
        ({"sb": 1, "usb": 1, "pad": 1, "secure_download": 1, "crypt": 1, "version": 5}, (True, 4, True, 5)),
        ({"usb_serial": 1, "pad": 1, "download": 1, "crypt": 3}, (False, 4, True, 0)),
        ({"usb": 1, "pad": 1}, (False, 1, False, 0)),  # download mode open
        ({"usb": 1, "soft": 1}, (False, 1, False, 0)),
        ({"usb": 1, "soft": 2, "crypt": 2}, (False, 0, False, 0)),  # an even number means: active again
        ({"pad": 1, "download": 1}, (False, 0, False, 0)),  # USB JTAG open
    ],
)
def test_hardening_claims(device, fuses, expected):
    device.fuses = fuses
    c = claims(device.attest(bytes(32)))
    assert (c[262], c[263], c[-70001], c[-70002]) == expected


@pytest.mark.parametrize("chip", ["esp32c5", "esp32h2"])
def test_hardening_claims_without_usb_serial(tmp_path, chip):
    """ESP-IDF does not know DIS_USB_SERIAL_JTAG on these chips, only DIS_USB_JTAG counts there."""
    tool = build(tmp_path / "att_host", "att_host.c", *CHIP_FLAGS[chip])
    device = TeeDevice(tool, tmp_path)
    for usb, expected in (("usb_serial", 0), ("usb", 4)):
        device.fuses = {usb: 1, "pad": 1, "download": 1}
        assert claims(device.attest(bytes(32)))[263] == expected


@pytest.mark.parametrize("chip", EXAMPLES)
def test_real_firmware_images(tools, tmp_path, verifier, chip):
    """Real built images: the hash from the TEE code matches what attctl registers."""
    folder = example_folder(chip)
    if not (folder / "build" / "firmware.ota.bin").exists():
        pytest.skip("example is not built")
    device = TeeDevice(tools[0], tmp_path, (folder / "build" / "firmware.ota.bin").read_bytes(),
                       (folder / "build" / "esp_tee" / "esp_tee.bin").read_bytes())  # fmt: skip
    assert verifier.post("/devices", device.registration(), ADMIN)[0] == 201
    body = devicekit.firmware(folder)
    assert (body["required_checks"], body["interval_max"]) == (["iram", "mmu", "tasks", "vtables"], 120)
    body |= {"device_id": device.device_id, "required_checks": [], "interval_max": 0}
    assert verifier.post("/reference-values", body, ADMIN)[0] == 201, json.dumps(body)
    assert verifier.verify(device, device.attest(verifier.nonce(device)))[0] == "warning"
