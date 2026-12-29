"""Runtime checks: real TEE code against simulated memory of the real firmware.

The memory is built from the ELF: code and data, plus FreeRTOS lists and the vtable pointers that the
constructors set on the device. Each test changes exactly one thing.
"""

import copy
from itertools import pairwise
import struct
import subprocess

import cbor2
import pytest

import build_policy as bp
import devicekit
from goverifier import ADMIN
from paths import CHIP_FLAGS, COMPONENT, EXAMPLES, example_folder
from teehost import HOST, TeeDevice, build, claims

# RAM of the REE: right behind the TEE up to the end, as in tee_host/host.h
RAM = {"esp32c5": (0x4080C400, 0x40860000), "esp32c6": (0x4080B400, 0x40880000), "esp32h2": (0x4080B400, 0x40850000)}
CODE = 0x42030100  # somewhere in the flash code
STACK = 1024
IRAM, MMU, TASKS, VTABLES = range(4)


class Memory:
    def __init__(self, chip):
        self.chip, self.build = chip, example_folder(chip) / "build"
        self.base, end = RAM[chip]
        self.image = bp.Image((self.build / f"{EXAMPLES[chip]}.elf").open("rb"))
        self.arrays = bp.component_arrays(self.image)
        self.policy = self.image.read(self.image.address("att_policy"), self.image.symbol("att_policy")["st_size"])
        self.fields = bp.HEADER.unpack_from(self.policy)
        assert self.fields[2] == self.base, "size of the TEE has changed"
        self.data = bytearray(end - self.base)
        for section in self.image.elf.iter_sections():
            start = section["sh_addr"]
            if section["sh_type"] == "SHT_PROGBITS" and self.base <= start < end:
                self.data[start - self.base : start - self.base + section["sh_size"]] = section.data()
        self.free = end - 0x10000
        self.vptrs = bp.objects(self.image)
        for address, value in self.vptrs.items():
            self.write(address, value)
        # At boot the TEE enters its interrupt handler
        self.write(self.image.address("esp_tee_app_config") + 24, 0x40800712)
        self.write(self.image.address("s_intr_handlers") + 8 * 5, CODE)
        self.write(self.image.address("s_intr_handlers") + 8 * 6, 0x40012345)  # ROM
        (components, _), (looping, _) = self.arrays
        for i, address in enumerate(sorted(self.vptrs)[:3]):
            self.write(components + 4 * i, address)
            self.write(looping + 4 * i, address)
        self.stack_end, self.lists = bp.freertos(self.image)
        for address in self.lists:
            self.write(address, 0, address + 8, 0xFFFFFFFF, address + 8, address + 8)
        names = {v: k for k, v in bp.task_entries(self.image, ()).items()}
        radio = "ppTask" if "ppTask" in names else bp.KNOWN_TASKS[-1]  # Wi-Fi or Thread
        for where, name in (
            (1, "loop_task"),
            (0, "prvIdleTask"),
            (-5, "timer_task"),
            (-5, "tcpip_thread"),
            (-1, radio),
        ):
            self.add_task(self.lists[where], names[name])

    def write(self, address, *words):
        struct.pack_into(f"<{len(words)}I", self.data, address - self.base, *words)

    def read(self, address):
        return struct.unpack_from("<I", self.data, address - self.base)[0]

    def allocate(self, size):
        self.free += size
        return self.free - size

    def add_task(self, list_, entry, marker=None):
        """Creates a task like xTaskCreate including task_entry.cpp and puts it into a list."""
        tcb, stack = self.allocate(256), self.allocate(STACK)
        end = stack + STACK - 16
        self.write(end - 16, entry, ~entry & 0xFFFFFFFF if marker is None else marker)
        self.write(tcb + self.stack_end, end)
        item, last = tcb + 4, self.read(list_ + 16)
        self.write(item, 0, list_ + 8, last, tcb, list_)
        self.write(last + 4, item)
        self.write(list_ + 16, item)
        self.write(list_, self.read(list_) + 1)
        return tcb


class RuntimeDevice(TeeDevice):
    def __init__(self, tool, folder, memory):
        super().__init__(tool, folder, (memory.build / f"{EXAMPLES[memory.chip]}.bin").read_bytes(),
                         (memory.build / "esp_tee/esp_tee.bin").read_bytes())  # fmt: skip
        self.memory = memory
        self.hardware = [f"mmu={i}:{0x200 | i:x}" for i in range(3, 13)] + ["pmp=8:1234", "pmp=18:9b1f"]
        self.hardware.append(f"vector={self.memory.fields[11]:x}")
        if memory.chip == "esp32c5":
            self.hardware.append(f"interrupts={self.memory.image.address('_mtvt_table'):x}")

    def run(self, *commands):
        (self.folder / "sram").write_bytes(self.memory.data)
        return super().run(f"sram={self.folder / 'sram'}", *self.hardware, "boot", *commands)

    def checks(self, *commands):
        token = self.run(*commands, f"token:{bytes(32).hex()}")[-1]
        return dict(claims(token)[274][0][1]), claims(token)

    def finding(self, *commands):
        return struct.unpack(">3I", self.run(*commands, f"token:{bytes(32).hex()}", "finding")[-1])

    def reference(self):
        return devicekit.firmware(example_folder(self.memory.chip)) | {"device_id": self.device_id}


@pytest.fixture(scope="session", params=EXAMPLES)
def chip(request):
    if not (example_folder(request.param) / "build" / "firmware.ota.bin").exists():
        pytest.skip("example is not built")
    return request.param


@pytest.fixture(scope="session")
def tool(chip, tmp_path_factory):
    return build(tmp_path_factory.mktemp("runtime") / "att_host", "att_host.c", "-DTEST_RUNTIME", *CHIP_FLAGS[chip])


@pytest.fixture(scope="session")
def pristine(chip):
    return Memory(chip)


@pytest.fixture
def device(tool, tmp_path, pristine):
    memory = copy.copy(pristine)
    memory.data = bytearray(pristine.data)
    return RuntimeDevice(tool, tmp_path, memory)


OK = {"iram": 1, "mmu": 1, "tasks": 1, "vtables": 1}


def test_clean_device(device):
    checks, c = device.checks()
    assert checks == OK, [hex(x) for x in device.finding()]
    assert (c[-70003], c[-70004]) == (1, {})
    assert device.finding()[0] == 0xFFFFFFFF


def test_hardened_device_is_trusted(verifier, device):
    """With all checks, Secure Boot, locked debug and a release key it reaches 'trusted'."""
    device.fuses = {"sb": 1, "usb": 1, "pad": 1, "secure_download": 1, "crypt": 1}
    assert verifier.post("/devices", device.registration() | {"secure_boot": True}, ADMIN)[0] == 201
    assert verifier.post("/reference-values", device.reference() | {"key_storage": "release"}, ADMIN)[0] == 201
    commands = [c for _ in range(3) for c in ("run=600000", f"token:{verifier.nonce(device).hex()}")]
    for token in device.run(*commands):
        assert verifier.verify(device, token) == ("trusted", set())


def attack_iram(d):
    d.memory.data[0x3000] ^= 1


def attack_iram_last_byte(d):
    d.memory.data[d.memory.fields[2] + d.memory.fields[3] - 1 - d.memory.base] ^= 1


def attack_app_config(d):
    """The entry into the REE is next to the field that the TEE writes."""
    d.memory.data[d.memory.image.address("esp_tee_app_config") + 28 - d.memory.base] ^= 4


def attack_foreign_task(d):
    d.memory.add_task(d.memory.lists[3], CODE)


def attack_suspended_foreign_task(d):
    d.memory.add_task(d.memory.lists[-1], CODE)


def attack_unrecorded_task(d):
    d.memory.add_task(d.memory.lists[3], CODE, marker=0)


def attack_list_loop(d):
    first = d.memory.read(d.memory.lists[0] + 12)
    d.memory.write(first + 4, first)


def attack_list_into_tee(d):
    d.memory.write(d.memory.lists[0] + 12, 0x40801000)


def attack_unaligned_pointer(d):
    d.memory.write(d.memory.lists[0] + 12, d.memory.read(d.memory.lists[0] + 12) + 1)


def attack_wrong_count(d):
    d.memory.write(d.memory.lists[0], 7)


def attack_interrupt_handler(d):
    d.memory.write(d.memory.image.address("s_intr_handlers") + 8 * 9, 0x40850000)  # code in the heap


def attack_vector_table(d):
    d.hardware.append("vector=40850000")


def attack_vtable(d):
    d.memory.write(min(d.memory.vptrs), 0x40850000)


def attack_vtable_of_other_class(d):
    """A real but wrong vtable: only the exact expected value catches this."""
    a, b = sorted(d.memory.vptrs)[2:4]
    d.memory.write(a, d.memory.vptrs[b])


def attack_second_vtable(d):
    """Pointer of another base class in the middle of the object."""
    inner = [a for a in d.memory.vptrs if a - 8 in d.memory.vptrs]
    d.memory.write(inner[0], 0x40850000)


def attack_foreign_component(d):
    d.memory.write(d.memory.arrays[0][0] + 4 * 4, 0x40850000)


ATTACKS = {f: "iram" for f in (attack_iram, attack_iram_last_byte, attack_app_config)}
ATTACKS |= {f: "tasks" for f in (
    attack_foreign_task, attack_suspended_foreign_task, attack_unrecorded_task, attack_list_loop, attack_list_into_tee,
    attack_unaligned_pointer, attack_wrong_count, attack_interrupt_handler, attack_vector_table)}  # fmt: skip
ATTACKS |= {
    f: "vtables" for f in (attack_vtable, attack_vtable_of_other_class, attack_second_vtable, attack_foreign_component)
}


@pytest.mark.parametrize("attack", ATTACKS, ids=lambda f: f.__name__)
def test_attack_is_detected(verifier, device, cddl, attack):
    verifier.enroll(device)
    attack(device)
    name = ATTACKS[attack]
    token = device.run(f"token:{verifier.nonce(device).hex()}")[0]
    assert cddl(token) and cbor2.dumps(claims(token), canonical=True) == cbor2.loads(token)[2]
    assert dict(claims(token)[274][0][1]) == OK | {name: 2}
    assert claims(token)[-70004] == {name: 1}
    result, codes = verifier.verify(device, token)
    assert result == "untrusted" and {"check_failed", "violation"} <= codes
    assert device.finding()[0] == list(OK).index(name)


@pytest.mark.parametrize("change", [
    "mmu=20:2f0",  # additional page, e.g. the inactive OTA slot
    "mmu=20:200",  # flash page 0
    "mmu=5:2f0",  # app code redirected
    "mmu=6:0",  # page removed
    "pmp=18:9f1f", "lpx",
])  # fmt: skip
def test_mmu_and_permissions(device, change):
    checks, c = device.checks(change)
    assert checks == OK | {"mmu": 2} and c[-70004] == {"mmu": 1}
    assert device.finding(change)[0] == MMU


@pytest.mark.parametrize("chip", ["esp32c5"], indirect=True)
def test_redirected_interrupt_table(verifier, device):
    """On the C5 the CPU fetches the entry points of interrupts from a second table. Nothing else changes here."""
    verifier.enroll(device)
    device.hardware.append("interrupts=40850000")
    token = device.run(f"token:{verifier.nonce(device).hex()}")[0]
    assert dict(claims(token)[274][0][1]) == OK | {"tasks": 2}
    assert verifier.verify(device, token)[0] == "untrusted"
    table = device.memory.image.address("_mtvt_table")
    assert device.finding() == (TASKS, table, 0x40850000)


def test_violation_stays_visible_until_reboot(verifier, device):
    """The attack is only active briefly and long gone when the request arrives."""
    verifier.enroll(device)
    task = min(device.memory.vptrs)
    good = device.memory.vptrs[task]
    before, after = verifier.nonce(device), verifier.nonce(device)
    commands = ["run=600000", f"token:{before.hex()}", f"poke={task:x}:40850000", "run=125000", f"poke={task:x}:{good:x}",
                "run=600000", f"token:{after.hex()}"]  # fmt: skip
    first, second = device.run(*commands)
    assert verifier.verify(device, first)[0] == "warning"
    assert dict(claims(second)[274][0][1]) == OK  # right now everything is fine
    assert claims(second)[-70004]["vtables"] >= 1
    result, codes = verifier.verify(device, second)
    assert result == "untrusted" and codes >= {"violation"} and "check_failed" not in codes
    # After the restart the past is forgotten
    assert verifier.verify(device, device.attest(verifier.nonce(device)))[0] == "warning"


def test_random_intervals(device):
    """Between 30 and 120 seconds, 75 on average, and different on every boot."""
    day = 86_400_000
    counts = [device.checks(f"run={day}")[1][-70003] for _ in range(3)]
    assert all(720 < n < 2880 and abs(n - 1152) < 80 for n in counts), counts
    steps = [f"token:{bytes(32).hex()}" if i % 2 else "run=5000" for i in range(600)]
    counters = [claims(t)[-70003] for t in device.run(*steps)]
    jumps = [i for i in range(1, len(counters)) if counters[i] - counters[i - 1] > 1]
    gaps = [b - a for a, b in pairwise(jumps)]
    assert gaps and all(25 <= 5 * g <= 125 for g in gaps) and len(set(gaps)) > 3, gaps


def test_stopped_timer_is_detected(verifier, device):
    """If the REE stops the timer, runs are missing. The verifier's clock advances by one hour here."""
    _, c = device.checks("run=3600000")
    assert c[-70003] >= 30  # at least 3600 / 120
    _, c = device.checks()
    assert c[-70003] == 1  # policy_test.go checks the rule for this ("timer stopped")


def test_policy_changed_after_boot(device):
    """Policy in flash forged at boot and restored afterwards: the app hash is right, the policy is not."""
    good = device.app.read_bytes()
    bad = bytearray(good)
    layout = bp.HEADER_CLIC if device.memory.chip == "esp32c5" else bp.HEADER
    table = 0x120 + layout.size + 4 * device.memory.fields[16]
    bad[table : table + 4] = struct.pack("<I", CODE)  # allows the foreign task
    (device.folder / "good.bin").write_bytes(good)
    device.app.write_bytes(bad)
    # Without the comparison the foreign task would be allowed
    device.memory.add_task(device.memory.lists[3], CODE)
    checks, c = device.checks(f"app={device.folder / 'good.bin'}")
    assert devicekit.image_hash(device.folder / "good.bin") in c[273][0][1].hex()
    assert (checks["iram"], checks["tasks"], checks["vtables"]) == (2, 2, 2)


@pytest.mark.parametrize("damage", ["magic", "size", "count"])
def test_broken_policy_never_passes(verifier, device, damage):
    """Destroyed at boot, restored afterwards: the app hash is right, but nothing was checked."""
    verifier.enroll(device)
    good = device.folder / "good.bin"
    good.write_bytes(device.app.read_bytes())
    data = bytearray(device.app.read_bytes())
    offset, value = {"magic": (0x120, 0), "size": (0x124, 0xFFFFFFFF), "count": (0x120 + 92, 0x40000000)}[damage]
    struct.pack_into("<I", data, offset, value)
    device.app.write_bytes(data)
    token = device.run(f"app={good}", f"token:{verifier.nonce(device).hex()}")[0]
    assert dict(claims(token)[274][0][1]) == {"iram": 3, "mmu": 1, "tasks": 3, "vtables": 3}
    result, codes = verifier.verify(device, token)
    assert result == "untrusted" and "check_missing" in codes


def test_before_scheduler_and_constructors(device):
    """Very early at startup, lists and objects are still empty. That is not a violation."""
    for address in device.memory.lists:
        device.memory.write(address, 0, 0, 0, 0, 0)
    for address in device.memory.vptrs:
        device.memory.write(address, 0)
    assert device.checks()[0] == OK


@pytest.mark.parametrize("chip, layout", [("esp32c5", bp.HEADER_CLIC), ("esp32c6", bp.HEADER), ("esp32h2", bp.HEADER)])
def test_c_header_matches_python(tmp_path, chip, layout):
    """Structure and constants in att_policy.h and build_policy.py."""
    source = '#include "att_policy.h"\nint printf(const char *, ...);\nint main(void) { printf("%zu %u %d", sizeof(att_policy_t), ATT_POLICY_MAGIC, ATT_POLICY_MAX_SIZE); }'
    out = tmp_path / "policy_size"
    includes = [f"-I{COMPONENT}", f"-I{HOST / 'stubs'}"]
    subprocess.run(["gcc", "-xc", "-", *includes, *CHIP_FLAGS[chip], "-o", out], input=source, text=True, check=True)
    assert subprocess.check_output([out], text=True) == f"{layout.size} {bp.MAGIC} {bp.MAX_SIZE}"
