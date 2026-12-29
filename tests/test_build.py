"""Checks the built examples. Before: esphome compile examples/esp32c5.yaml examples/esp32c6.yaml examples/esp32h2.yaml"""

from functools import cached_property
import hashlib
from itertools import pairwise
import json
from pathlib import Path
import re
import subprocess

import pytest

import build_policy
import bundle_tee as b
from paths import COMPONENT, EXAMPLES, ROOT, example_folder

TEE_ELF = "esp_tee/esp_tee.elf"


class Build:
    """The built example of one chip."""

    def __init__(self, chip):
        self.chip, self.name = chip, EXAMPLES[chip]
        self.project = example_folder(chip)
        self.folder = self.project / "build"
        self.app_elf = f"{self.name}.elf"

    def read(self, name):
        return (self.folder / name).read_bytes()

    @cached_property
    def sdkconfig(self):
        return (self.project / f"sdkconfig.{self.name}").read_text()

    def option(self, name):
        """Value of a numeric option from sdkconfig, as text."""
        return re.search(rf"^CONFIG_{name}=(\w+)$", self.sdkconfig, re.M).group(1)

    def cmake(self, name):
        return re.search(rf"^{name}:\w+=(.+)$", (self.folder / "CMakeCache.txt").read_text(), re.M).group(1)

    @cached_property
    def partitions(self):
        """Name -> (type, subtype, offset, size) from the built table."""
        raw = self.read("partition_table/partition-table.bin")
        out = {}
        for i in range(0, len(raw), 32):
            if raw[i : i + 2] != b"\xaa\x50":
                break
            name = raw[i + 12 : i + 28].rstrip(b"\0").decode()
            out[name] = (raw[i + 2], raw[i + 3], *(int.from_bytes(raw[i + o : i + o + 4], "little") for o in (4, 8)))
        return out

    def _tool(self, name, *args):
        tool = self.cmake("CMAKE_NM").removesuffix("nm") + name
        return subprocess.run([tool, *map(str, args)], capture_output=True, text=True, check=True).stdout

    def symbols(self, elf):
        """Name -> (kind as in nm, address). Undefined symbols have no address and are left out."""
        out = self._tool("nm", self.folder / elf)
        return {name: (kind, int(address, 16)) for address, kind, name in re.findall(r"^(\w+) (\w) (\S+)$", out, re.M)}

    def disassembly(self, elf):
        return self._tool("objdump", "-d", self.folder / elf)

    def callers(self, elf, name):
        """Functions that contain the address of `name`, i.e. call it or pass it on."""
        out, function = set(), None
        for line in self.disassembly(elf).splitlines():
            if m := re.match(r"^\w{8} <(.+)>:", line):
                function = m[1]
            elif f"<{name}>" in line:
                out.add(function)
        return out


@pytest.fixture(scope="module", params=EXAMPLES, autouse=True)
def chip(request):
    """Every test runs for every chip."""
    return request.param


@pytest.fixture(scope="module")
def built(chip):
    build = Build(chip)
    if not (build.folder / "firmware.ota.bin").exists():
        pytest.skip("example is not built")
    return build


@pytest.mark.parametrize(
    "option",
    [
        "SECURE_BOOT",
        "SECURE_FLASH_ENC_ENABLED",
        "NVS_ENCRYPTION",
        "BOOTLOADER_APP_ANTI_ROLLBACK",
        "SECURE_DISABLE_ROM_DL_MODE",
        "SECURE_ENABLE_SECURE_ROM_DL_MODE",
        "SECURE_TEE_SEC_STG_MODE_RELEASE",
        "SECURE_TEE_TEST_MODE",
        "SECURE_TEE_ATTESTATION",
    ],
)
def test_no_efuse_or_unsafe_option(built, option):
    assert f"\nCONFIG_{option}=y" not in built.sdkconfig


@pytest.mark.parametrize("elf", ["app", "bootloader/bootloader.elf", TEE_ELF])
def test_no_efuse_burning_code_linked(built, elf):
    elf = built.app_elf if elf == "app" else elf
    # "A" are only addresses of ROM functions from the linker script.
    burn = re.compile(r"^(esp_)?efuse_(write|batch|burn|hal_program|ll_\w*program|set_write|set_read|disable|enable)")
    found = {s for s, (kind, _) in built.symbols(elf).items() if burn.match(s) and kind != "A"}
    if built.chip == "esp32h2" and elf == built.app_elf:
        # ESP-IDF itself burns ECDSA_FORCE_USE_HARDWARE_K at startup, but only if there already is an ECDSA key in the
        # eFuses and the chip is older than v1.2 (esp_efuse_startup.c). Nothing else may use this code.
        assert found == {"efuse_hal_program", "esp_efuse_write_field_bit", "esp_efuse_write_field_blob"}
        assert built.callers(elf, "esp_efuse_write_field_bit") == {"__esp_sys_init_fn_init_efuse"}
        assert built.callers(elf, "esp_efuse_write_field_blob") == {"esp_efuse_write_field_bit"}
    else:
        assert found == set()


def test_tee_options(built):
    for line in ("SECURE_ENABLE_TEE=y", "SECURE_TEE_EXT_FLASH_MEMPROT_SPI1=y", "SECURE_TEE_SEC_STG_MODE_DEVELOPMENT=y"):
        assert f"\nCONFIG_{line}" in built.sdkconfig


def test_services_linked(built):
    tee = built.symbols(TEE_ELF)
    assert {
        f"_ss_att_{n}" for n in ("get_abi", "get_tee_info", "start", "step", "finish", "get_identity")
    } <= tee.keys()
    assert "esp_att_generate_token" not in tee  # the attestation service that ships with ESP-IDF


def test_tee_partitions_are_contiguous(built):
    partitions = built.partitions
    block = ["tee_0", "tee_otadata", "secure_storage", "tee_1"]
    assert [partitions[n][:2] for n in block] == [(0, 0x30), (1, 0x90), (1, 0x02), (0, 0x31)]
    assert (partitions["tee_1"][2] + partitions["tee_1"][3]) % 0x10000 == 0
    for a, c in pairwise(block):
        assert partitions[a][2] + partitions[a][3] == partitions[c][2]


def test_factory_image_contains_tee(built):
    factory, tee = built.read("firmware.factory.bin"), built.read("esp_tee/esp_tee.bin")
    offset = built.partitions["tee_0"][2]
    assert factory[offset : offset + len(tee)] == tee
    otadata = built.partitions["tee_otadata"]
    assert factory[otadata[2] : otadata[2] + otadata[3]] == b"\xff" * otadata[3]
    assert f"{offset:#x}" in json.loads(built.read("flasher_args.json"))["flash_files"]


def test_update_code_accepts_real_ota_image(built, tmp_path):
    exe = tmp_path / "t"
    host = ROOT / "tests" / "host"
    subprocess.run(
        ["g++", "-std=c++20", "-Wall", "-Werror", "-fsanitize=address,undefined", f"-DCONFIG_SECURE_TEE_IRAM_SIZE={built.option('SECURE_TEE_IRAM_SIZE')}", f"-I{host / 'stubs'}", f"-I{COMPONENT}",
         str(host / "test_tee_update.cpp"), str(COMPONENT / "tee_update.cpp"), "-o", str(exe)],
        check=True,
    )  # fmt: skip
    ota = built.folder / "firmware.ota.bin"
    tee = built.folder / "esp_tee" / "esp_tee.bin"
    p = subprocess.run(
        [str(exe), str(ota), str(b.app_end(ota.read_bytes())), str(tee), str(built.partitions["app0"][3]),
         str(built.folder / "esp_tee.ota.bin"), str(b.image_end(tee.read_bytes()))],
        capture_output=True, text=True,
    )  # fmt: skip
    assert p.returncode == 0, p.stdout + p.stderr


def test_runtime_hooks_are_active(built):
    """The redirected functions are really called, and the interrupt prologue is in internal RAM."""
    for elf, names in (
        (TEE_ELF, ("esp_tee_global_interrupt_handler", "esp_tee_flash_set_running_ree_partition",
                   "esp_tee_configure_region_protection")),
        (built.app_elf, ("pxPortInitialiseStack",)),
    ):  # fmt: skip
        code = built.disassembly(elf)
        for name in names:
            assert len(re.findall(rf"jalr?\s.*<__wrap_{name}>", code)) == 1, name
    tee = built.symbols(TEE_ELF)
    for name in ("__wrap_esp_tee_global_interrupt_handler", "att_runtime_scheduler_suspended", "att_hw_ree"):
        assert 0x40800000 <= tee[name][1] < 0x4080B000, name


def test_policy_is_in_the_image(built):
    """The policy is where the TEE looks for it in flash, and matches a fresh computation."""
    image = built.read(f"{built.name}.bin")
    with (built.folder / built.app_elf).open("rb") as f:
        policy = build_policy.build(build_policy.Image(f))
    assert image[0x120 : 0x120 + len(policy)] == policy


@pytest.mark.parametrize("chip", ["esp32h2"], indirect=True)
def test_thread_task_is_allowed(built):
    """ESPHome starts OpenThread with a lambda. If its name changes, `tasks` would report a violation on every device."""
    with (built.folder / built.app_elf).open("rb") as f:
        assert any("OpenThreadComponent" in n for n in build_policy.task_entries(build_policy.Image(f), ()).values())


def test_announced_where_the_services_are(built):
    """With Thread, ESPHome registers its services with the SRP client and the mDNS library does not run."""
    main = (built.project / "src" / "main.cpp").read_text()
    announcer = re.search(r"->set_announcer\((\w+)\);", main).group(1)
    thread = built.chip == "esp32h2"
    kind = "openthread::OpenThreadSrpComponent" if thread else "mdns::MDNSComponent"
    assert re.search(rf"{kind} \*(const )?{announcer}\b", main)
    change = "otSrpClientClearService" if thread else "mdns_service_txt_item_set"
    assert any("attestation" in caller for caller in built.callers(built.app_elf, change))


def test_software_sha256(built, tmp_path):
    """The software version from mbedTLS, included the same way as in the TEE."""
    crypto = Path(built.cmake("TF-PSA-Crypto_SOURCE_DIR"))
    tee = COMPONENT / "tee" / "att_service"
    main = tmp_path / "main.c"
    main.write_text("""
#include <stdio.h>
#include <string.h>
#include "att_sha256.h"
void mbedtls_platform_zeroize(void *p, size_t n) { memset(p, 0, n); }
static unsigned char data[100000];
int main(int argc, char **argv) {
  size_t n = 0, part = (size_t) argc * 977, at = 0;
  unsigned char d[32];
  sscanf(argv[1], "%zu", &n);
  for (size_t i = 0; i < n; i++) data[i] = (unsigned char) (i * 31 + i / 251);
  att_sha256_t c;
  att_sha256_start(&c);
  for (; at < n; at += part) att_sha256_update(&c, data + at, n - at < part ? n - at : part);
  att_sha256_finish(&c, d);
  for (int i = 0; i < 32; i++) printf("%02x", d[i]);
}""")
    includes = [crypto / p for p in ("include", "drivers/builtin/include", "drivers/builtin/src", "core")]
    subprocess.run(["gcc", "-Wall", "-Werror", "-fsanitize=address,undefined", *(f"-I{i}" for i in (tee, *includes)),
                    str(main), str(tee / "att_sha256.c"), "-o", str(tmp_path / "sha")], check=True)  # fmt: skip
    for n in (0, 1, 55, 56, 63, 64, 65, 4096, 99999):
        data = bytes((i * 31 + i // 251) & 0xFF for i in range(n))
        out = subprocess.check_output([tmp_path / "sha", str(n)], text=True)
        assert out == hashlib.sha256(data).hexdigest(), n


def test_tee_memory_is_small(built):
    """Records what the TEE costs. If it grows, it should be noticed."""
    ram = sum(int(built.option(f"SECURE_TEE_{n}_SIZE"), 16) for n in ("IRAM", "DRAM"))
    assert ram == {"esp32c5": 49, "esp32c6": 45, "esp32h2": 45}[built.chip] * 1024
    assert sum(built.partitions[n][3] for n in ("tee_0", "tee_otadata", "secure_storage", "tee_1")) == 384 * 1024
    tee = built.symbols(TEE_ELF)
    assert tee["_tee_heap_end"][1] - tee["_tee_heap_start"][1] >= 10_000
    assert len(built.read("esp_tee/esp_tee.bin")) <= built.partitions["tee_0"][3] - 16 * 1024


def test_unused_services_are_gone(built):
    """The REE can no longer call key storage, HMAC and DS, and the code is not in the image."""
    tee = {name: address for name, (_, address) in built.symbols(TEE_ELF).items()}
    removed = {n: a for n, a in tee.items() if n.startswith("__wrap__ss_")}
    assert len(removed) == 16 and set(removed.values()) == {tee["att_service_removed"]}
    assert not [n for n in tee if re.match(r"_ss_esp_(tee_sec_storage|hmac|ds)_", n)]


def test_ram_code_calls_flash_only_at_boot(built):
    """Code in RAM also runs while the flash cache is disabled. Calls into flash are only allowed in these cases."""
    allowed = {
        "esp_tee_init", "esp_tee_soc_secure_sys_init", "get_partition_table",  # only at startup
        "__wrap_esp_tee_global_interrupt_handler",  # checks beforehand whether the cache is active
        "esp_tee_brownout_init", "esp_log_util_cvt_dec",  # unchanged from ESP-IDF
    }  # fmt: skip
    found, function = set(), ("", 0)
    for line in built.disassembly(TEE_ELF).splitlines():
        if m := re.match(r"^(\w{8}) <(.+)>:", line):
            function = (m[2], int(m[1], 16))
        elif (m := re.search(r"\b(?:jalr?|jr?)\s.*?\b(42\w{6}) <([^>+]+)>", line)) and function[1] < 0x41000000:
            found.add((function[0], m[2]))
    assert not {f for f in found if f[0] not in allowed}
