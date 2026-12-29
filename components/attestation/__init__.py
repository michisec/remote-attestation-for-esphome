"""Remote attestation for the ESP32-C5, ESP32-C6 and ESP32-H2 with ESP-TEE.

Static attestation (app and TEE hash) with tee_ecdsa, runtime checks in the TEE, OTA for app and TEE.
"""

import logging
from pathlib import Path
import re

import esphome.codegen as cg
from esphome.components import esp32, ota
from esphome.components.const import CONF_BORDER_ROUTER
from esphome.components.openthread.const import CONF_SRP_ID
import esphome.config_validation as cv
from esphome.const import (
    CONF_ADVANCED,
    CONF_FRAMEWORK,
    CONF_ID,
    CONF_OTA,
    CONF_TYPE,
    __version__,
)
from esphome.core import CORE, CoroPriority, coroutine_with_priority
import esphome.final_validate as fv
from esphome.helpers import mkdir_p, write_file_if_changed

_LOGGER = logging.getLogger(__name__)

CODEOWNERS = ["@michisec"]
DEPENDENCIES = ["esp32", "api"]
AUTO_LOAD = ["watchdog"]

ESPHOME_PIN = "2026.12.2"
IDF_PIN = cv.Version(6, 1, 1)

COMPONENT_DIR = Path(__file__).resolve().parent

# App and TEE must have the same layout. A change cannot be rolled out via OTA.
# Only the sum matters: the linker places code, data, heap and stacks back to back.
# 45 KB leave a good 10 KB of heap, ESP-IDF requires at least 8 KB. The C5 needs 4 KB more code in RAM.
TEE_IRAM_SIZE = {esp32.VARIANT_ESP32C5: 0x6C00, esp32.VARIANT_ESP32C6: 0x5C00, esp32.VARIANT_ESP32H2: 0x5C00}
TEE_DRAM_SIZE = 0x5800
# The smaller of the two TEE slots. With Secure Boot, a TEE of up to 128 KB fits including its signature.
TEE_SLOT_SIZE = 0x2B000

# Used as oemid. A random ID per manufacturer (RFC 9711, 4.2.3.1), here for this project.
DEFAULT_OEM_ID = "130e52e38be56c948224e02745b7f2f9"

CONF_ALLOWED_TASKS = "allowed_tasks"
CONF_COLLECTORS = "collectors"
CONF_ENCRYPTION = "encryption"
CONF_HASH = "hash"
CONF_INTERVAL_MAX = "interval_max"
CONF_INTERVAL_MIN = "interval_min"
CONF_KEY_ID = "key_id"
CONF_OEM_ID = "oem_id"
CONF_RUNTIME = "runtime"
CONF_SIGNER = "signer"

# Selection in the YAML -> C files in the TEE. Modules that are not listed are not compiled.
SIGNERS = {"tee_ecdsa": ["signer_tee_ecdsa.c"]}
HASHES = {"sha256": ["hash_sha256.c"]}
COLLECTORS = {"app_hash": ["collect_app_hash.c"], "tee_hash": ["collect_tee_hash.c"]}
RUNTIME_COLLECTORS = ("iram", "mmu", "tasks", "vtables")  # one file check_<name>.c each

# All chips have two GPTimers. The TEE takes the second one.
GPTIMER_USERS = ("ac_dimmer", "hdmi_cec", "opentherm")

attestation_ns = cg.esphome_ns.namespace("attestation")
AttestationComponent = attestation_ns.class_("AttestationComponent", cg.Component)


def _validate_versions(config):
    if not CORE.using_toolchain_esp_idf:
        raise cv.Invalid("attestation needs 'toolchain: esp-idf'")
    if esp32.idf_version() != IDF_PIN:
        raise cv.Invalid(f"attestation is built for ESP-IDF {IDF_PIN} only, not {esp32.idf_version()}")
    if __version__ != ESPHOME_PIN:
        _LOGGER.warning("attestation was developed with ESPHome %s, this is %s", ESPHOME_PIN, __version__)
    if re.search(r"[\s\"'$;]", COMPONENT_DIR.as_posix()):
        raise cv.Invalid(f"The path must not contain spaces or special characters: {COMPONENT_DIR}")
    return config


def _signer_type(value):
    if value == "ds_rsa":
        raise cv.Invalid("ds_rsa is not implemented yet, see docs/signer-decision.md")
    return cv.one_of(*SIGNERS, lower=True)(value)


def _collectors(value):
    value = cv.ensure_list(cv.string_strict)(value)
    for name in value:
        cv.one_of(*COLLECTORS, *RUNTIME_COLLECTORS)(name)
    if len(set(value)) != len(value):
        raise cv.Invalid("List each measurement only once")
    if not set(COLLECTORS) <= set(value):
        raise cv.Invalid("app_hash and tee_hash are mandatory in the token")
    return value


def _runtime_collectors(config):
    return [name for name in RUNTIME_COLLECTORS if name in config[CONF_COLLECTORS]]


def _function_name(value):
    value = cv.string_strict(value)
    if not re.fullmatch(r"[A-Za-z_]\w*", value):
        raise cv.Invalid("Name of the C or C++ function without namespace and parentheses")
    return value


def _validate_runtime(config):
    if not _runtime_collectors(config):
        if CONF_RUNTIME in config:
            raise cv.Invalid("runtime needs at least one runtime check in collectors", path=[CONF_RUNTIME])
        return config
    runtime = RUNTIME_SCHEMA(config.get(CONF_RUNTIME, {}))
    if runtime[CONF_INTERVAL_MIN] > runtime[CONF_INTERVAL_MAX]:
        raise cv.Invalid("interval_min is greater than interval_max", path=[CONF_RUNTIME])
    return config | {CONF_RUNTIME: runtime}


def _key_id(value):
    value = cv.string_strict(value)
    if not re.fullmatch(r"[a-z0-9_]{1,15}", value):
        raise cv.Invalid("key_id: 1 to 15 characters from a-z, 0-9 and _")
    return value


def _oem_id(value):
    value = cv.string_strict(value).lower()
    if not re.fullmatch(r"[0-9a-f]{32}", value):
        raise cv.Invalid("oem_id: 16 bytes in hex, e.g. from 'openssl rand -hex 16'")
    return value


_INTERVAL = cv.All(
    cv.positive_time_period_seconds,
    cv.Range(min=cv.TimePeriod(seconds=5), max=cv.TimePeriod(hours=1)),
)
RUNTIME_SCHEMA = cv.Schema(
    {
        cv.Optional(CONF_INTERVAL_MIN, default="30s"): _INTERVAL,
        cv.Optional(CONF_INTERVAL_MAX, default="120s"): _INTERVAL,
        # Entry functions of your own tasks that build_policy.py does not know.
        cv.Optional(CONF_ALLOWED_TASKS, default=[]): cv.ensure_list(_function_name),
    }
)

CONFIG_SCHEMA = cv.All(
    cv.Schema(
        {
            cv.GenerateID(): cv.declare_id(AttestationComponent),
            cv.Optional(CONF_SIGNER, default={}): cv.Schema(
                {
                    cv.Optional(CONF_TYPE, default="tee_ecdsa"): _signer_type,
                    cv.Optional(CONF_KEY_ID, default="att_key0"): _key_id,
                }
            ),
            cv.Optional(CONF_HASH, default="sha256"): cv.one_of(*HASHES, lower=True),
            cv.Optional(CONF_ENCRYPTION, default="none"): cv.one_of("none", lower=True),
            cv.Optional(CONF_COLLECTORS, default=[*COLLECTORS, *RUNTIME_COLLECTORS]): _collectors,
            cv.Optional(CONF_OEM_ID, default=DEFAULT_OEM_ID): _oem_id,
            cv.Optional(CONF_RUNTIME): RUNTIME_SCHEMA,
        }
    ).extend(cv.COMPONENT_SCHEMA),
    cv.only_with_framework("esp-idf"),
    esp32.only_on_variant(supported=list(TEE_IRAM_SIZE), msg_prefix="attestation"),
    _validate_versions,
    _validate_runtime,
)


def _final_validate(config):
    full = fv.full_config.get()
    esp32_conf = full["esp32"]
    if isinstance(esp32_conf.get(esp32.CONF_PARTITIONS), (str, Path)):
        raise cv.Invalid("attestation creates the TEE partitions itself, a custom partition file is not possible")
    if esp32_conf[CONF_FRAMEWORK][CONF_ADVANCED].get(esp32.CONF_ASSERTION_LEVEL) == "DISABLE":
        raise cv.Invalid("ESP-TEE needs assertions, 'assertion_level: DISABLE' is not possible")
    options = esp32_conf[CONF_FRAMEWORK].get("sdkconfig_options", {})
    if esp32_conf[CONF_FRAMEWORK][CONF_ADVANCED].get("nvs_encryption") or options.get("CONFIG_NVS_ENCRYPTION") == "y":
        raise cv.Invalid("nvs_encryption needs the HMAC service, which the TEE does not offer, and burns an eFuse")
    for conf in full.get(CONF_OTA, []):
        if conf.get("allow_partition_access"):
            raise cv.Invalid("'allow_partition_access' could make the bootloader or the TEE partitions unusable")
    if "psram" in full:
        raise cv.Invalid("ESP-TEE does not let the app write to PSRAM, 'psram:' is not possible")
    platforms = {entry.get("platform") for entry in full.get("output", [])}
    users = [name for name in GPTIMER_USERS if name in full or name in platforms]
    if _runtime_collectors(config) and len(users) > 1:
        raise cv.Invalid(f"{' and '.join(users)} need both GPTimers, but the runtime checks use one of them")
    return config


FINAL_VALIDATE_SCHEMA = _final_validate


def _write_tee_config(config):
    """Writes the module selection for the TEE build to <build>/attestation."""
    sources = SIGNERS[config[CONF_SIGNER][CONF_TYPE]] + HASHES[config[CONF_HASH]]
    for name in COLLECTORS:
        sources += COLLECTORS[name]
    collectors = ", ".join(f"&att_collect_{name}" for name in config[CONF_COLLECTORS] if name in COLLECTORS)
    runtime = _runtime_collectors(config)
    checks = "".join(f"&att_check_{name}, " for name in runtime)
    interval_min = interval_max = 0
    if runtime:
        sources += ["att_hw.c", *(f"check_{name}.c" for name in runtime)]
        interval_min = config[CONF_RUNTIME][CONF_INTERVAL_MIN].total_seconds
        interval_max = config[CONF_RUNTIME][CONF_INTERVAL_MAX].total_seconds
    oem_id = ", ".join(f"0x{b:02x}" for b in bytes.fromhex(config[CONF_OEM_ID]))

    folder = Path(CORE.relative_build_path("attestation"))
    mkdir_p(folder)
    write_file_if_changed(
        folder / "att_config.cmake", f"set(ATT_MODULE_SRCS {' '.join(sources)})\nset(ATT_RUNTIME {len(runtime)})\n"
    )
    write_file_if_changed(
        folder / "att_config.h",
        f"""#pragma once
// Generated by ESPHome.
#define ATT_KEY_ID "{config[CONF_SIGNER][CONF_KEY_ID]}"
#define ATT_OEMID {{{oem_id}}}
#define ATT_COLLECTORS {collectors}
#define ATT_CHECKS {checks}
#define ATT_RUNTIME {len(runtime)}
#define ATT_INTERVAL_MIN_MS {interval_min * 1000}u
#define ATT_INTERVAL_MAX_MS {interval_max * 1000}u
""",
    )


@coroutine_with_priority(CoroPriority.FINAL)
async def _reserve_policy():
    """Space for the policy in the app image. How many objects there are is only known at the end."""
    # Header, lists and tasks need less than 400 bytes, plus 8 bytes per vtable pointer, on average under two per object.
    size = min(512 + 24 * len(CORE.variables), 3072)
    cg.add_define("ATTESTATION_POLICY_SIZE", (size + 15) // 16 * 16)


def _add_tee_options():
    for name, value in {
        "CONFIG_SECURE_ENABLE_TEE": True,
        # The attestation service that ships with ESP-IDF stays off.
        "CONFIG_SECURE_TEE_ATTESTATION": False,
        # Needs the tee_sec_storage component in the REE, which ESPHome does not include.
        "CONFIG_MBEDTLS_TEE_SEC_STG_ECDSA_SIGN": False,
        "CONFIG_SECURE_TEE_IRAM_SIZE": esp32.RawSdkconfigValue(hex(TEE_IRAM_SIZE[esp32.get_esp32_variant()])),
        "CONFIG_SECURE_TEE_DRAM_SIZE": esp32.RawSdkconfigValue(hex(TEE_DRAM_SIZE)),
        "CONFIG_SECURE_TEE_STACK_SIZE": esp32.RawSdkconfigValue("0x1000"),
        # The checks run in the timer interrupt, twice the default.
        "CONFIG_SECURE_TEE_INTR_STACK_SIZE": esp32.RawSdkconfigValue("0x800"),
        # Without this option the REE can overwrite the TEE partitions directly.
        "CONFIG_SECURE_TEE_EXT_FLASH_MEMPROT_SPI1": True,
        # Development mode: needs no eFuses, but the key is publicly known.
        "CONFIG_SECURE_TEE_SEC_STG_MODE_DEVELOPMENT": True,
    }.items():
        esp32.add_idf_sdkconfig_option(name, value)


def _add_tee_partitions():
    # Exactly 384 KB together. Must be one contiguous block, because the TEE locks everything from
    # the first to the last partition, and it must end at a 64 KB boundary. App partitions
    # always start at 64 KB, so otadata and storage fill the gap behind tee_0.
    esp32.add_partition("tee_0", "app", 0x30, TEE_SLOT_SIZE)
    esp32.add_partition("tee_otadata", "data", 0x90, 0x2000)
    esp32.add_partition("secure_storage", "data", "nvs", 0x3000)
    esp32.add_partition("tee_1", "app", 0x31, 0x30000)


def _add_runtime_checks(config):
    """Prepares the app for the checks and has build_policy.py fill the policy after linking, see tee_project.cmake."""
    cg.add_define("USE_ATTESTATION_RUNTIME")
    # Reported with the identity, for reference values taken from the device
    cg.add_define("ATTESTATION_INTERVAL_MAX", str(int(config[CONF_RUNTIME][CONF_INTERVAL_MAX].total_seconds)))
    # Records the entry function of every task, see task_entry.cpp
    cg.add_build_flag("-Wl,--wrap=pxPortInitialiseStack")
    cg.add_build_flag("-Wl,-u,att_policy")
    CORE.add_job(_reserve_policy)
    cg.add_cmake_arg("ATT_POLICY_TOOL", (COMPONENT_DIR / "build_policy.py").as_posix())
    cg.add_cmake_arg("ATT_POLICY_CHECKS", ",".join(_runtime_collectors(config)))
    cg.add_cmake_arg("ATT_POLICY_INTERVAL_MAX", str(int(config[CONF_RUNTIME][CONF_INTERVAL_MAX].total_seconds)))
    cg.add_cmake_arg("ATT_ALLOWED_TASKS", ",".join(config[CONF_RUNTIME][CONF_ALLOWED_TASKS]))


def _add_ota_bundle():
    """Appends the TEE to the OTA file, see bundle_tee.py."""
    abi = re.search(r"ATT_ABI_VERSION (\d+)u", (COMPONENT_DIR / "att_abi.h").read_text()).group(1)
    esp32.add_src_cmake(f"""
# attestation: prepare app and TEE for OTA
if(NOT CMAKE_BUILD_EARLY_EXPANSION)
    partition_table_get_partition_info(att_slot "--partition-name app0" "size")
    partition_table_get_partition_info(att_tee_slot "--partition-name tee_0" "size")
    idf_build_get_property(att_build_dir BUILD_DIR)
    idf_build_get_property(att_python PYTHON)
    add_custom_target(attestation_bundle ALL
        COMMAND ${{att_python}} "{(COMPONENT_DIR / "bundle_tee.py").as_posix()}"
            --app "${{att_build_dir}}/{CORE.name}.bin" --tee "${{att_build_dir}}/esp_tee/esp_tee.bin"
            --tee-ota "${{att_build_dir}}/esp_tee.ota.bin"
            --abi {0x41545400 | int(abi)}
            --layout ${{CONFIG_SECURE_TEE_IRAM_SIZE}} ${{CONFIG_SECURE_TEE_DRAM_SIZE}}
                     ${{CONFIG_SECURE_TEE_IROM_SIZE}} ${{CONFIG_SECURE_TEE_DROM_SIZE}}
            --slot-size ${{att_slot}} --tee-slot-size ${{att_tee_slot}}
        VERBATIM)
    add_dependencies(attestation_bundle gen_project_binary esp_tee)
endif()""")


async def _add_announcement(var):
    """The device announces that it can be attested, unless mdns is disabled. A disabled mdns has no ID."""
    if CONF_ID not in (mdns := CORE.config.get("mdns", {})):
        return
    announcer = mdns[CONF_ID]
    # With Thread, the border router announces the device. The SRP client registers it there.
    thread = CORE.config.get("openthread")
    if thread is not None and CONF_BORDER_ROUTER not in thread:
        announcer = thread[CONF_SRP_ID]
    cg.add(var.set_announcer(await cg.get_variable(announcer)))


async def to_code(config):
    var = cg.new_Pvariable(config[CONF_ID])
    await cg.register_component(var, config)
    await _add_announcement(var)
    if CONF_OTA in CORE.config:
        ota.request_ota_state_listeners()
    # Same as custom_services and homeassistant_services in the api configuration.
    cg.add_define("USE_API_USER_DEFINED_ACTIONS")
    cg.add_define("USE_API_CUSTOM_SERVICES")
    cg.add_define("USE_API_HOMEASSISTANT_SERVICES")
    _write_tee_config(config)
    _add_tee_options()
    _add_tee_partitions()
    cg.add_cmake_arg(
        "CMAKE_PROJECT_TOP_LEVEL_INCLUDES",
        (COMPONENT_DIR / "tee/att_service/tee_project.cmake").as_posix(),
    )
    if _runtime_collectors(config):
        _add_runtime_checks(config)
    _add_ota_bundle()
