"""Computes the expected state for the runtime checks from the ELF and writes it into its placeholder.

Runs after linking and before the ELF is turned into the app image. Format: att_policy.h
"""

import argparse
import hashlib
from pathlib import Path
import re
import struct
import sys

from elftools.elf.elffile import ELFFile

MAGIC = 0x50545441
HEADER = struct.Struct("<6I32s4I3I2I4I")
HEADER_CLIC = struct.Struct(HEADER.format + "I")  # with interrupt_table
# Behind the policy, only for attctl and the dashboard: magic "ATTR", checks (bit 0 iram, 1 mmu, 2 tasks,
# 3 vtables), interval_max in seconds, bit 0: signing key in release mode
REFERENCE = struct.Struct("<4s3I")
CHECKS = ("iram", "mmu", "tasks", "vtables")
APP_DESC_SIZE = 256
MAX_SIZE = 3072

# Entry functions used by ESP-IDF and ESPHome. Only what is in the image ends up in the policy.
KNOWN_TASKS = (
    # ESP-IDF
    "main_task", "prvIdleTask", "prvTimerTask", "prvTaskDeleteWithCapsTask", "timer_task", "ipc_task",
    "esp_event_loop_run_task", "tcpip_thread", "ppTask", "sc_ack_send_task", "esp_ping_thread",
    "httpd_thread", "service_task", "pthread_task_func", "uart_event_task",
    "osi_thread_run", "r_ble_ll_task", "ble_ll_task", "nimble_host_task", "esp_mqtt_task",
    # ESPHome
    "loop_task", "request_task", "stop_task", "esphome_mqtt_task", "update_task", "usb_task_fn",
    "speaker_task", "mic_task", "ezb_task",
    # openthread starts its task with a lambda in setup(), it has no name of its own.
    "_ZZN7esphome10openthread19OpenThreadComponent5setupEvENUlPvE_4_FUNES2_",
)  # fmt: skip
TASK_LISTS = (
    "xDelayedTaskList1",
    "xDelayedTaskList2",
    "xPendingReadyList",
    "xTasksWaitingTermination",
    "xSuspendedTaskList",
)
LIST_SIZE = 20
# Start of esp_tee_app_config, where esp_tee_init.c writes api_minor_version and s_int_handler at boot
APP_CONFIG_HOLE = 28


class PolicyError(Exception):
    pass


def attr(die, name, default=None):
    a = die.attributes.get(name)
    return default if a is None else a.value


def name_of(die):
    return attr(die, "DW_AT_name", b"").decode()


def strip(die):
    """Follows typedef, const and volatile."""
    while die.tag in ("DW_TAG_const_type", "DW_TAG_volatile_type", "DW_TAG_typedef"):
        die = die.get_DIE_from_attribute("DW_AT_type")
    return die


def members(die, tag):
    return [c for c in die.iter_children() if c.tag == tag and "DW_AT_data_member_location" in c.attributes]


def is_function(symbol, name):
    """Matches C names and C++ functions of any namespace."""
    return symbol == name or (symbol.startswith("_Z") and f"{len(name)}{name}" in symbol)


class Image:
    def __init__(self, file):
        self.file = file
        self.elf = ELFFile(file)
        self.symbols = {}
        for s in self.elf.get_section_by_name(".symtab").iter_symbols():
            if s.name:
                self.symbols.setdefault(s.name, []).append(s)
        self.units = {}
        for cu in self.elf.get_dwarf_info().iter_CUs():
            self.units.setdefault(name_of(cu.get_top_DIE()).rsplit("/", 1)[-1], cu)

    def symbol(self, name):
        found = self.symbols.get(name, [])
        if len(found) != 1:
            raise PolicyError(f"Symbol {name}: {len(found)} matches instead of 1")
        return found[0]

    def address(self, name):
        return self.symbol(name)["st_value"]

    def file_offset(self, address, size):
        for section in self.elf.iter_sections():
            start = section["sh_addr"]
            if (
                section["sh_type"] != "SHT_NOBITS"
                and start
                and start <= address
                and address + size <= start + section["sh_size"]
            ):
                return section["sh_offset"] + address - start
        raise PolicyError(f"0x{address:x} is not in any loaded section")

    def read(self, address, size):
        self.file.seek(self.file_offset(address, size))
        return self.file.read(size)

    def unit(self, name):
        if name not in self.units:
            raise PolicyError(f"No debug data for {name}")
        return self.units[name]


def iram(image):
    text = image.elf.get_section_by_name(".iram0.text")
    start, data = text["sh_addr"], bytearray(text.data())
    config = image.address("esp_tee_app_config")
    # The remaining fields are checked too.
    hole = (config, APP_CONFIG_HOLE)
    del data[config - start : config - start + APP_CONFIG_HOLE]
    return start, text["sh_size"], hole, hashlib.sha256(data).digest()


def is_polymorphic(cls):
    # GCC only omits the definition if the vtable is in another file.
    return ("DW_AT_declaration" in cls.attributes or "DW_AT_containing_type" in cls.attributes
            or any("DW_AT_virtuality" in m.attributes for m in cls.iter_children()))  # fmt: skip


def vtable_group(image, cls):
    """Symbol of a class's vtable group. The mangled name comes from one of its methods."""
    scope, die = "", cls
    while die.tag != "DW_TAG_compile_unit":
        scope = f"{len(name_of(die))}{name_of(die)}" + scope
        die = die.get_parent()
    prefixes = {scope}
    for m in cls.iter_children():
        linkage, name = attr(m, "DW_AT_linkage_name", b"").decode(), name_of(m)
        if m.tag == "DW_TAG_subprogram" and linkage.startswith("_ZN"):
            head = linkage[3:].removeprefix("K")
            if (end := head.rfind(f"{len(name)}{name}")) > 0:
                prefixes.add(head[:end])
    found = {s for p in prefixes for s in (f"_ZTVN{p}E", f"_ZTV{p}") if s in image.symbols}
    # Templates over internal functions have no method names in the debug data.
    if not found and (match := re.match(r"(\w+)<(\w+)", name_of(cls))):
        parts = [f"{len(part)}{part}" for part in match.groups()]
        found = {s for s in image.symbols if s.startswith("_ZTV") and all(part in s for part in parts)}
    if len(found) != 1:
        raise PolicyError(f"{len(found)} instead of 1 vtable for {name_of(cls)}")
    return image.symbol(found.pop())


def vtable_pointers(image, group):
    """{offset in the object: expected value} from the vtable group (Itanium C++ ABI).

    Each vtable in it starts with the negative offset of its base class and the pointer to the type info.
    """
    start, size = group["st_value"], group["st_size"]
    words = struct.unpack(f"<{size // 4}I", image.read(start, size))
    if words[0] != 0:
        raise PolicyError(f"{group.name}: unexpected structure")
    out = {0: start + 8}
    for i in range(2, len(words) - 1):
        if words[i] > 0xFFFF0000 and words[i + 1] == words[1]:
            out[2**32 - words[i]] = start + 4 * (i + 2)
    return out


def objects(image):
    """{address of the vtable pointer: expected value} for all static ESPHome objects from main.cpp."""
    storage = {}
    for name in image.symbols:
        if name.endswith("__pstorage"):
            storage[name] = image.address(name)
    out = {}
    done = set()
    for die in image.unit("main.cpp").iter_DIEs():
        if die.tag != "DW_TAG_variable" or "DW_AT_type" not in die.attributes:
            continue
        suffix = f"__{name_of(die)}__pstorage"
        matches = [n for n in storage if n.endswith(suffix)]
        if not name_of(die) or not matches:
            continue
        pointer = strip(die.get_DIE_from_attribute("DW_AT_type"))
        cls = strip(pointer.get_DIE_from_attribute("DW_AT_type"))
        # If one ID ends with another, the name wins whose remainder is just the namespace.
        symbol = min(matches, key=len)
        done.add(symbol)
        if is_polymorphic(cls):
            pointers = vtable_pointers(image, vtable_group(image, cls))
            out |= {storage[symbol] + offset: value for offset, value in pointers.items()}
    # Pure data buffers (new_static_buffer in ESPHome) contain no object.
    if missing := {n for n in storage.keys() - done if not re.search(r"_buffer(_\d+)?__pstorage$", n)}:
        raise PolicyError(f"No type found for {', '.join(sorted(missing))}")
    return out


def component_arrays(image):
    """Lists through which ESPHome calls its components."""
    app = next(d for d in image.unit("main.cpp").iter_DIEs()
               if d.tag == "DW_TAG_class_type" and name_of(d) == "Application" and "DW_AT_byte_size" in d.attributes)  # fmt: skip
    vector = next(m for m in members(app, "DW_TAG_member") if name_of(m) == "components_")
    data = members(strip(vector.get_DIE_from_attribute("DW_AT_type")), "DW_TAG_member")[0]
    size = attr(strip(data.get_DIE_from_attribute("DW_AT_type")), "DW_AT_byte_size")
    start = image.address("_ZN7esphome3AppE") + attr(vector, "DW_AT_data_member_location")
    looping = image.symbol("_ZN7esphomeL26looping_components_storageE")
    return [
        (start + attr(data, "DW_AT_data_member_location"), size // 4),
        (looping["st_value"], looping["st_size"] // 4),
    ]


def freertos(image):
    tcb = next(d for d in image.unit("tasks.c").iter_DIEs()
               if d.tag == "DW_TAG_structure_type" and name_of(d) == "tskTaskControlBlock")  # fmt: skip
    stack_end = next(
        attr(m, "DW_AT_data_member_location") for m in members(tcb, "DW_TAG_member") if name_of(m) == "pxEndOfStack"
    )
    ready = image.symbol("pxReadyTasksLists")
    lists = [ready["st_value"] + i for i in range(0, ready["st_size"], LIST_SIZE)]
    return stack_end, lists + [image.address(n) for n in TASK_LISTS]


def task_entries(image, extra):
    out = {}
    for name in (*KNOWN_TASKS, *extra):
        found = {s["st_value"] for n, all_ in image.symbols.items() if is_function(n, name) for s in all_}
        if not found and name in extra:
            raise PolicyError(f"allowed_tasks: function {name} does not exist in the firmware")
        out |= dict.fromkeys(found, name)
    return out


def build(image, extra_tasks=()):
    start, size, hole, digest = iram(image)
    stack_end, lists = freertos(image)
    tasks = sorted(task_entries(image, extra_tasks))
    vptrs = sorted(objects(image).items())
    arrays = component_arrays(image)
    handlers = image.symbol("s_intr_handlers")
    tables = struct.pack(f"<{len(lists) + len(tasks)}I", *lists, *tasks)
    tables += b"".join(struct.pack("<2I", *pair) for pair in (*vptrs, *arrays))
    # Only chips with a CLIC (ESP32-C5) have this table.
    interrupt_table = [image.address("_mtvt_table")] if "_mtvt_table" in image.symbols else []
    layout = HEADER_CLIC if interrupt_table else HEADER
    header = layout.pack(
        MAGIC, layout.size + len(tables), start, size, *hole, digest,
        start, image.address("_text_start"), start + size, image.address("_text_end"),
        image.address("_vector_table"), handlers["st_value"], handlers["st_size"] // 8,
        image.address("uxSchedulerSuspended"), stack_end,
        len(lists), len(tasks), len(vptrs), len(arrays), *interrupt_table,
    )  # fmt: skip
    return header + tables


def reference(checks, interval_max, storage):
    return REFERENCE.pack(b"ATTR", sum(1 << CHECKS.index(c) for c in checks), interval_max, storage == "release")


def patch(path, extra_tasks=(), trailer=b""):
    """Writes the policy into the ELF and returns it."""
    with path.open("r+b") as f:
        image = Image(f)
        policy = build(image, extra_tasks)
        slot = image.symbol("att_policy")
        expected = image.elf.get_section_by_name(".flash.appdesc")["sh_addr"] + APP_DESC_SIZE
        if slot["st_value"] != expected:
            raise PolicyError(f"Policy is at 0x{slot['st_value']:x} instead of 0x{expected:x}")
        space = min(slot["st_size"], MAX_SIZE) - len(trailer)
        if len(policy) > space:
            raise PolicyError(f"Policy is too large with {len(policy)} bytes, there is room for {space}")
        offset = image.file_offset(slot["st_value"], slot["st_size"])
        f.seek(offset)
        f.write((policy + trailer).ljust(slot["st_size"], b"\0"))
    return policy


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("elf", type=Path)
    p.add_argument("--allowed-tasks", default="", help="additional entry functions, separated by commas")
    p.add_argument("--checks", required=True, help="selected checks, separated by commas")
    p.add_argument("--interval-max", type=int, required=True, help="seconds")
    p.add_argument("--storage", choices=("development", "release"), required=True, help="Secure Storage mode")
    a = p.parse_args()
    try:
        policy = patch(
            a.elf,
            [n for n in a.allowed_tasks.split(",") if n],
            reference(a.checks.split(","), a.interval_max, a.storage),
        )
    except (PolicyError, StopIteration) as err:
        sys.exit(f"attestation: cannot create the policy: {err or type(err).__name__}")
    counts = HEADER.unpack_from(policy)[-4:]
    print(f"attestation: policy with {len(policy)} bytes: {counts[1]} tasks, {counts[2]} vtable pointers")


if __name__ == "__main__":
    main()
