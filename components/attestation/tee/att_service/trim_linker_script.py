"""Removes code from the TEE's RAM that does not have to be there.

ESP-IDF puts whole libraries into RAM in the TEE linker script. That is only needed for code that runs
while the flash cache is disabled. The parts here only run at startup or are called from code that is
in flash itself. Without their line, the general rule for flash code picks them up.
"""

from pathlib import Path
import sys

SECTIONS = "(.literal .text .literal.* .text.*)"
REMOVE = (
    # runs once before the REE starts
    "*libmain.a:esp_tee_pmp_pma_prot_cfg.c*",
    "*libmain.a:esp_tee_apm_prot_cfg.c*",
    # called from the attestation service and the OTA services, both in flash
    "*libtee_sec_storage.a:*",
    "*libtee_ota_ops.a:*",
)
# Only the flash driver in bootloader_support needs the RAM. It is the same in a normal app.
REPLACE = {"*libbootloader_support.a:*": "*libbootloader_support.a:bootloader_flash*.c*"}


def trim(text):
    for old, new in {**dict.fromkeys(REMOVE, ""), **REPLACE}.items():
        line = old + SECTIONS
        if text.count(line) != 1:
            raise SystemExit(f"attestation: '{old}' not found in the TEE linker script, different ESP-IDF version?")
        text = text.replace(line, new and new + SECTIONS)
    return text


if __name__ == "__main__":
    path = Path(sys.argv[1])
    script = path.read_text()
    marker = "/* attestation: "  # the rest differs in build folders created by older versions
    if not script.startswith(marker):
        path.write_text(marker + "trimmed */\n" + trim(script))
