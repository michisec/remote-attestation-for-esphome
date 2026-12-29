"""Folders of this and the other repositories, and the supported chips."""

import os
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
COMPONENT = ROOT / "components" / "attestation"

# Checkouts of the other parts for the end-to-end tests, next to this repository unless the variable says otherwise
VERIFIER = Path(os.environ.get("ATT_VERIFIER_REPO", ROOT.parent / "remote-attestation-verifier"))
DASHBOARD = Path(os.environ.get("ATT_DASHBOARD_REPO", ROOT.parent / "remote-attestation-dashboard"))
INTEGRATION = Path(os.environ.get("ATT_INTEGRATION_REPO", ROOT.parent / "remote-attestation-homeassistant"))

# Supported chips: example (without .yaml) -> name of the device in it
EXAMPLES = {"esp32c5": "attestation-demo-c5", "esp32c6": "attestation-demo", "esp32h2": "attestation-demo-h2"}
# What the TEE code gets from sdkconfig.h on the device
CHIP_FLAGS = {
    "esp32c5": ("-DCONFIG_IDF_TARGET_ESP32C5=1", "-DCONFIG_SOC_INT_CLIC_SUPPORTED=1"),
    "esp32c6": (),
    "esp32h2": ("-DCONFIG_IDF_TARGET_ESP32H2=1",),
}


def example_folder(chip):
    """Where ESPHome builds the example of a chip. Only exists after 'esphome compile'."""
    return ROOT / "examples" / ".esphome" / "build" / EXAMPLES[chip]
