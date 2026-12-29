"""Schema: supported configuration is accepted, everything else is clearly rejected."""

import subprocess
import sys

import pytest

from paths import ROOT

BASE = """
esphome: {{name: t}}
esp32:
  variant: {variant}
  {esp32}
  framework:
    type: {fw}
    version: {version}
    advanced: {{{advanced}}}
{radio}
api:
ota:
  - platform: esphome
    {ota}
external_components:
  - source: {{type: local, path: {components}}}
attestation: {attestation}
{extra}
"""


TWO_TIMERS = """
opentherm: {in_pin: 4, out_pin: 5}
output:
  - {platform: ac_dimmer, id: d, gate_pin: 6, zero_cross_pin: 7}
"""


def run(tmp_path, **kw):
    values = dict(
        variant="esp32c6",
        esp32="",
        fw="esp-idf",
        version="6.1.1",
        advanced="",
        ota="",
        attestation="",
        extra="",
        radio="wifi: {ssid: a, password: aaaaaaaa}",
    )
    values.update(kw, components=ROOT / "components")
    cfg = tmp_path / "t.yaml"
    cfg.write_text(BASE.format(**values))
    p = subprocess.run([sys.executable, "-m", "esphome", "config", str(cfg)], capture_output=True, text=True)
    return p.returncode, p.stdout + p.stderr


@pytest.mark.parametrize("variant", ["esp32c5", "esp32c6"])
def test_valid(tmp_path, variant):
    rc, out = run(tmp_path, variant=variant)
    assert rc == 0, out


def test_h2_with_thread(tmp_path):
    rc, out = run(tmp_path, variant="esp32h2", radio="network: {enable_ipv6: true}\nopenthread: {network_key: 0x1}")
    assert rc == 0, out


@pytest.mark.parametrize("name", ["existing_device", "existing_device_4mb"])
def test_existing_configs_need_no_other_change(name):
    cmd = [sys.executable, "-m", "esphome", "config", str(ROOT / "tests" / f"{name}.yaml")]
    p = subprocess.run(cmd, capture_output=True, text=True)
    assert p.returncode == 0, p.stdout + p.stderr


@pytest.mark.parametrize(
    "change, message",
    [
        ({"variant": "esp32c3"}, "only available on ESP32C5, ESP32C6, ESP32H2"),
        ({"version": "5.5.6"}, "for ESP-IDF 6.1.1 only"),
        ({"esp32": "partitions: t.yaml"}, "custom partition file"),
        ({"advanced": "assertion_level: DISABLE"}, "ESP-TEE needs assertions"),
        ({"ota": "allow_partition_access: true"}, "allow_partition_access"),
        ({"advanced": "nvs_encryption: {key_id: 1}"}, "burns an eFuse"),
        ({"attestation": "{signer: {key_id: much_too_long_a_name}}"}, "key_id"),
        ({"attestation": "{hash: md5}"}, "hash"),
        ({"attestation": "{collectors: [app_hash]}"}, "app_hash and tee_hash"),
        ({"attestation": "{oem_id: '1234'}"}, "oem_id"),
        # Options that are not implemented yet must not be accepted silently.
        ({"attestation": "{signer: {type: ds_rsa}}"}, "not implemented yet"),
        ({"attestation": "{collectors: [app_hash, tee_hash, iram, iram]}"}, "only once"),
        ({"attestation": "{collectors: [app_hash, tee_hash, stack]}"}, "Unknown value 'stack'"),
        (
            {"attestation": "{collectors: [app_hash, tee_hash], runtime: {interval_min: 30s}}"},
            "at least one runtime check",
        ),
        ({"attestation": "{runtime: {interval_min: 3min}}"}, "greater than interval_max"),
        ({"attestation": "{runtime: {interval_min: 1s}}"}, "at least 5s"),
        ({"attestation": "{runtime: {allowed_tasks: ['a::b']}}"}, "without namespace"),
        ({"extra": TWO_TIMERS}, "both GPTimers"),
        ({"variant": "esp32c5", "extra": "psram: {mode: quad}"}, "write to PSRAM"),
        ({"attestation": "{encryption: cose_encrypt0}"}, "encryption"),
    ],
)
def test_rejected(tmp_path, change, message):
    rc, out = run(tmp_path, **change)
    assert rc != 0
    assert message in out
