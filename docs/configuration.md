# Configuration of the device

You need none of this to get started, see the [README](../README.md). All options have default values. The examples for the [C6](../examples/esp32c6.yaml), [C5](../examples/esp32c5.yaml) and [H2](../examples/esp32h2.yaml) list them.

## The device

**What changes on the device:**

| | |
|---|---|
| First installation | once via USB, with `esptool erase-flash` before it, saved settings are lost |
| After that | OTA as usual, app and TEE together |
| RAM | 45 KB go to the TEE, 49 KB on the C5 |
| OTA slot with 4 MB flash | 1,600 instead of 1,792 KB |
| The app itself | does not get larger |
| Flash access | according to Espressif up to 37% slower for reads, 11% for writes |

**Large firmware:** If app and TEE do not fit into the slot together, the build tells you. If the TEE has changed, you then upload it separately first:

```bash
esphome upload device.yaml --file .esphome/build/DEVICE/build/esp_tee.ota.bin
```

**Cannot be combined:** a custom partition file, `allow_partition_access`, `assertion_level: DISABLE`, `nvs_encryption`, `psram` (C5) and, with runtime checks, two of the components `ac_dimmer`, `hdmi_cec`, `opentherm` at the same time (the chips only have two suitable timers). The configuration is then rejected with an explanation.

**`deep_sleep`:** With runtime checks the device probably crashes when it falls asleep. ESP-IDF then runs code in LP RAM, which the TEE blocks. Not tried out. If you need `deep_sleep`, deselect the runtime checks with `collectors: [app_hash, tee_hash]`.

## Runtime checks

On every request and additionally at random intervals. Only the TEE knows the intervals.

| `collectors` | What is checked |
|---|---|
| `iram` | program code in RAM is unchanged |
| `mmu` | only the app's flash pages are mapped, memory permissions are unchanged |
| `tasks` | every task was started with an allowed function, interrupts point to real code |
| `vtables` | every ESPHome object calls its own methods |

A violation stays visible until the restart, even if it has already been removed. The build computes the expected state itself.

```yaml
attestation:
  runtime:
    interval_min: 30s
    interval_max: 120s
    allowed_tasks: [my_task]
```

You only need **`allowed_tasks`** if your own code or a third-party component starts FreeRTOS tasks. Otherwise `tasks` reports a violation. The device log then shows the address of the function:

```text
Last deviation in tasks: address 0x4082F1A0, found 0x42051234
```

## The other parts

| Part | Where it is described |
|---|---|
| Verifier, `ATT_*` variables | [remote-attestation-verifier](https://github.com/michisec/remote-attestation-verifier) |
| Dashboard, `DASH_*` variables, Home Assistant app, Docker without Compose | [remote-attestation-dashboard](https://github.com/michisec/remote-attestation-dashboard) |
| Integration, discovery, entities | [remote-attestation-homeassistant](https://github.com/michisec/remote-attestation-homeassistant) |

Devices with `attestation:` also announce themselves via mDNS (TXT record `attestation=1` on `_esphomelib._tcp`), so that Home Assistant can offer them. This needs `mdns:` to be enabled (the default). With Thread, the device sends the record to the border router, which announces it in the home network. The record is only a hint: the verdict still comes from the verifier.
