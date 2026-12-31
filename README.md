<div align="center">

<img src="docs/icon.svg" alt="" width="80">

# Remote Attestation for ESPHome

**Is my ESPHome device really running the software I installed?**

[![Release](https://img.shields.io/github/v/release/michisec/remote-attestation-for-esphome?include_prereleases&label=release)](https://github.com/michisec/remote-attestation-for-esphome/releases)
[![Test](https://img.shields.io/github/actions/workflow/status/michisec/remote-attestation-for-esphome/test.yml?branch=main&label=test)](https://github.com/michisec/remote-attestation-for-esphome/actions/workflows/test.yml)
[![Chips](https://img.shields.io/badge/chips-ESP32--C5%20%7C%20C6%20%7C%20H2-E7352C?logo=espressif&logoColor=white)](#what-you-need)
[![License](https://img.shields.io/github/license/michisec/remote-attestation-for-esphome)](LICENSE)

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/michisec/remote-attestation-dashboard/main/docs/images/dashboard-dark.png">
  <img src="https://raw.githubusercontent.com/michisec/remote-attestation-dashboard/main/docs/images/dashboard-light.png" alt="The dashboard with four devices. One is not trusted because its firmware is unknown." width="800">
</picture>

The [dashboard](https://github.com/michisec/remote-attestation-dashboard), one of the [four parts](#the-four-parts)

</div>

A protected area of the chip (ESP-TEE) measures the firmware, checks the running system at random intervals and signs the result. The verifier, a small server in your home network, checks the signature and compares the firmware with the versions you approved. You see the outcome in the dashboard and in Home Assistant.

> [!WARNING]
> **Prototype.** Try it on a device you can spare. It does not protect against a targeted attacker yet: whoever can read the flash of the device can forge results. The [threat model](docs/threat-model.md) lists what is detected and what is not.

## Features

- **Firmware:** detects software that you did not approve
- **Runtime checks:** detect changes while the device is running
- **Updates:** over the air as usual, only [rare ones](docs/findings.md#joint-ota-for-app-and-tee) need USB
- **Local:** all results stay in your home network

## The four parts

| Repository | Content |
|---|---|
| **remote-attestation-for-esphome** (this one) | ESPHome component with the code for the protected area |
| [remote-attestation-verifier](https://github.com/michisec/remote-attestation-verifier) | Verifier, and `attctl` for the terminal |
| [remote-attestation-dashboard](https://github.com/michisec/remote-attestation-dashboard) | Web page that shows and manages devices, and the Home Assistant app |
| [remote-attestation-homeassistant](https://github.com/michisec/remote-attestation-homeassistant) | Integration for Home Assistant |

## What you need

- An **ESP32-C6**, **ESP32-C5** or **ESP32-H2** with at least 4 MB flash. The H2 has no Wi-Fi and needs a Thread network.
- **ESPHome 2026.12** and a USB cable for the first installation
- A computer that is always on, with **Docker**, or Home Assistant OS with [the app](https://github.com/michisec/remote-attestation-dashboard#home-assistant-app)
- For the display: **Home Assistant 2026.10** or later

> [!NOTE]
> **EXPERIMENTAL:** ESP32-C5 and ESP32-H2. Feel free to try them and [share your feedback](https://github.com/michisec/remote-attestation-for-esphome/issues).

## Get started

### 1. Start the verifier and the dashboard

Follow [Get started](https://github.com/michisec/remote-attestation-dashboard#get-started) of the dashboard. It also shows the admin token you need in step 4. Only use both in your home network, the connection is not encrypted.

### 2. Extend your YAML

Append this to the YAML of your device:

```yaml
external_components:
  - source: github://michisec/remote-attestation-for-esphome
    components: [attestation]

attestation:
```

It also needs an `api:` with an encryption key, which ESPHome adds by default.

### 3. Install once via USB

> [!IMPORTANT]
> This erases everything on the device, including saved settings.

Connect the device and run both commands. `my-device.yaml` stands for the YAML of your device:

```bash
esptool erase-flash
```

```bash
esphome run my-device.yaml
```

### 4. Add the device

Open the dashboard and click **Add device**. Sign in with the admin token from step 1, then enter:

| Field | Where to find it |
|---|---|
| IP address | in the device log or in your router |
| API key | in your YAML under `api: encryption: key` |
| Firmware file | `.esphome/build/my-device/build/firmware.ota.bin` next to your YAML |

The dashboard checks the device right away. **Limited** is the best result at the moment.

No file at hand? Select **Take over what the device runs now**, but only for a device you have just flashed yourself. It accepts whatever is running and only notices later changes.

### 5. Show it in Home Assistant

Follow the [installation](https://github.com/michisec/remote-attestation-homeassistant#installation) of the integration. The address of the verifier is `http://ADDRESS:8080`.

## What the result means

| Dashboard | Home Assistant | Meaning |
|---|---|---|
| **Trusted** | **Trusted** | Everything is valid and the device is [hardened](docs/hardening.md). Not reachable yet. |
| **Limited** | **Valid, with limitations** | The right firmware is running and all checks passed, but the chip is not locked against physical access. |
| **Not trusted** | **Untrusted** | Signature, firmware or a runtime check is wrong. The reason is shown next to it. |

## Updating a device

1. Build the new firmware: `esphome compile my-device.yaml`
2. In the dashboard, click **Add firmware** and select the new `firmware.ota.bin`.
3. Install it over Wi-Fi as usual: `esphome upload my-device.yaml`

Do not build again between steps 2 and 3, otherwise the file no longer matches. Without step 2, the device counts as untrusted.

[attctl](https://github.com/michisec/remote-attestation-verifier#attctl) does all of this with one command: `attctl deploy my-device.yaml`.

Something does not work? See [Troubleshooting](docs/troubleshooting.md).

## More

- **Use:** [Configuration](docs/configuration.md), [Troubleshooting](docs/troubleshooting.md), [attctl](https://github.com/michisec/remote-attestation-verifier#attctl)
- **Security:** [Threat model](docs/threat-model.md), [Hardening](docs/hardening.md)
- **Development:** [Status and building](docs/development.md), [Hardware test](docs/hardware-test.md), [Windows](docs/windows.md)
- **Background:** [Findings](docs/findings.md), [Signers](docs/signer-decision.md), [Token format](docs/eat-profile.md)

## License

[Apache License 2.0](LICENSE). This is an independent community project, not affiliated with or endorsed by ESPHome or the Open Home Foundation.
