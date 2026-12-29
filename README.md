# Remote Attestation for ESPHome

**Is my ESPHome device really running the software I installed?** This project answers that and shows the result in Home Assistant.

A protected area of the chip (ESP-TEE) measures the firmware, checks the running system at random intervals and signs the result. A small server in your home network, the verifier, checks the signature and compares it with the firmware you approved.

> [!WARNING]
> **Prototype.** Try it on a device you can spare. It does not protect against a targeted attacker yet, see [Limits](#limits).

The project has four parts:

| Repository | Content |
|---|---|
| **remote-attestation-for-esphome** (this one) | ESPHome component with the code for the protected area |
| [remote-attestation-verifier](https://github.com/michisec/remote-attestation-verifier) | verifier, and `attctl` for the terminal |
| [remote-attestation-dashboard](https://github.com/michisec/remote-attestation-dashboard) | web page that shows and manages devices, and the Home Assistant app |
| [remote-attestation-homeassistant](https://github.com/michisec/remote-attestation-homeassistant) | integration for Home Assistant |

This is an independent community project, not affiliated with or endorsed by ESPHome or the Open Home Foundation.

## What you need

- An **ESP32-C6**, **ESP32-C5** or **ESP32-H2** with at least 4 MB flash. C5 and H2 have not been tested on real hardware yet. The H2 has no Wi-Fi and needs a Thread network.
- **ESPHome 2026.12** and a USB cable for the first installation
- A computer that is always on, with **Docker**
- For the display: **Home Assistant 2026.10** or later

## Getting started

### 1. Start the verifier and the dashboard

```bash
git clone https://github.com/michisec/remote-attestation-dashboard && cd remote-attestation-dashboard
```

```bash
echo "ATT_ADMIN_TOKEN=$(openssl rand -hex 24)" > verifier.env
```

```bash
docker compose up -d --build
```

The dashboard is now at `http://localhost:8081`. On Windows without Docker, use [these commands](https://github.com/michisec/remote-attestation-dashboard/blob/main/docs/windows.md).

### 2. Extend your YAML

Append this to the YAML of your device. There is nothing to adjust:

```yaml
external_components:
  - source: github://michisec/remote-attestation-for-esphome
    components: [attestation]

attestation:
```

Your device also needs an `api:` with an encryption key. ESPHome adds one to every new device by default.

### 3. Install once via USB

> [!IMPORTANT]
> This erases everything on the device, including saved settings.

Connect the device and run both commands. They find the USB port themselves or ask for it:

```bash
esptool erase-flash
```

```bash
esphome run my-device.yaml
```

### 4. Add the device

Open the dashboard and click **Add device**. Sign in with the token from the file `verifier.env`, then enter:

| Field | Where to find it |
|---|---|
| IP address | in the device log or in your router |
| API key | in your YAML under `api: encryption: key` |
| Firmware file | `.esphome/build/my-device/build/firmware.ota.bin` next to your YAML |

The dashboard checks the device right away. **Limited** is what you want to see, it is the best result at the moment.

No file at hand? Select **Take over what the device runs now**. This only notices later changes: a device that was already manipulated is accepted as it is, so use it only for a device you have just flashed yourself. Results are marked with `reference_from_device`. Updates are still added as a file.

### 5. Show it in Home Assistant

1. Add the device to the ESPHome integration as usual.
2. In HACS, add `https://github.com/michisec/remote-attestation-homeassistant` under **Custom repositories** as an **Integration** and install **Remote Attestation for ESPHome**. Without HACS, copy `custom_components/esphome_attestation` from there into the `custom_components` folder of your configuration.
3. Restart Home Assistant. It then discovers the device under **Settings → Devices & services**.
4. Enter the address of the verifier, for example `http://ADDRESS:8080`. This is only needed for the first device.

If the device is not discovered, add the integration **Remote Attestation for ESPHome** there and then choose **Add device**.

Your device now has the entities **Trusted**, **Attestation**, **Last check** and **Check now**. It is checked every 15 minutes.

## What the result means

| Dashboard | Home Assistant | Meaning |
|---|---|---|
| **Trusted** | **Trusted** | Everything is valid and the device is hardened. Not reachable yet, because the build does not support [hardening](docs/hardening.md) so far. |
| **Limited** | **Valid, with limitations** | The right firmware is running and all checks passed, but the chip is not locked against physical access. |
| **Not trusted** | **Untrusted** | Signature, firmware or a runtime check is wrong. The reason is shown next to it. |

## Updating a device

1. Build the new firmware: `esphome compile my-device.yaml`
2. In the dashboard, click **Add firmware** and select the new `firmware.ota.bin`.
3. Install it over Wi-Fi as usual: `esphome upload my-device.yaml`

If you forget step 2, the device counts as untrusted until you add the file. Do not build again between steps 2 and 3, otherwise the file no longer matches.

[attctl](https://github.com/michisec/remote-attestation-verifier/blob/main/docs/attctl.md) does all of this with one command: `attctl deploy my-device.yaml`.

## If something does not work

| Problem | Solution |
|---|---|
| The device does not start after the first installation | Erase the flash (step 3) and install again. Old data confuses the key storage. |
| "Unknown app hash" or "App hash and TEE hash are unknown" | Add the firmware file that is running on the device in the dashboard. |
| "Runtime check tasks failed" with your own C++ code or a third-party component | The code starts its own task. Add it to [`allowed_tasks`](docs/configuration.md#runtime-checks). |
| "This device already exists" after erasing the flash | The device has a new key. Add it again and select **Replace key**. |
| "SRP client reported an error: Duplicated" in the log, or a device with Thread is not discovered after erasing the flash | The border router still reserves the name for the old key of the device, for about eight days. Give the device a new `name:` in the YAML and install it again without erasing. Then add it in the dashboard under the new name. |
| The configuration is rejected | Some options [cannot be combined](docs/configuration.md#the-device) with `attestation:`, the message names them. |

## Limits

- The signing key is encrypted with a publicly known key. Whoever can read the flash of the device can forge results.
- ESP-IDF 6.1.1 checks flash commands of the app incompletely. A compromised app can probably reach the flash area of the TEE that way. Newer versions of ESP-IDF fix this, ESPHome does not use them yet.
- Attacks that only change data or reuse existing code are not detected.
- Results and the admin token cross the network without encryption. Only use it in your home network.

The [threat model](docs/threat-model.md) lists what is detected and what is not.

## More

| Document | Content |
|---|---|
| [Configuration](docs/configuration.md) | all options, runtime checks, memory usage |
| [Dashboard](https://github.com/michisec/remote-attestation-dashboard), [Home Assistant](https://github.com/michisec/remote-attestation-homeassistant) | settings, Home Assistant app, entities |
| [attctl](https://github.com/michisec/remote-attestation-verifier/blob/main/docs/attctl.md) | everything in the terminal |
| [Threat model](docs/threat-model.md), [Hardening](docs/hardening.md) | what is detected, how to lock the chip |
| [Development](docs/development.md), [Hardware test](docs/hardware-test.md), [Windows](docs/windows.md) | status, building, testing |
| [Findings](docs/findings.md), [Signers](docs/signer-decision.md), [Token format](docs/eat-profile.md) | background |

## License

[Apache License 2.0](LICENSE)
