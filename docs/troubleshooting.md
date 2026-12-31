# Troubleshooting

| Problem | Solution |
|---|---|
| The device does not start after the first installation | Erase the flash ([step 3](../README.md#3-install-once-via-usb)) and install again. Old data confuses the key storage. |
| "Unknown app hash" or "App hash and TEE hash are unknown" | Add the firmware file that is running on the device in the dashboard. |
| "Runtime check tasks failed" with your own C++ code or a third-party component | The code starts its own task. Add it to [`allowed_tasks`](configuration.md#runtime-checks). |
| "This device already exists" after erasing the flash | The device has a new key. Add it again and select **Replace key**. |
| "SRP client reported an error: Duplicated" in the log, or a device with Thread is not discovered after erasing the flash | The border router still reserves the name for the old key of the device, for about eight days. Give the device a new `name:` in the YAML and install it again without erasing. Then add it in the dashboard under the new name. |
| The configuration is rejected | Some options [cannot be combined](configuration.md#the-device) with `attestation:`, the message names them. |
| The result mentions `reference_from_device` | The firmware was taken over from the device instead of a file. This only notices later changes. For a stricter check, add the firmware file in the dashboard. |
