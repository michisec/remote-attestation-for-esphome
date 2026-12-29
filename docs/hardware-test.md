# Testing on the device

**None of this is permanent.** Only burned eFuses would be permanent, and the images contain no code for that. The tests check this. The only exception is in ESP-IDF itself, in every firmware for the H2: if there already is an ECDSA key in the eFuses of a chip older than v1.2, it burns `ECDSA_FORCE_USE_HARDWARE_K` at startup. On a chip without burned keys this never happens. The flash is overwritten, and the backup from step 1 restores it completely.

Connect the board through the USB port of the chip ("USB" on the DevKit, not "UART"). Adjust `PORT`. The commands are for the C6. On the C5 replace `esp32c6` with `esp32c5` and `attestation-demo` with `attestation-demo-c5`, likewise on the H2 with `h2`; there is no example for step 6 yet.

1. Before you start: only read the eFuses, back up the flash. The backup contains the Wi-Fi password and keys of the previous device.

   ```bash
   export PORT=/dev/ttyACM0
   ```

   ```bash
   espefuse --chip esp32c6 --port $PORT summary --format json --file efuse-before.json
   ```

   ```bash
   esptool --port $PORT read-flash 0 ALL backup.bin && esptool --port $PORT verify-flash 0 backup.bin
   ```

2. Erase the flash and install via USB. Without erasing, the TEE's key storage reads old data and may not start.

   ```bash
   esptool --port $PORT erase-flash
   ```

   ```bash
   esphome run examples/esp32c6.yaml --device $PORT
   ```

   Expected in the log: `TEE response: 0x41545403` and a `TEE version`. Leave this log open and run the following steps in a second terminal.

3. Check without a running verifier. The IP address is in the log:

   ```bash
   attctl test examples/esp32c6.yaml --host ADDRESS
   ```

   Expected: `valid, with limitations`, in the log `Done after ... ms and ... steps, longest TEE call ... us`.

4. For permanent use, [enroll](../README.md#4-add-the-device) the device.

   Then check UEID and boot seed in the database of the verifier, in the tables `devices` and `states`. **Not tested on any chip yet**, on the PC both are simulated:

   - `ueid` is `02` and the MAC address that `espefuse summary` shows as `MAC`. It is still the same after step 2 is repeated. The device has a new key then, so register it again with `attctl enroll examples/esp32c6.yaml --replace` before you continue.
   - `bootseed` is the same for two checks in a row, and a different one after every restart. Disconnect the power completely at least ten times, because the random numbers are weak at boot.

5. Update over Wi-Fi without a change. Expected in the USB log: `TEE is already up to date`.

   ```bash
   esphome run examples/esp32c6.yaml --device attestation-demo.local --no-logs
   ```

6. Update over Wi-Fi with a modified TEE. Expected in the USB log: `Installing new TEE`, and a different `TEE version` after the restart. A check then reports `untrusted` until the new firmware is registered.

   ```bash
   esphome run examples/esp32c6-tee-update.yaml --device attestation-demo.local --no-logs
   ```

7. Back to the old state. The first command must complete without errors, the last one must not show any differences:

   ```bash
   esptool --port $PORT write-flash 0 backup.bin && esptool --port $PORT verify-flash 0 backup.bin
   ```

   ```bash
   espefuse --chip esp32c6 --port $PORT summary --format json --file efuse-after.json && diff efuse-before.json efuse-after.json
   ```
