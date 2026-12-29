# Hardening a device

**eFuses cannot be reset. You run all burn commands yourself.** This project burns nothing and sets no option that burns at boot. The steps are derived from the ESP-IDF 6.1.1 documentation and **not tested on hardware**. Try them first on a device that you can afford to lose.

Without hardening the verifier returns `warning` at best:

| Missing | Consequence |
|---|---|
| Secure Boot | Whoever can write the flash can replace the TEE. The fake TEE can then claim anything. |
| Release mode of Secure Storage | The signing key is encrypted with a publicly known key and can be read from flash. |
| JTAG lock | The TEE's memory can be read with a debugger. |

## Before you start

```bash
espefuse --port PORT summary
```

This command only reads. Keep the output. The C6 has 6 key blocks (KEY0 to KEY5), see [signer-decision.md](signer-decision.md).

## Order

The firmware must match each stage, otherwise the device will no longer start. **The build does not support these stages yet.** The component is fixed to development mode, and signing the appended TEE is untested. Only carry out the steps once support is available.

1. **HMAC key for Secure Storage.** Generate 32 random bytes and burn them into a free block with the purpose `HMAC_UP`. Then build `SECURE_TEE_SEC_STG_MODE_RELEASE` with this block number. The existing storage becomes unreadable, the device gets a new key and a new UEID and must be registered again.

   ```bash
   openssl rand -out hmac_key.bin 32
   ```

   ```bash
   espefuse --port PORT burn-key BLOCK_KEY4 hmac_key.bin HMAC_UP
   ```

2. **Secure Boot V2.** Set your own `oem_id` first, for example from `openssl rand -hex 16`, and use it for all your devices. With Secure Boot the token says that the manufacturer named there authorized the firmware (RFC 9711, 4.2.8), and that is now you. For this the TEE image must shrink to 128 KB, it is currently 143 KB, or the TEE partitions must become larger. The key hash ends up in up to three blocks. Bootloader, TEE and app must be signed with the same key. If you lose the signing key, no more updates are possible. Instructions: ESP-IDF, "Secure Boot V2".

3. **Flash encryption.** Protects the Wi-Fi password and the firmware from being read out. Instructions: ESP-IDF, "Flash Encryption".

4. **Lock debugging.** Restrict `DIS_PAD_JTAG`, `DIS_USB_JTAG` and the download mode (`ENABLE_SECURITY_DOWNLOAD`). Only then does the TEE report `dbgstat` 4. After that, flashing via USB is only possible to a limited extent or not at all.

## Afterwards

1. Read `espefuse summary` again and check yourself that `SECURE_BOOT_EN` is set.
2. Register the device again and confirm Secure Boot:

   ```bash
   attctl enroll device.yaml --secure-boot --replace
   ```

   This only works with `attctl`. Enrolling a device again in the dashboard with "Replace key" withdraws this confirmation.

The verifier does not rely on `oemboot` in the token alone, because a replaced TEE could forge it.
