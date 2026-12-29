# Decision: tee_ecdsa or ds_rsa

Basis: ESP-IDF v6.1.1, ESP32-C6. Marking as in [findings.md](findings.md): [source], [compiled], [assumption]. None of this was measured on hardware.

## Recommendation

**Stay with `tee_ecdsa`. `ds_rsa` should not replace the key in Secure Storage.**

- `ds_rsa` has exactly one real advantage: a compromised TEE cannot **copy** the key. It can still sign with it.
- The MPI accelerator that DS uses internally is open to the REE. That would have to be clarified and locked first.
- `ds_rsa` strictly needs a burned eFuse block and a key that is created outside the chip. `tee_ecdsa` works for development without eFuses.
- When the flash is read out, both are equivalent as soon as Secure Storage runs in release mode.

A later implementation (phase 7) is only worthwhile if copying the key is a real concern despite Secure Boot.

## Questions in detail

### Are DS and HMAC exclusive to the TEE?

The registers yes, the function no [source]:

- DS, HMAC, AES, SHA and ECC are locked via APM (`esp_tee_apm_prot_cfg.c`, region 7 ends before ECC).
- But the REE reaches DS and HMAC through services 99–106 and 111 (`sec_srv_tbl_default.yml`). `_ss_esp_ds_sign` only rejects two key IDs: the one of Secure Storage (release mode) and the one for PBKDF2.
- Consequence: if the REE knows the encrypted RSA parameters, DS becomes a **free signing oracle**. Without flash encryption these parameters are readable in flash.

Countermeasure without an IDF patch: set `CONFIG_SECURE_TEE_PBKDF2_EFUSE_HMAC_KEY_ID` to the DS key block. The services then reject this ID. The option is not meant for this and would have to be secured by a test.

### Can the DS driver be used in the TEE, and what does it cost?

Yes. `esp_ds.c` is already compiled in the TEE build and linked through the service table.

| Item | Size | Evidence |
|---|---|---|
| DS and HMAC code | 3.1 KB flash, **already included anyway** | [compiled] |
| PSS padding | about 1.4 KB flash | [compiled] |
| Encrypted parameters (`esp_ds_data_t`) | about 1.2 KB flash or RAM | [source] |
| Buffers for message and signature (RSA-3072) | 2 × 384 B RAM | [source] |

The PSA driver for DS needs FreeRTOS and is not an option in the TEE. That leaves the low-level API `esp_ds_sign()`.

### Can the REE interfere or read something through the MPI accelerator?

**Interfere: very likely yes.** The RSA registers and their clock and reset control (`PCR_RSA_CONF_REG`) are writable for the REE (APM regions 7 and 9). REE interrupts also run during the signature. So the REE can make it fail.

**Read: unclear.** What matters is whether the hardware locks the RSA memory while DS uses it. The IDF source code says nothing about this. The Technical Reference Manual would have to answer it, followed by a hardware test.

A remedy would be to lock RSA via APM as well and set `CONFIG_MBEDTLS_HARDWARE_MPI=n`. The REE then computes RSA in software.

### Does it collide with ESPHome?

- The native API and ESPHome OTA do not use RSA. There is no conflict there [assumption, not checked in detail].
- `http_request`, MQTT with TLS and signed OTA images with RSA use the accelerator. With MPI locked they become slower.
- Using DS yourself for TLS client certificates would only work with a second eFuse key.

### Key size, duration, token size

| | ES256 | PS256, 2,048 bits | PS256, 3,072 bits |
|---|---|---|---|
| Signature | 64 B | 256 B | 384 B |
| Token (estimate) | about 590 B | about 780 B | about 910 B |
| As Base64 | about 790 characters | about 1,050 | about 1,220 |

3,072 bits is the maximum of the C6 (`SOC_DS_SIGNATURE_MAX_BIT_LEN`).

Duration: There is no known published value for DS on the C6. Upper limits from the IDF tests (`crypto_performance.h`) give an indication, they are not measured values:

- P-256 point multiplication on the C6: 8.4 ms at most. This is the main effort of an ES256 signature.
- RSA-3072 with a private key on C3 and H2, without DS: 670 ms at most.

### PSS padding with an existing library?

Yes, with `esp_rsa_ds_pad_v21_encode()` from the IDF (`psa_crypto_driver_esp_rsa_ds_utilities.c`). The file is not part of the TEE build and is tied to `CONFIG_MBEDTLS_SSL_PROTO_TLS1_3`. We would have to include it ourselves. RSA is completely disabled in the TEE configuration of mbedTLS.

### Provisioning

1. The RSA key and the HMAC key are created on your computer. It is not possible in the TEE because RSA is disabled there.
2. The RSA parameters are encrypted with an AES key derived from the HMAC key.
3. The HMAC key is burned into an eFuse block (purpose `HMAC_DOWN_DIGITAL_SIGNATURE`, read protected). **You do this yourself.**
4. Delete the plaintext keys. Secure overwriting is not reliable on SSDs. They should therefore only be kept in a RAM disk without swap.

With `tee_ecdsa` the key is created in the TEE and never leaves it.

### Rotation and eFuse blocks

The C6 has 6 key blocks:

| Purpose | Blocks |
|---|---|
| Secure Boot | 1 to 3 |
| Flash encryption | 1 (not possible in KEY5) |
| Secure Storage in release mode | 1 |
| DS, only for `ds_rsa` | 1 |
| **Free with `tee_ecdsa`** | **1 to 3** |
| **Free with `ds_rsa`** | **0 to 2** |

- `tee_ecdsa`: create a new key, register again. No eFuse needed.
- `ds_rsa`: a new RSA key needs the AES key from step 2. If you kept it, a new parameter package is enough. If you deleted it, every rotation costs another block.
- If the TEE is compromised, `tee_ecdsa` requires a rotation. With `ds_rsa` it is enough to repair the TEE, provided the MPI question is settled.

## Comparison

"Hardened" means: Secure Boot, flash encryption, Secure Storage in release mode, JTAG locked.

| Attack | `tee_ecdsa` | `ds_rsa` |
|---|---|---|
| REE compromised | key neither readable nor usable if our service checks the TEE-only flag | oracle through IDF services if not locked. MPI open. **Weaker** |
| TEE compromised | attacker signs **and copies** the key | attacker signs but does not copy. **Stronger** |
| Flash read out, development mode | key exposed | only encrypted parameters. **Stronger** |
| Flash read out, hardened | protected | protected |
| Physical access without hardening | TEE replaceable, then the key can be copied | TEE replaceable, then signing is only possible on the device |
| Physical access, hardened | not assessed against side-channel and fault attacks | same |

The advantage in development mode does not count in practice: `ds_rsa` already requires an eFuse there. Whoever burns a block anyway can use it for the release mode of Secure Storage.

## Rejected third option

The IDF can derive ECDSA keys at runtime via PBKDF2 from an eFuse key, without storing them in flash. But service 181 lets the REE sign with a freely chosen salt. As soon as the salt is known, that would be a signing oracle.

## If you want ds_rsa later

To be clarified before phase 7:

1. Technical Reference Manual: is the RSA memory locked for software during DS?
2. Lock MPI via APM and measure the effects on ESPHome.
3. Test that services 99–106 and 111 reject our key block.
