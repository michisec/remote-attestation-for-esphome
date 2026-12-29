# Phase 0 – Findings

As of December 2026, with additions from phase 1 on OTA and memory. How statements are marked:

- **[source]** looked up in the source code or documentation of the pinned version
- **[compiled]** built with a throwaway project, not executed
- **[assumption]** plausible, but neither looked up nor tested

**Nothing was tested on hardware in phase 0.**

## 1. Pinned versions

| Component | Version | Commit |
|---|---|---|
| ESPHome | 2026.12.2 | `95e8e79b832f97cf3843e61dffa91364f1a465a0` |
| ESP-IDF | v6.1.1 ("recommended" in ESPHome) | `051e4c4eb20346e043cdd47bc388fde75ff8af63` |
| Toolchain | riscv32-esp-elf esp-15.2.0_20251204 | – |

ESPHome downloads the IDF from `esphome-libs/esp-idf`. `components/esp_tee` there is identical to the Espressif tag [source, via `diff`]. ESPHome builds the C6 natively with CMake/Ninja by default, not with PlatformIO. PlatformIO is deprecated (removal in 2027.2.0). We therefore only support `toolchain: esp-idf`.

Paths below: `IDF/` = ESP-IDF v6.1.1, `TEE/` = `IDF/components/esp_tee`, `ESPH/` = `esphome/` in ESPHome 2026.12.2.

## 2. Summary

| Question | Answer |
|---|---|
| Custom service in an ESPHome project? | Yes, without patching ESPHome or IDF. [compiled] |
| Which REE memory can the TEE read? | All of it: SRAM, LP RAM and mapped flash. [source] |
| A TEE timer of its own next to ESPHome? | Yes, proposal: TG1/T0. Needs a linker hook and an additional APM rule. [hook compiled, rest open] |
| ESPHome OTA with TEE partitions? | Yes, for app **and** TEE in one update. Only the first installation needs USB once. [compiled, update code tested on the PC] |
| Secure Storage without eFuses? | Yes, in development mode, but with a publicly known key. [source] |

Biggest risks for the next phases:

1. REE interrupts and even other REE tasks run **during** a TEE service. Without countermeasures, measurements are not atomic (section 5).
2. The REE can map any non-TEE flash as executable, and LP RAM is writable and executable. A plain IRAM hash is therefore not enough (section 4).
3. Without Secure Boot and SPI1 protection the REE can overwrite the TEE partition in flash (section 8).

## 3. Integrating the custom service

The documentation requires `include(custom_sec_srv.cmake)` before `project()` (`IDF/docs/en/security/tee/tee-advanced.rst`, "Adding Custom Secure Services"). But ESPHome generates the top-level `CMakeLists.txt` (`ESPH/build_gen/espidf.py`, `get_project_cmakelists`), and there is no place in it for custom text before `project()`.

**Solution:** With `cg.add_cmake_arg()` ESPHome sets arbitrary CMake variables before `project()`. The official CMake variable `CMAKE_PROJECT_TOP_LEVEL_INCLUDES` (CMake 3.24 and later) includes a file exactly once, in the first `project()` call. In its `project()` macro the IDF first calls the real `project()` and only then processes the components (`IDF/tools/cmake/project.cmake`). So the `CUSTOM_SECURE_SERVICE_*` properties are set in time.

```python
cg.add_cmake_arg("CMAKE_PROJECT_TOP_LEVEL_INCLUDES", ".../tee_project.cmake")
```

[compiled]: ESPHome firmware with `wifi`, `api` and `ota`, TEE image and a dummy service (ID 200). `firmware.factory.bin` contains the TEE image at the right address because ESPHome takes the list from `flasher_args.json`. A separately built TEE image is therefore probably not needed.

### Required adjustments

| Problem | Cause | Solution |
|---|---|---|
| CMake: `idf::tee_sec_storage` not found | `CONFIG_MBEDTLS_TEE_SEC_STG_ECDSA_SIGN` is on by default with TEE | set to `n`, as in `tee_basic` |
| Linker: `esp_log_vprint_func`, `esp_log_is_tag_loggable` missing in the TEE | from IDF 6.1 on, ESPHome uses Log V2 with `CONFIG_LOG_API_CONSTRAINED_ENV_SAFE=n` (`ESPH/components/logger/__init__.py`) | define both symbols in our TEE component (output via `esp_rom_vprintf`) |
| Own interrupt hook: `relocation truncated` | call via `jal` from IRAM | hook with `IRAM_ATTR` |

Further limits:

- The CMake path must not contain spaces (checked in `add_cmake_arg`).
- `assertion_level: DISABLE` does not work: the TEE requires HAL assertions (`#error` in `TEE/include/private/esp_tee_binary.h`). Our schema must catch this.
- The size check warns that the app does not fit into `tee_0`. The warning is harmless because it compares every app partition.
- `CONFIG_SECURE_TEE_ATTESTATION=n` turns off the built-in service, as required.

### Memory usage [compiled]

| | without TEE | with TEE |
|---|---|---|
| RAM available to the REE according to ESPHome | 452,112 B | 398,864 B (−52 KiB) |
| App image | 789,360 B | 773,872 B |
| TEE image | – | 136,368 B |
| Free TEE heap at startup | – | 15,072 B |

With `CONFIG_SECURE_TEE_EXT_FLASH_MEMPROT_SPI1=y` only 8,864 B of heap remain. The linker enforces at least 8,192 B.

**Today:** 45 KiB for the TEE, see section 15. In phases 1 to 5 it was 64 KiB.

## 4. Memory: what the TEE sees and what the REE may do

The TEE runs in M-mode, the REE in U-mode. The TEE may read all REE memory. `esp_tee_buf_in_ree()` (`TEE/subproject/main/include/esp_tee_memory_utils.h`) checks REE pointers including length 0 and overflow. We use this function.

Permissions of the REE (`TEE/subproject/main/soc/esp32c6/esp_tee_pmp_pma_prot_cfg.c`):

| Region | CPU permissions in U-mode |
|---|---|
| REE IRAM (code) | R-X |
| REE DRAM | RW- |
| REE flash (code / data) | R-X / R-- |
| Window for further flash mappings | **R-X** |
| LP RAM (16 KB) | **RWX** |
| TEE SRAM, TEE flash via cache | no access |

Consequences for the collectors:

- **iram:** The CPU cannot write REE IRAM, but DMA and the LP core can: the APM rule for the other masters allows RW on the REE SRAM (`esp_tee_apm_prot_cfg.c`, region 2). So the measurement makes sense. It must also cover the LP RAM, otherwise that is a blind spot.
- **iram, special case:** `esp_tee_app_config` is in REE IRAM, and the TEE writes the structure at boot (`esp_tee_init.c`). The expected value must account for this field.
- **mmu:** The service `mmu_hal_map_region` lets the REE map any non-TEE page, including NVS or the inactive OTA partition, and it does so into an executable window. This is exactly what the `mmu` collector must detect.
- **Debugger:** If a debugger is attached to the chip at boot, the TEE sets all RAM to RWX. `dbgstat` must then be 0.

**Open, security relevant:** The DMA channels for AES and SHA run as TEE masters, but the GDMA registers are in a region that the REE may write (APM region 6). It has not been checked whether the REE can read TEE memory this way, see the [threat model](threat-model.md#known-gaps).

## 5. Runtime behavior: main loop and atomicity

`TEE/src/esp_tee.c` and `TEE/subproject/main/arch/riscv/esp_tee_vectors_plic.S` [source]:

- Service calls are serialized by a mutex.
- A REE interrupt during a service is handled in the REE. FreeRTOS can switch tasks at that point. So the main loop should keep running if a separate task calls the service. This is derived from the code and must be tested with the first long service in phase 3. ESPHome's `loopTask` has priority 1, our task must not be higher.
- **But:** Other tasks need TEE calls themselves, for example for AES, SHA, interrupt configuration and MMU. They wait for the mutex. Calls from ISRs or critical sections bypass the mutex and are **dropped** with `-1` while a service is running.

Design consequences:

1. Many short service calls instead of one long one: start, then hash steps of a few KB, then finish. The state stays in the TEE.
2. First copy nonce and parameters into the TEE, then check and use them. Otherwise the REE can change them between check and use.
3. Run short runtime checks with interrupts disabled. Long hashes (app in flash) are not atomic. This goes into the threat model.
4. Interrupts must not be disabled for longer than 300 ms (`CONFIG_ESP_INT_WDT_TIMEOUT_MS`), realistically a few milliseconds at most because of Wi-Fi.

## 6. The TEE's own timer

The TEE interrupt handler only evaluates sources that are compiled in (`TEE_SECURE_INT_MASK_*` in `esp_tee_intr_defs.h`): APM, AES/SHA/ECC and `LP_RTC_TIMER`. TG0/T0 is only added in test mode.

| Option | Assessment |
|---|---|
| LP timer | The source is shared with brownout detection and already taken there (`brownout.c`). The REE has register access, and all 4 regions in the LP APM are in use. **No.** |
| TG0/T0 via `SECURE_TEE_TEST_MODE` | Test mode also changes panic behavior and the eFuse protection range. **No.** |
| CLINT timer (M-mode) | Not accessible to the REE, but the interrupt is hardwired to be delegated to the REE. Only with an IDF patch. **No.** |
| **TG1/T0** | Extend the handler via `-Wl,--wrap=esp_tee_global_interrupt_handler`, lock the registers via an additional APM region. 4 of 16 regions are free in the HP APM. **Recommended.** |

[compiled]: The wrap works, and so does the one for `esp_tee_configure_apm_protection`. The latter provides an initialization point in the TEE **before** the REE starts.

Limitations of TG1/T0:

- The interrupt watchdog uses the same timer group. Only the T0 registers (0x00–0x20) can be locked. Interrupt enable/clear and the clock (PCR) stay reachable for the REE.
- So the REE can **stop the timer, but not unnoticed**: the measurement counter in the token must match the verifier's clock. If it falls behind, the result is untrusted.
- If ESPHome uses two GPTimers (`ac_dimmer`, `opentherm`, `hdmi_cec`), TG1 can be taken. The schema must reject the combination.
- The measurement in the timer interrupt must save the state of the SHA hardware and be postponed while a service is running. The interrupt stack is only 1 KB (2 KB maximum).

## 7. Partitions and OTA

ESPHome appends partitions from `add_partition()` at the end [compiled, 4 MB flash]:

| Partition | Size |
|---|---|
| app0, app1 | 1,600 KB each (without TEE: 1,792 KB) |
| nvs | 448 KB |
| tee_0 | 172 KB |
| tee_otadata | 8 KB |
| secure_storage (the name is fixed) | 12 KB, the minimum for NVS |
| tee_1 | 192 KB, 172 KB usable |

`tee_otadata` and `secure_storage` fill the gap behind `tee_0`, because app partitions must be aligned to 64 KB.

The TEE protects the **contiguous** range from the first to the last TEE partition (`esp_tee_flash.c`). The four must directly follow each other, otherwise it locks foreign partitions too.

### Joint OTA for app and TEE

1. When building, `bundle_tee.py` appends the TEE image to the app image. This does not change the app hash or the signature. If the app is too large for that, the file only contains a reference to the required TEE, and `esp_tee.ota.bin` is uploaded separately when the TEE changes.
2. ESPHome OTA writes the whole file into the inactive app slot. This applies to all of ESPHome's OTA methods.
3. Before the restart, the running app installs the new TEE through the IDF's TEE OTA services. If this TEE is already running, nothing happens.
4. The TEE only writes to its inactive slot and checks the image before switching over.
5. App and TEE switch in the same restart. If something fails, the previous firmware stays active.

Limits:

- **First installation:** USB once. Bootloader, partition table and app would have to switch at the same time. A power failure in between makes the device unbootable. Saved settings are lost because `nvs` moves.
- **Layout or ABI changed:** The update is rejected and only works via USB. Otherwise the two would no longer match after a rollback of the app.
- **Rollback:** If only the new app fails to start, the old app keeps running with the new TEE. This is compatible because the ABI is the same.
- **Message during upload:** `esphome run` reports success as soon as the app has been transferred. Whether the TEE was installed is only in the device log.
- **Security:** Without Secure Boot, a compromised REE can install its own TEE this way. The verifier must therefore never rate such a device higher than `warning`. With Secure Boot the bootloader checks the signature. The verifier recognizes an old, signed TEE by `tee_hash`.

## 8. Secure Storage without eFuses

`SECURE_TEE_SEC_STG_MODE_DEVELOPMENT` is the default and needs no eFuses. The encryption key consists of fixed bytes in the source code (`0x33…`/`0xCC…`, `tee_sec_storage.c`). Whoever reads the flash therefore has the signing key. The result may then be **warning** at most.

Protecting the signing key from the REE:

- Keys with `SEC_STORAGE_FLAG_TEE_ONLY` can neither be used nor deleted through the standard services.
- **Gap:** The reservation of the key name only applies to the IDF's own attestation service, which we do not use. The REE could create a key `att_key0` itself beforehand and use it as a signing oracle. Our service therefore checks the TEE-only flag before every signature. It rejects foreign keys.
- The TEE's random number generator is initialized at boot, i.e. before Wi-Fi is running. According to the IDF documentation, the hardware RNG only counts as pseudo-random without an active entropy source. Whether this applies here must be clarified before we create keys.
- Without `CONFIG_SECURE_TEE_EXT_FLASH_MEMPROT_SPI1` the REE can directly erase or overwrite `secure_storage` and `tee_0`. We turn the option on. According to the documentation this makes reads about 37% and writes about 11% slower.

**eFuses and REE:** According to the documentation the eFuse controller is protected. In the code no eFuse register is locked in development mode, and in release mode only the one key block. So compromised REE code could burn eFuses. Not verified on hardware, and we will not test it either.

## 9. How the policy gets into the system

**Implemented in phase 5: the policy is in the app image itself.** The phase 0 proposal to sign it separately and append it is therefore obsolete.

1. After linking, `build_policy.py` computes the expected state from the ELF and writes it into a placeholder right behind `esp_app_desc_t` (section `.rodata_custom_desc`).
2. Only then is the app image created. So `app_hash` covers the policy too, and the verifier knows this hash.
3. The TEE copies it at boot, before the REE runs. On every request it compares the copy with the flash, in the same step in which these bytes go into the app hash.

| Alternative | Why not |
|---|---|
| Signed behind the image (phase 0) | needs an additional key on the build computer without more protection |
| Policy in the TEE image | every app update would need a new TEE |
| Only at the verifier | the TEE could not detect anything between two requests |

It only becomes circular if the policy contains the app hash. It does not have to, because it is itself part of the hashed image.

## 10. Token: comparison with RFCs and IANA

Checked against the IANA registry "CWT Claims" and the RFC texts. All claim numbers used are correct: 10, 256, 258, 262, 263, 265, 273, 274. The CoAP content format for measured components (`application/measured-component+cbor`) is 295. Private keys must be less than -65536.

| Item | Finding |
|---|---|
| ES256 | RFC 9864 classifies ES256 (-7) as "Deprecated", its successor is ESP256 (-9). But the constrained profile in RFC 9711 requires ES256/384/512. We stay with ES256 and fix the curve P-256 in the profile. This is a choice: our profile has its own identifier, so it could also use ESP256, which RFC 9864 recommends for new deployments. |
| PS256 | -37, key at least 2,048 bits, salt 32 bytes (RFC 8230) |
| `bootseed` (268) | Registered and suitable for marking the start of the hash chain. The RFC wants it created at boot. The entropy is still weak then, see section 13, but the value only has to differ between boots. |
| Measured component | RFC 10013, July 2026. Only name and hash are required. It replaces CoSWID, which according to the RFC is not suitable for measurements that cannot be anchored to a file system. A profile must say whether it uses `authorities` and `flags`, ours does not. |
| `oemboot` | According to the RFC, `true` means: end users cannot replace the software. Only report it with Secure Boot active. |
| UEID | Must be permanent. In the first alpha versions it was a random number in Secure Storage, which a complete flash erase replaced. Now it is the MAC address from the factory (type EUI). All three chips have it in eFuse block 1. We read the field directly, because `esp_efuse_mac_get_default()` returns 8 bytes on chips with IEEE 802.15.4. |

`dbgstat` on the C6 (proposal, the weaker value if in doubt):

| Value | Condition |
|---|---|
| 4 | `DIS_PAD_JTAG` and `DIS_USB_JTAG` set, download mode disabled or in secure mode |
| 1 | JTAG only soft-disabled (`SOFT_DIS_JTAG`, can be re-enabled via HMAC) |
| 0 | otherwise, or if a debugger is attached |

We do not report 2 and 3 on their own. For 2 the TEE would have to know that debugging was never enabled since boot, and the eFuses have no state that only the manufacturer can undo (3). With 4 both are included, because the fuses are permanent.

## 11. Home Assistant

- HA accepts events with the prefix `esphome.` without additional permission. It adds the `device_id`, which we use to match token and device (`homeassistant/components/esphome/manager.py`, 2026.12.3).
- In ESPHome this needs the options `custom_services` and `homeassistant_services` of the `api` component. Our component should enable them itself.
- An ES256 token has about 500 bytes, about 670 characters as Base64 (estimate with example values). The API limit is 32 KB.
- The event goes to every connected API client. The token is signed but not secret, and it contains the UEID, which is the MAC address.

## 12. Open items

| Item | When |
|---|---|
| Does the combined image boot on the C6? | yes, tested on hardware |
| Does the OTA of app and TEE work? | yes, tested on hardware |
| Does the main loop keep running during the measurement? | design in phase 3, hardware test pending |
| Entropy for key generation | clarified in phase 3, see below |
| Duration of the app hash and suitable step size | phase 3 |
| Duration of the measurements, influence on Wi-Fi | phases 5 and 6 |
| GDMA access to TEE memory | threat model, hardware test |
| MPI behavior during DS (Technical Reference Manual) | only if `ds_rsa` |

## 13. Additions from phase 3

- **Entropy [source]:** The bootloader turns off the entropy source before it starts the TEE (`bootloader_utility.c`). The TEE's CTR-DRBG is then weakly initialized and only fetches new entropy after 1,024 requests. Our service forces this before the first use, i.e. when a request has already arrived over the network.
- **Collisions [source]:** On the C6, `esp_tee_service_call_with_noniram_intr_disabled` suspends the scheduler. Our calls therefore cannot lock other tasks out of the TEE. In return, every step must be short (8 KB hash). If another task is in the TEE at that moment, `-1` is returned and we try again.
- **Key name [source]:** Before every use the service checks the TEE-only flag. It deletes a key planted by the REE.
- **Rotation:** A different `key_id` in the YAML creates a new key. Register again afterwards.
- **Existing devices [compiled]:** `tests/existing_device_4mb.yaml` (web server, I²C, UART, sensors, LED, custom API action) uses 1,356 of 1,600 KB with TEE. With a Bluetooth proxy in addition, 8 MB flash are needed. That configuration does not fit into 4 MB even without `attestation`.
- **key_provider:** no separate module. With `tee_ecdsa`, key and signature belong inseparably to Secure Storage, and there is no second implementation.

## 14. Additions from phase 5

- **Timing [source]:** The TEE interrupt also interrupts the REE in critical sections. The TEE only checks when the REE's interrupt threshold is low, the scheduler is running, the flash cache is active and no TEE service is working. Otherwise it tries again after 1 ms.
- **Atomic [source]:** The TEE interrupt is not nested. The REE stands still during a step. A step should stay under 1 ms, the measurement for this is pending.
- **Flash cache [read ROM code]:** `Cache_Suspend_ICache` sets bits 0 and 1 in `EXTMEM_L1_CACHE_CTRL_REG`. This is how the TEE recognizes a disabled cache.
- **SHA in software:** The SHA hardware can be in the middle of a computation by the REE. The interrupt therefore uses the software version from mbedTLS.
- **Timer:** TG1/T0 at 1 kHz. It ticks evenly every 100 ms, and the TEE uses a secret to decide when to check. So the next check cannot be read from the timer. We do without the APM lock planned in phase 0: the REE could still reset the timer group via the clock register, and a stopped timer shows in the measurement counter.
- **Entry function of a task [source]:** FreeRTOS does not store it. `task_entry.cpp` records it at the upper end of the stack when the task is created (16 bytes per task).
- **vtables [compiled]:** ESPHome creates objects at fixed addresses. The expected value is exact per object and base class. If an object cannot be matched, the build aborts.
- **LP RAM [source]:** ESP-IDF allows the REE to write and execute there. The TEE sets the PMP entry beforehand without execute permission and locks it. The chip ignores the later write, as intended in the RISC-V specification **[hardware]**: `mmu` passes on the device, and the check fails if the LP RAM is executable.
- **Size [compiled]:** policy 360 bytes in the example, 760 bytes for `tests/existing_device.yaml`.

## 15. Saving memory

All figures for `examples/esp32c6.yaml` [compiled]:

| | before | after |
|---|---|---|
| RAM of the TEE | 64 KB | 45 KB |
| For the REE according to ESPHome | 386,576 B | 406,032 B (without TEE 452,112 B) |
| TEE code in RAM | 33.6 KB | 22.6 KB |
| TEE heap at startup | 14.9 KB | 10.3 KB |
| TEE partitions | 512 KB | 384 KB |
| TEE image | 148.8 KB | 143.3 KB |
| App slot with 4 MB | 1,536 KB | 1,600 KB |

- **Removed services:** 16 services for key storage, HMAC and DS. The linker redirects them to `att_service_removed()` and drops the code. This also reduces the attack surface. ESPHome only uses them for `nvs_encryption`, which also burns an eFuse. The schema rejects this option.
- **Code from RAM to flash:** `trim_linker_script.py` trims the TEE linker script by the parts that only run at startup or are called from flash code anyway. A test checks in the machine code that RAM code only jumps into flash at startup.
- **Buffers:** token, payload and signature are created in one buffer on the heap instead of three fixed ones. The crypto library provides 8 instead of 32 key slots.
- **Not saved:** SPI1 protection (security), crash texts in RAM (3.5 KB, otherwise errors in the TEE are almost impossible to find), fast SHA-256 (2 KB more flash, but the REE stands still for a shorter time).
- **Limit:** Two TEE slots remain necessary, otherwise there would be no safe update over Wi-Fi. App partitions always start at 64 KB. The next step would be 256 KB and requires an image under 108 KB, which is not achievable with NVS and ECDSA.
- **Headroom [hardware]:** after a complete request, 4.9 KB of heap and 1.8 KB of stack are left. The device log shows the values after every request.
- **Interrupt stack [hardware]:** 616 of 2,048 bytes used, the maximum computed from the machine code was 640. A first measurement showed only 8 bytes of headroom. That was wrong: at boot, `esp_tee_init()` writes once to the start of this stack before it is used.
- **Longest call [hardware]:** 31 ms for the signature. During that time only interrupts run in the REE, no tasks. The second-longest call of the same request is not known, the log only shows the longest. When querying the identity (without a signature) it was 10 ms at most. Whole request: 210 ms in 143 steps.

## 16. ESP32-C5

ESP-IDF 6.1.1 offers ESP-TEE for C5, C6, C61 and H2. The C5 is the first addition. **Nothing here was tested on hardware.**

| | C6 | C5 |
|---|---|---|
| Interrupt controller | PLIC | CLIC |
| Is the REE in an interrupt handler or a critical section? | threshold in `PLIC_UXINT_THRESH_REG` | level in the CSR `uintstatus`, threshold in the CSR `uintthresh` |
| Entry points of the REE interrupts | `utvec` | `utvec` for exceptions, a second table at `utvt` for interrupts |
| Crystal | 40 MHz | 40 or 48 MHz, read from `PCR_CLK_XTAL_FREQ` (read only) |
| PMP entry of the LP RAM | 9 | 11 |
| RAM of the REE | up to `0x40880000` | up to `0x40860000` |
| RAM of the TEE | 45 KB | 49 KB, among other things for flash timing |
| TEE heap at startup [compiled] | 10.3 KB | 10.4 KB |

- **Second interrupt table [source]:** If the REE redirects `utvt`, foreign code runs without any other checked place changing. `tasks` therefore compares the register with the address from the ELF. The table itself is in IRAM and covered by `iram`. The policy has one more field for this, only on the C5. The format on the C6 stays the same, so updates over Wi-Fi keep working there.
- **Flash cache [read ROM code]:** `Cache_Suspend_Cache` sets bits 0 and 1 in `CACHE_L1_CACHE_CTRL_REG`, the same as on the C6 under a different name.
- **PSRAM [source]:** ESP-TEE only gives the REE read and execute permission for the window in which PSRAM would be. The schema rejects `psram`.
- **`dbgstat` [source]:** ESP-IDF does not offer the eFuse `DIS_USB_SERIAL_JTAG` on the C5. Only `DIS_USB_JTAG` counts, so in doubt the weaker value is reported.

To be checked on hardware first: boot, all four checks pass on an unmodified device over several hours (above all `tasks`, because of `uintstatus`), `mmu` confirms that the locked PMP entry of the LP RAM holds, intervals with a 48 MHz crystal, headroom of heap and stacks in the device log.

## 17. ESP32-H2

The H2 is closer to the C6 than the C5. **Nothing here was tested on hardware.**

| | C6 | H2 |
|---|---|---|
| Interrupt controller | PLIC | PLIC, same registers |
| Crystal | 40 MHz | 32 MHz |
| CPU | 160 MHz | 96 MHz, every step takes longer |
| PMP entry of the LP RAM | 9 | 8 |
| RAM of the REE | up to `0x40880000` | up to `0x40850000` |
| RAM of the TEE | 45 KB | 45 KB |
| TEE heap at startup [compiled] | 10.3 KB | 10.9 KB |
| Radio | Wi-Fi, Bluetooth, Thread | Bluetooth, Thread |

- **Flash cache [read ROM code]:** `Cache_Suspend_ICache` sets bits 0 and 1 in `CACHE_L1_CACHE_CTRL_REG`.
- **`dbgstat` [source]:** as on the C5, ESP-IDF does not offer `DIS_USB_SERIAL_JTAG`.
- **Thread [compiled]:** ESPHome starts OpenThread with a lambda in `OpenThreadComponent::setup()`. It was missing in the list of allowed tasks, so `tasks` would have reported a violation on every device with Thread, also on the C6. It is now listed with its full symbol name, and a test checks that it ends up in the policy.
- **Discovery over Thread [simulated]:** ESPHome registers its services with the border router (SRP) and has no hook for own TXT records. The component takes the registered service out, adds the record and registers it again. OpenThread keeps a flag in `mLease` of the service. Unless the field is reset, the next registration asks for the longest possible lease, and a removed device would stay visible for 27 hours instead of 2. Checked with two nodes in the OpenThread simulation, in the version ESP-IDF 6.1.1 uses.

- **eFuses [source]:** ESP-IDF contains code for the H2 that burns `ECDSA_FORCE_USE_HARDWARE_K` at startup, but only on chips older than v1.2 that already have an ECDSA key in the eFuses (`esp_efuse_startup.c`). This is the case in every firmware for the H2, also without `attestation`. A test makes sure that nothing else uses the code.
- **Build [compiled]:** The policy was only written when linking. If only `build_policy.py` changed, the image kept the old one. The tool is now a dependency of the link step.

To be checked on hardware first: the same points as for the C5, plus the duration of the longest step (96 MHz) and a request over Thread. There the token is spread over many small radio frames.
