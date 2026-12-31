# Threat model

## The most important limits

- The signing key is encrypted with a publicly known key. Whoever can read the flash of the device can forge results.
- A compromised app can probably reach the flash area of the TEE, because ESP-IDF 6.1.1 checks flash commands incompletely.
- Attacks that only change data or reuse existing code are not detected.
- Results and the admin token cross the network without encryption. Only use it in your home network.

The details are in [What is fundamentally not detected](#what-is-fundamentally-not-detected) and [Known gaps](#known-gaps).

## Roles

The names follow the RATS architecture (RFC 9334):

| Role | Here |
|---|---|
| Attester | the ESP32. The TEE is the attesting environment, the ESPHome app (REE) and the TEE image are the target environments. |
| Verifier | `remote-attestation-verifier`. The rules in its package `policy` are the appraisal policy for evidence. |
| Relying party | Home Assistant and the dashboard. They fetch the nonce from the verifier and pass the evidence on without reading it (background-check model). |
| Reference value provider | whoever registers the firmware, with `attctl`, the dashboard or Home Assistant. If it is taken over from the running device, the values come from the device itself (trust on first use). |
| Endorser | none. The verifier trusts the key that was registered for the device. |

The signed token is the evidence, its format is an EAT (RFC 9711). The answer of the verifier is the attestation result. It is plain JSON and not signed, see [Known gaps](#known-gaps).

## Assumptions

- The chip and the ROM bootloader are trusted and, **only with Secure Boot**, the bootloader and the TEE.
- The attacker fully controls the ESPHome app (REE), for example through a vulnerability in a component.
- The verifier, Home Assistant and the computer that builds and registers are not compromised.

## What is detected

| Attack | How |
|---|---|
| Modified app or modified TEE in flash | `app_hash`, `tee_hash` |
| Replayed, modified or foreign token | nonce, signature, `kid`, UEID |
| Token with a different algorithm or profile | registered with the key |
| REE tries to use, replace or plant the signing key | TEE-only flag, checked on every use |
| REE passes pointers into the TEE or wrong lengths | check in every service |
| REE does not answer | no answer is never trusted |
| Modified code in RAM (DMA, LP core) | `iram` |
| Foreign flash content is mapped in order to execute it | `mmu` |
| Executing code in LP RAM | locked by the TEE at boot, `mmu` checks this |
| Foreign task, interrupt handler outside the code, on the C5 also a redirected interrupt table | `tasks` |
| Redirected vtable pointer, foreign component | `vtables` |
| Violation that was removed before the request | violation counter, stays until the restart |
| TEE timer stopped | too few runs since the last request |
| Policy in flash forged and restored | comparison with the policy loaded at boot |

## What is fundamentally not detected

- **ROP between two measurements.** Existing code is abused without changing it. Even during a measurement the TEE only sees the checked places, not the return addresses on the stacks.
- **Short attacks between two measurements.** Whoever cleans up everything before the next check goes unnoticed. The intervals are random, so the attacker has to guess.
- **Function pointers outside the checked places**, such as callbacks, timers, objects on the heap (for example API connections) and lambdas.
- **An attacker who forges FreeRTOS itself.** The entry function of a task is in REE memory. Whoever can write there arbitrarily can forge it or unlink a task from the lists. `tasks` detects foreign tasks that were started normally.
- **Pure data attacks.** Falsified sensor values or settings do not change any measured region.
- **Manipulated TEE without Secure Boot.** It can forge all claims, including `oemboot`.
- **Relaying.** A compromised device can only relay a request to another one if that one answers. But then the key gives away the other device.
- **Wrong registration.** At the first registration the verifier trusts the device. Register it while you are sure what is running on it. The API key ensures that the right device answers. Without it, or with `attctl --insecure`, anyone on the network can answer in its place and register their own key.

## Known gaps

| Gap | Assessment |
|---|---|
| The app hash is not atomic | It runs in steps of 8 KB. A REE that changes flash during the measurement and changes it back would go undetected. This is difficult because, although the REE knows the timing of the steps, erasing flash takes long. |
| `iram` is not atomic | The code is hashed in steps of 4 KB. Malicious code could move out of the way in between. |
| Temporarily suppressing checks | The REE can delay checks, for example with a long critical section, or stop the timer. The verifier only notices when more than two runs are missing, and only by comparison with the previous request. |
| Before the first check | The TEE timer starts with the component, the first check comes after `interval_min` at the earliest. |
| Aborted OTA | When checking an update, ESP-IDF briefly maps the other slot. If a check falls exactly into that moment, `mmu` reports a violation until the restart. |
| Handler in real code | For interrupts, only the fact that the address is in real code is checked, not which function it is. |
| Flash commands without an address | The TEE of ESP-IDF 6.1.1 only checks the address field of a flash command (`is_spi_cmd_addr_ok()`). With the address in the data instead, a compromised app can probably read and erase the TEE partitions, in development mode including the signing key. Found in the source code, **not tried out**. Fixed in ESP-IDF by commit `c12468d769` and in the branch `release/v6.1`. |
| GDMA for AES and SHA | These DMA channels have TEE permissions, and the REE can reach their registers. Whether TEE memory can be read that way has **not been investigated**. |
| REE can burn eFuses | In the code, the eFuse controller is not locked for the REE. An attacker could permanently damage the device. |
| Entropy without radio | Before key generation the TEE fetches new entropy. It is only good while the radio is active. This is not the case for Ethernet devices. |
| Denial of service | The REE can ignore requests or keep the TEE busy. The result is then not trusted. |
| The token is not secret | It contains the UEID, which is the MAC address of the device, and goes to every connected API client. |
| The result is not signed | The verifier speaks HTTP. Whoever can read and modify traffic on the network can give Home Assistant a false result. RFC 9334, section 12.2 expects integrity protection for attestation results as well. Until then a TLS proxy in front of the verifier has to provide it. |
| Results are readable | `GET /devices` and the dashboard require no login for viewing. Anyone on the network sees device names, results and firmware hashes. |
| Admin token in the browser | The dashboard sends it unencrypted over HTTP with every change, and the API key as well when enrolling. Whoever reads along can then register devices and firmware. |
| Admin token from attctl | Only sent when registering devices and firmware, and never to the target of a redirect. With an `http://` address it is still unencrypted, `attctl setup` warns about that. It is stored in the configuration file, which only the user can read. `esphome` does not get it from the environment, but ESPHome runs code from the project and its packages as the same user, and that code can read the file. |
| Texts from device and verifier | Both can send any text. `attctl` removes control characters and invisible characters before printing, so they cannot control the terminal. The words themselves can still be misleading. |
| Made-up tokens | Anyone on the network can send invalid tokens to the verifier. They are kept separately as "Token rejected" and do not change the result of the device. |
