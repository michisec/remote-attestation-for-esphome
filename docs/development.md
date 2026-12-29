# Development

**Status: phase 5.** The TEE measures app and TEE in flash, checks the running system at random intervals and signs the result. The verifier evaluates it, Home Assistant displays it. Without burned eFuses, `warning` is the best possible result.

| | Status |
|---|---|
| Firmware with app, TEE and bootloader | compiled, also with extensive existing YAMLs |
| TEE code, verifier, transport over the native API | tested on the PC, with simulated flash and key storage |
| Dashboard: enrolling, registering firmware, checking | tested in the browser with a virtual ESPHome device, not with a real device yet |
| Integration for Home Assistant | tested in a real Home Assistant 2026.12.3 with a virtual ESPHome device |
| Booting with TEE, key, measurement and signature in the TEE, check by the verifier | **tested on hardware** (ESP32-C6 v0.2, 4 MB), result `warning` as expected |
| Updates of app and TEE over Wi-Fi | **tested on hardware** |
| Runtime checks (`iram`, `mmu`, `tasks`, `vtables`), TEE timer | **tested on hardware**: an unmodified device passes, a request takes 0.24 s |
| UEID from the MAC address, boot seed created at boot | tested on the PC with simulated eFuses, **not on hardware yet** |
| Smaller memory layout (45 instead of 64 KB RAM, 384 instead of 512 KB flash) | **tested on hardware** |
| Detection of attacks | tested on the PC with simulated memory, not on hardware yet |
| Timing, Home Assistant with a real device | not tested on hardware yet |
| ESP32-C5, ESP32-H2 | compiled, tested on the PC with simulated memory, **not on hardware yet**. All hardware results above are for the C6. |

The table covers all four repositories. Pinned here: ESPHome 2026.12.2, ESP-IDF 6.1.1.

## Where to find what

| Folder | Content |
|---|---|
| `components/attestation` | ESPHome component. `__init__.py` checks the YAML and sets up the build, `attestation.cpp` is the transport over the native API, `tee_update.cpp` installs the TEE during an update |
| `components/attestation/*.py` | build steps: `build_policy.py` writes the expected state into the app, `bundle_tee.py` creates the OTA file |
| `components/attestation/tee/att_service` | code inside the TEE. `att_service.c` contains the services, `att_runtime.c` runs the checks, `att_token.c` builds the token, `att_hw.c` contains everything that differs between the chips. Modules: `check_*.c`, `collect_*.c`, `hash_*.c`, `signer_*.c` |
| `tests` | tests of the component and the TEE code, and the end-to-end tests of all parts |

The other parts are in their own repositories: [verifier and attctl](https://github.com/michisec/remote-attestation-verifier), [dashboard](https://github.com/michisec/remote-attestation-dashboard), [Home Assistant integration](https://github.com/michisec/remote-attestation-homeassistant).

Some things are defined in several languages and repositories and must be changed together. The end-to-end tests notice when they differ, some of them only with built examples:

| What | Here | In the verifier |
|---|---|---|
| Actions and events of the component | `attestation.cpp`, `tests/virtual_device.yaml` | `client/client.go` |
| Names and order of the runtime checks | `att_abi.h`, `__init__.py`, `build_policy.py`, `tests/attsim.py` | `internal/eat/claims.go`, `tests/attsim.py` |
| Structure of the policy | `att_policy.h`, `build_policy.py` | `device/firmware.go` |
| Header of the OTA file | `att_abi.h`, `bundle_tee.py` | `device/firmware.go` |
| Format of the token | `att_token.c`, `docs/token.cddl`, `tests/attsim.py` | `internal/eat/claims.go`, `docs/eat-profile/token.cddl`, `tests/attsim.py` |

The integration for Home Assistant also uses the actions and events, see its `const.py`.

`docs/token.cddl` (there `docs/eat-profile/token.cddl`), `tests/attsim.py` and `tests/goverifier.py` belong to the verifier. Change them there, then copy them here.

### Adding a runtime check

1. Write `check_<name>.c` with an `att_check_t` and declare it in `att_runtime.h`.
2. Add the name to the files in the table above, always at the end. In `att_abi.h` this means the enum and `ATT_CHECK_NAMES`.
3. Add it to `violations()` in `att_token.c`. The order there is the one CBOR requires.
4. The token changes. From the first stable release on it then needs a new profile, see [Token format](https://github.com/michisec/remote-attestation-verifier/blob/main/docs/eat-profile/README.md).

## Building the firmware

Create `examples/secrets.yaml` with `wifi_ssid`, `wifi_password`, `api_key` and for the H2 `thread_tlv` (dataset of the Thread network), then:

```bash
pip install -r requirements-dev.txt
```

```bash
esphome compile examples/esp32c5.yaml examples/esp32c6.yaml examples/esp32h2.yaml
```

## Tests

They run the component together with the real verifier. That needs Go 1.27, `gem install cddl:0.12.14` and a checkout of [remote-attestation-verifier](https://github.com/michisec/remote-attestation-verifier) next to this one:

```bash
pytest
```

Some tests need more and are skipped otherwise:

| Tests | Need |
|---|---|
| dashboard | [remote-attestation-dashboard](https://github.com/michisec/remote-attestation-dashboard) next to this repository, with a built UI: `cd web && npm ci && npm run build` (Node 22) |
| `test_home_assistant.py` | [remote-attestation-homeassistant](https://github.com/michisec/remote-attestation-homeassistant) next to this repository, and `HA_PYTHON` with the path to a Python that has `homeassistant==2026.12.3` |

If the checkouts are somewhere else, set `ATT_VERIFIER_REPO`, `ATT_DASHBOARD_REPO` and `ATT_INTEGRATION_REPO`.
