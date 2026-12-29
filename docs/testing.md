# Test concept for the four repositories

The project is split into four repositories. The tests below are the plan, not the current state.

| Repository | Content |
|---|---|
| firmware (this one) | `components/attestation`, TEE code, virtual device, end-to-end tests |
| [verifier](https://github.com/michisec/remote-attestation-verifier) | verifier and `attctl` |
| [dashboard](https://github.com/michisec/remote-attestation-dashboard) | dashboard server and web UI, Home Assistant app |
| [integration](https://github.com/michisec/remote-attestation-homeassistant) | Home Assistant integration |

Each repository tests itself against fixed interfaces. An end-to-end run additionally checks that the parts fit together.

## Interfaces

| Interface | Defined by | Used by | Kept stable by |
|---|---|---|---|
| Token (EAT) | verifier | firmware | test vectors and CDDL, checked in both repositories |
| HTTP API | verifier | dashboard, integration, `attctl` | an OpenAPI file with example responses (to be written) |
| ESPHome actions, events, mDNS record | firmware | integration, `attctl` | example messages as JSON (to be written) |
| Layout of the firmware files | firmware | verifier | built files attached to each release |

The defining side publishes these files with a version. The using side pins a version and tests against it.

## Tests per repository

| Repository | On every push | Nightly or before a release |
|---|---|---|
| firmware | TEE code on the PC with sanitizers, tokens against the test vectors, configuration checks | build for 4 and 8 MB, build and runtime tests |
| verifier | Go unit tests, API against the OpenAPI file, simulated device | fuzzing, firmware files of the latest release, loading data of an older version |
| dashboard | Go tests, TypeScript check, UI build | browser test against a real verifier in a container |
| integration | `tests_ha` with a mocked verifier, `hassfest` and HACS validation | against the newest Home Assistant version |

## End to end

Virtual device, real verifier, real Home Assistant and dashboard, in two combinations:

- the latest releases of all four together
- the `main` of one repository against the releases of the others

It fits best into the firmware repository, where the TEE code and the virtual device are.

## Hardware, by hand before every firmware release

1. First installation via USB
2. Enrolling the device
3. Result `trusted`, or `warning` without burned eFuses
4. OTA update that changes the TEE
5. Changed firmware is reported as `untrusted`
6. Discovery via mDNS in Home Assistant, over Wi-Fi and over Thread

## To do

1. Set up CI. There are no workflows yet.
2. Several tests here build the verifier and the dashboard from a checkout next to this repository. They should use a release or a container image.

## Gaps today

- No tests for the dashboard web UI.
- The mDNS announcement of the firmware is not tested automatically.
