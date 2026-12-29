# AGENTS.md

Guide for coding agents and new contributors. This project checks remotely whether an ESPHome device (ESP32-C5, C6, H2) runs the expected firmware: code in the TEE measures and signs, a [verifier](https://github.com/michisec/remote-attestation-verifier) in Go judges, [Home Assistant](https://github.com/michisec/remote-attestation-homeassistant) and a [dashboard](https://github.com/michisec/remote-attestation-dashboard) show the result. This repository has the component and the code in the TEE.

## Where to find what

[docs/development.md](docs/development.md#where-to-find-what) lists the folders and what must be changed together in several languages and repositories. Read it before a change that touches more than one part. In short:

| Folder | Content |
|---|---|
| `components/attestation` | ESPHome component (Python, C++), code inside the TEE (C) in `tee/att_service` |
| `tests` | tests of the component and end-to-end tests with the other parts |

Where new code belongs:

- **Component:** `to_code()` calls one function per topic. Everything that differs between the chips in the runtime checks is in `att_hw.c`.
- **Tests:** shared fixtures go into `conftest.py`, helpers into `goverifier.py`, `teehost.py` and `virtualdevice.py`. Test files do not import from each other.

## Checking a change

Setup and versions are in [docs/development.md](docs/development.md#building-the-firmware).

Run `ruff check && ruff format --check && pytest`. `pytest` needs a checkout of the verifier next to this repository, see [docs/development.md](docs/development.md#tests).

- Without built examples, `pytest` **skips** most firmware tests and still ends green. After a change to the component, first run `esphome compile` for all three examples and check that `test_build.py` and `test_runtime.py` really ran.
- GitHub Actions runs the same checks and builds all three examples for every pull request and every push to `main`.
- Say which tests did not run. Only claim "tested on hardware" for a test on a real device.

## Rules

- **TEE code** (`tee/att_service`) is tested on hardware and security critical. Do not change it for style alone: even an equivalent expression can produce different machine code. For a pure refactoring, build before and after and compare the sections of `esp_tee.elf`. The `.bin` always differs a little, because it contains a hash of the ELF file.
- **Input from the REE is hostile.** Services check every pointer and length and copy inputs first. Keep the double check with `ESP_FAULT_ASSERT`, it is not redundant.
- **Never burn or enable eFuses.** `test_build.py` checks this.
- **Fail closed.** Anything unknown, missing or broken must never count as trusted.
- **Memory layout and partitions** (`TEE_*_SIZE`, `_add_tee_partitions()`) cannot be changed over the air. Installed devices would need USB.
- **Token format:** defined in the verifier. From the first stable release on, a change needs a new profile there, see [its documentation](https://github.com/michisec/remote-attestation-verifier/blob/main/docs/eat-profile/README.md). `docs/token.cddl`, `tests/attsim.py` and `tests/goverifier.py` are copies from there, never change them only here.
- **ABI between app and TEE:** raise `ATT_ABI_VERSION` in `att_abi.h` when it changes. Such an update is only possible via USB, too.
- **Secrets:** never commit `secrets.yaml` or keys.
- **Versions** of ESPHome and ESP-IDF are pinned on purpose. Updating them is a task of its own.

## Style

- Code, comments, documentation and commit messages are in English and in short, plain sentences. Comments explain why, not what.
- Texts for users name the next step, for example "First run: attctl setup".
- Avoid new dependencies and abstractions with only one use.
- Commit messages follow [Conventional Commits](https://www.conventionalcommits.org/en/v1.0.0/), for example `fix(tee): reject a nonce with the wrong length`. Types: `feat`, `fix`, `docs`, `test`, `refactor`, `build`, `chore`. The scope is optional and names the part, for example `tee`, `build` or `examples`. A change that breaks existing YAML files, the token format or updates over the air gets a `!` and a `BREAKING CHANGE:` footer.
- The title is short and imperative, the body says why and how it was tested. One topic per commit.
