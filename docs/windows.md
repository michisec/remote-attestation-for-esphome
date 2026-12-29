# Windows with wslc and VS Code

Building, `attctl` and updates over Wi-Fi run in the dev container. **Flashing via USB is done from Windows**, because as far as we know `wslc` does not reliably pass USB devices through to containers.

The container has been tested with Podman. **It has not been tested with `wslc` and VS Code yet.**

## Starting the container

1. Install WSL with `wslc` (PowerShell):

   ```powershell
   wsl --update --pre-release
   ```

   ```powershell
   wslc version
   ```

2. In VS Code, install the extension **Dev Containers**, at least 0.462.0. Switch to the pre-release version if necessary.

3. Add this to the user settings of VS Code (`settings.json`). The setting applies to all projects, VS Code does not manage Docker containers while it is set:

   ```json
   "dev.containers.dockerPath": "wslc"
   ```

4. Clone the repository, open it in VS Code, `F1` → **Dev Containers: Reopen in Container**.

If the container is older than `attctl` ("command not found"), install the program once (terminal in the container):

```bash
GOBIN=/usr/local/bin go install github.com/michisec/remote-attestation-verifier/cmd/attctl@latest
```

The first build downloads ESP-IDF and takes up about 4 GB. After rebuilding the container it is downloaded again.

## Building (terminal in the container)

Create `examples/secrets.yaml`, see [Development](development.md#building-the-firmware), then:

```bash
esphome compile examples/esp32c6.yaml
```

Your own YAMLs work the same way, even without `attestation:`.

## Flashing (PowerShell on Windows, in the project folder)

You need Python for Windows. Connect the board to the **"USB"** port, not to "UART". Device Manager shows the port, here `COM5`.

```powershell
py -m pip install esptool==5.7.0
```

Make a backup first. eFuses are only read. Only continue once `verify-flash` completes without errors:

```powershell
py -m espefuse --chip esp32c6 --port COM5 summary --format json --file efuse-before.json
```

```powershell
py -m esptool --port COM5 read-flash 0 ALL backup.bin
```

```powershell
py -m esptool --port COM5 verify-flash 0 backup.bin
```

Erase the flash and write bootloader, app and TEE in one step:

```powershell
py -m esptool --port COM5 erase-flash
```

```powershell
py -m esptool --port COM5 write-flash 0 examples\.esphome\build\attestation-demo\build\firmware.factory.bin
```

View the log in the ESP-IDF console. The monitor restarts the board and reconnects by itself after a reset. `Ctrl+T`, then `Ctrl+L` writes the log to a file, `Ctrl+]` exits. Without ESP-IDF, run `py -m pip install esp-idf-monitor` first and use `py` instead of `python`.

```powershell
python -m esp_idf_monitor -p COM5 --target esp32c6 --toolchain-prefix riscv32-esp-elf- --decode-panic backtrace examples\.esphome\build\attestation-demo\build\firmware.elf examples\.esphome\build\attestation-demo\build\esp_tee\esp_tee.elf
```

If the log ends after `entry 0x...`, the cable is in the "UART" port. Only the ROM writes there, everything else comes via "USB". Moving the cable is enough, the port then has a different name. If the board only has a UART port, set `logger: hardware_uart: UART0` in the YAML and build again.

## Checking (container)

One command with the IP address from the log. It brings its own verifier, registers device and firmware there and checks:

```bash
attctl test examples/esp32c6.yaml --host ADDRESS
```

For permanent use, start the verifier and the dashboard, see [their commands for Windows](https://github.com/michisec/remote-attestation-dashboard/blob/main/docs/windows.md).

TEE update over Wi-Fi:

```bash
esphome run examples/esp32c6-tee-update.yaml --device ADDRESS --no-logs
```

## Back to the old state (PowerShell)

```powershell
py -m esptool --port COM5 write-flash 0 backup.bin
```

```powershell
py -m esptool --port COM5 verify-flash 0 backup.bin
```

```powershell
py -m espefuse --chip esp32c6 --port COM5 summary --format json --file efuse-after.json
```

```powershell
fc.exe efuse-before.json efuse-after.json
```

`fc.exe` must not report any differences.
