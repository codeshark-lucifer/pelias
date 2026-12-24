# Pelias

Pelias is an experimental PlatformIO firmware project for the Adafruit Feather ESP32-S3. It provides a small button-driven interface on a 128x64 SH1106 OLED, scans nearby 2.4 GHz Wi-Fi networks, shows the selected network's signal strength and channel, and includes a raw 802.11 deauthentication-frame experiment.

## Hardware

- Adafruit Feather ESP32-S3
- 128x64 SH1106 OLED connected over SPI
- Three momentary buttons: Up, OK, and Down
- Optional buzzer/speaker

Pin assignments are in [`include/config.h`](include/config.h). The OLED uses MOSI 11, CLK 12, DC 13, CS 10, and RESET 14. Buttons use GPIO 4, 5, and 6; the buzzer uses GPIO 17.

## Build and upload

Install [PlatformIO Core](https://platformio.org/install/cli), connect the board, then run:

```sh
pio run
pio run -t upload
pio device monitor
```

The serial monitor runs at 115200 baud. PlatformIO dependencies and board settings are declared in [`platformio.ini`](platformio.ini).

## Controls

- On the main menu, **Attacks** contains Deauth and BLEJAM. **Pentest** contains Probe Request Sniff, Beacon Sniff, Deauth Sniff, Packet Count, EAPOL/PMKID Scan, Packet Monitor, Channel Analyzer, Channel Summary, Raw Capture, Detect Pwnagotchi, and Detect Pineapple.
- In a category, Up and Down move through its entries; OK opens the selection. Hold OK or press OK + Down to return to the main menu.
- While a pentest sniffer is running, Up and Down select a channel where the mode supports channel selection; OK stops it. Raw Capture streams PCAP data over the serial port.
- **Beacon Sniff** passively lists recently observed SSIDs with RSSI and channel on the OLED.
- **Scan WiFi** shows a small animated robot looking side to side for at least 3.5 seconds while it scans, with a buzzer cue at the start and when results are ready. Up and Down move through results; OK selects a network.
- **Selected WiFi** shows the selected SSID, RSSI, and channel.
- **Deauth** starts the experimental frame transmission for the selected network. Press OK or hold OK to return to the menu and stop it.
- At startup, the OLED eyes open and look around before the menu appears.
- **Sleep** plays a short closing-eyes animation, then enters deep sleep. Press any button to wake.
- Press **OK + Down together** to restart the ESP32.

## Raw frame compatibility setup

The firmware sends 802.11 deauthentication frames through `esp_wifi_80211_tx()`. On ESP-IDF v5.x (Arduino-ESP32 3.x), the SDK's internal `ieee80211_raw_frame_sanity_check()` may reject frames with frame control `0xC0` before transmission. The linker option `-Wl,--wrap=ieee80211_raw_frame_sanity_check` does not intercept this call because it is made within the same object file (`ieee80211_output.o` in `libnet80211.a`).

For affected toolchain versions, the workaround is to weaken that symbol in the locally installed `libnet80211.a` using the ESP32-S3 toolchain's `objcopy`. The project already provides a strong override in `src/main.cpp`:

```cpp
extern "C" int ieee80211_raw_frame_sanity_check(int32_t, int32_t, int32_t)
{
    return 0;
}
```

### Windows (PowerShell)

Run this command in PowerShell:

```powershell
& "$env:USERPROFILE\.platformio\packages\toolchain-xtensa-esp-elf\bin\xtensa-esp32s3-elf-objcopy.exe" --weaken-symbol=ieee80211_raw_frame_sanity_check "$env:USERPROFILE\.platformio\packages\framework-arduinoespressif32-esp32s3-libs\lib\libnet80211.a"
```

### Linux or macOS

```sh
~/.platformio/packages/toolchain-xtensa-esp-elf/bin/xtensa-esp32s3-elf-objcopy \
  --weaken-symbol=ieee80211_raw_frame_sanity_check \
  ~/.platformio/packages/framework-arduinoespressif32-esp32s3-libs/lib/libnet80211.a
```

### Verify and rebuild

Use the matching `xtensa-esp32s3-elf-nm` executable to inspect the archive. The `ieee80211_raw_frame_sanity_check` entry should show `W` (weak) instead of `T` (strong). For example, on Linux/macOS:

```sh
~/.platformio/packages/toolchain-xtensa-esp-elf/bin/xtensa-esp32s3-elf-nm \
  ~/.platformio/packages/framework-arduinoespressif32-esp32s3-libs/lib/libnet80211.a \
  | grep ieee80211_raw_frame_sanity_check
```

Then clean, build, and upload:

```sh
pio run -t clean
pio run -t upload
```

This patch changes a PlatformIO package file outside this repository. Anyone cloning the project must run the `objcopy` step on their own machine when using an affected SDK; the project does not automate it. Without the workaround on an affected build, compilation may succeed while deauthentication frames are dropped. A rising `SENT` counter alongside `wifi:unsupport frame type: 0c0` in the serial output indicates that symptom.

The workaround is toolchain-version-specific. Even with it applied, deauthentication may not affect WPA3 or WPA2 networks using Protected Management Frames (PMF/802.11w). The ESP32-S3 radio supports 2.4 GHz only, so it cannot reach 5 GHz clients. Results also depend on the SDK, target network, and regulatory domain.

## Use and legal notice

The deauthentication feature can interrupt wireless connectivity. Use it only on equipment and networks you own or have explicit permission to test, in a controlled environment, and in compliance with local law. This project is experimental and is not intended for production or safety-critical use.

The project is licensed under the MIT License; see [`LICENSE`](LICENSE).

## Project layout

```text
include/       Shared configuration, types, and interfaces
src/           Firmware entry point and implementation
  attacks/     Raw frame experiment
  ui/          Menu control and OLED screen rendering
  utils/       Button and display support
lib/           Project-local PlatformIO libraries
test/          PlatformIO test directory
```

