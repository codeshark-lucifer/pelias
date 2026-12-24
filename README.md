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

- On the menu, Up and Down move the selection; OK opens the selected item.
- **Scan WiFi** lists nearby networks. Up and Down move through results; OK selects a network.
- **Selected WiFi** shows the selected SSID, RSSI, and channel.
- **Deauth** starts the experimental frame transmission for the selected network. Press OK or hold OK to return to the menu and stop it.
- **Sleep** enters deep sleep. Press any button to wake.

## Raw frame compatibility note

The firmware defines `ieee80211_raw_frame_sanity_check()` in `src/main.cpp` as an override. On some Arduino-ESP32 / ESP-IDF v5 builds, the SDK's internal `ieee80211_raw_frame_sanity_check()` may still reject raw deauthentication frames. The original development workaround weakens that symbol in the locally installed `libnet80211.a` with the ESP32-S3 toolchain's `objcopy`; that modifies a PlatformIO package outside this repository and must be repeated locally. It is toolchain-version-specific and is not automated by this project. Without a compatible setup, the UI and scan can work while raw frames are rejected. Do not modify SDK archives unless you understand the effect and have a backup.

The radio is 2.4 GHz only. Protected Management Frames (PMF/802.11w) can prevent deauthentication, and results vary by network, client, regulatory domain, and SDK version.

## Use and legal notice

The deauthentication feature can interrupt wireless connectivity. Use it only on equipment and networks you own or have explicit permission to test, in a controlled environment, and in compliance with local law. This project is experimental and is not intended for production or safety-critical use.

The project is licensed under the MIT License; see [`LICENSE`](LICENSE).

## Project layout

```text
include/       Shared configuration, types, and interfaces
src/           Firmware entry point and implementation
  attacks/     Raw frame experiment
  utils/       Button and display support
lib/           Project-local PlatformIO libraries
test/          PlatformIO test directory
```

