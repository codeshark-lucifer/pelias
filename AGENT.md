# Agent and contributor notes

## Project

Pelias is an Arduino-framework PlatformIO firmware project for the Adafruit Feather ESP32-S3. It uses an SH1106 OLED, three buttons, and an optional buzzer. The main features are Wi-Fi scanning, a selected-network information screen, deep sleep, and an experimental raw 802.11 deauthentication feature.

## Structure

- `platformio.ini`: board, framework, monitor speed, and library dependencies.
- `include/config.h`: board pin assignments and display/button constants.
- `include/`: shared types and public module interfaces.
- `src/main.cpp`: Arduino startup and loop entry points.
- `src/ui/menu.cpp`: menu state, button actions, Wi-Fi scanning, and screen transitions.
- `src/ui/screens.cpp`: OLED rendering for menu and feature screens.
- `include/ui/`: UI interface and screen data declarations.
- `src/attacks/deauth.cpp`: promiscuous packet callback and raw-frame experiment.
- `src/utils/`: button input, display initialization, and related support.
- `test/`: PlatformIO test area.

## Development

- Build with `pio run`; upload with `pio run -t upload`; monitor serial output with `pio device monitor` (115200 baud).
- Keep board pin definitions in `include/config.h` rather than duplicating them.
- The firmware depends on Arduino-ESP32 and the SDK's Wi-Fi internals. Raw-frame behavior can change across SDK versions; see the README before changing the sanity-check override or documenting expected results.
- Avoid committing `.pio/`, generated IDE metadata, or local PlatformIO package modifications.
- Preserve the existing module boundaries and use the existing headers for cross-module interfaces.

## Wireless testing

The deauthentication experiment can disrupt connectivity. Make changes and test only with networks and devices that are owned by the project maintainer or explicitly authorized for testing. Keep explanations factual: successful builds do not guarantee that the SDK or target network will accept raw frames.
