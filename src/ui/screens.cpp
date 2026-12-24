#include <ui/screens.h>

#include <utils/display.h>

#include <string.h>
#include "utils/emoji.h"

namespace
{
const char *menuItems[] = {"Scan WiFi", "Selected WiFi", "Deauth", "Sleep"};
constexpr uint8_t NETWORKS_PER_PAGE = 4;
}

void draw_menu(uint8_t selectedItem, int bootResetReason)
{
    display.clearDisplay();
    display.setTextSize(1);
    display.setTextColor(SH110X_WHITE);
    display.setCursor(0, 0);
    display.print(F("Pelias Menu R"));
    display.println(bootResetReason);

    for (uint8_t i = 0; i < MENU_ITEM_COUNT; ++i)
    {
        display.setCursor(0, 16 + i * 12);
        display.print(i == selectedItem ? "> " : "  ");
        display.println(menuItems[i]);
    }
    display.display();
}

void play_startup_animation()
{
    static const uint8_t eyeOpenSteps[] = {0, 25, 55, 85, 100, 100, 100, 4, 100};
    static const int8_t gazeOffsets[] = {0, 0, 0, 0, 0, -12, 12, 0, 0};
    constexpr unsigned long FRAME_DELAY_MS = 220;

    for (uint8_t i = 0; i < sizeof(eyeOpenSteps) / sizeof(eyeOpenSteps[0]); ++i)
    {
        display.clearDisplay();
        display.setTextSize(1);
        display.setTextColor(SH110X_WHITE);
        display.setCursor(19, 0);
        display.print(F("Pelias starting"));

        const int eyeHeight = 36 * eyeOpenSteps[i] / 100;
        draw_one_eye(41 + gazeOffsets[i], 32, 36, eyeHeight, EYE_NORMAL, true);
        draw_one_eye(87 + gazeOffsets[i], 32, 36, eyeHeight, EYE_NORMAL, false);

        display.setCursor(45, 57);
        display.print(i + 1 == sizeof(eyeOpenSteps) / sizeof(eyeOpenSteps[0])
                          ? F("Ready!")
                          : F("Waking up..."));
        display.display();
        delay(FRAME_DELAY_MS);
    }
}

void draw_scan_animation(uint8_t frame)
{
    static const int8_t gazeOffsets[] = {-14, 0, 14, 0, 14, 0, -14, 0, 0, 0};
    const uint8_t phase = frame % (sizeof(gazeOffsets) / sizeof(gazeOffsets[0]));
    const int8_t gazeOffset = gazeOffsets[phase];
    const bool blink = phase == 8;

    display.clearDisplay();
    display.setTextSize(1);
    display.setTextColor(SH110X_WHITE);
    display.setCursor(27, 0);
    display.print(F("Searching WiFi"));

    // Reuse emoji.h's eye drawing and animate its gaze while scanning.
    const int eyeHeight = blink ? 4 : 36;
    draw_one_eye(41 + gazeOffset, 32, 36, eyeHeight, EYE_NORMAL, true);
    draw_one_eye(87 + gazeOffset, 32, 36, eyeHeight, EYE_NORMAL, false);

    display.setCursor(35, 57);
    display.print(F("Looking around..."));
    display.display();
}

void play_sleep_animation()
{
    static const uint8_t eyeOpenSteps[] = {100, 90, 75, 60, 45, 30, 15, 0, 0, 0};
    constexpr unsigned long FRAME_DELAY_MS = 350;

    for (uint8_t i = 0; i < sizeof(eyeOpenSteps) / sizeof(eyeOpenSteps[0]); ++i)
    {
        display.clearDisplay();
        display.setTextSize(1);
        display.setTextColor(SH110X_WHITE);
        display.setCursor(38, 0);
        display.print(F("Going to sleep"));

        const int eyeHeight = 36 * eyeOpenSteps[i] / 100;
        draw_one_eye(41, 32, 36, eyeHeight, EYE_TIRED, true);
        draw_one_eye(87, 32, 36, eyeHeight, EYE_TIRED, false);

        display.setCursor(102, 17);
        if (i >= 4)
            display.print(F("z"));
        if (i >= 6)
            display.print(F("Z"));
        display.setCursor(45, 57);
        display.print(i < 7 ? F("Getting sleepy...") : F("Good night!"));
        display.display();
        delay(FRAME_DELAY_MS);
    }
}

void draw_scan_results(const ScannedNetwork *networks, int count, int selectedIndex)
{
    display.clearDisplay();
    display.setTextSize(1);
    display.setTextColor(SH110X_WHITE);
    display.setCursor(0, 0);
    if (count <= 0)
    {
        display.println(F("No WiFi networks"));
        display.setCursor(0, 16);
        display.println(F("OK: menu"));
    }
    else
    {
        display.printf("WiFi %d/%d\n", selectedIndex + 1, count);
        int first = selectedIndex - NETWORKS_PER_PAGE + 1;
        if (first < 0)
            first = 0;

        for (int row = 0; row < NETWORKS_PER_PAGE && first + row < count; ++row)
        {
            const int index = first + row;
            display.setCursor(0, 13 + row * 12);
            display.print(index == selectedIndex ? "> " : "  ");
            const char *ssid = networks[index].ssid[0]
                                   ? networks[index].ssid
                                   : "<hidden>";
            char shortSsid[18];
            strncpy(shortSsid, ssid, sizeof(shortSsid) - 1);
            shortSsid[sizeof(shortSsid) - 1] = '\0';
            display.println(shortSsid);
        }
    }
    display.display();
}

void draw_selected_network(const String &ssid, int32_t rssi, int channel)
{
    display.clearDisplay();
    display.setTextSize(1);
    display.setTextColor(SH110X_WHITE);
    display.setCursor(0, 0);
    display.println(F("Selected WiFi"));
    if (ssid.length() == 0)
    {
        display.setCursor(0, 16);
        display.println(F("No network selected"));
    }
    else
    {
        display.setCursor(0, 16);
        display.println(ssid);
        display.setCursor(0, 30);
        display.printf("RSSI: %ld dBm", (long)rssi);
        display.setCursor(0, 42);
        display.printf("Channel: %d", channel);
    }
    display.setCursor(0, 56);
    display.print(F("OK: menu"));
    display.display();
}

void draw_network_info(const String &ssid, uint32_t sentFrames)
{
    display.clearDisplay();
    display.setTextSize(1);
    display.setTextColor(SH110X_WHITE);
    display.setCursor(0, 0);
    display.println(F("Deauth running"));
    display.setCursor(0, 14);
    display.print(F("TARGET: "));
    display.println(ssid.length() ? ssid : String(F("<hidden>")));

    display.drawRoundRect(5, 28, 118, 32, 4, SH110X_WHITE);
    display.setTextSize(2);
    display.setCursor(15, 38);
    display.print(F("SENT: "));
    display.print(sentFrames);

    display.setTextSize(1);
    if ((millis() / 500) % 2 == 0)
    {
        display.fillRect(100, 15, 25, 10, SH110X_WHITE);
        display.setTextColor(SH110X_BLACK);
        display.setCursor(102, 16);
        display.print(F("TX"));
        display.setTextColor(SH110X_WHITE);
    }
    display.display();
}
