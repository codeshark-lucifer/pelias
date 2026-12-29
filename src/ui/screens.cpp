#include <ui/screens.h>

#include <utils/display.h>
#include <utils/speaker.h>

#include <stdio.h>
#include <string.h>
#include "utils/emoji.h"
#include <wifi/sniffer.h>

namespace
{
const char *menuItems[] = {"Attacks", "Pentest", "Scan WiFi", "Selected WiFi", "Music", "Virtual Pet", "Sleep"};
constexpr uint8_t NETWORKS_PER_PAGE = 4;
constexpr uint8_t MENU_VISIBLE_ITEMS = 4;
void draw_footer(const __FlashStringHelper *hint);
void draw_list(const char *title, const char *tag, const char *const *items,
               uint8_t count, uint8_t selectedItem);

void draw_header(const __FlashStringHelper *title, const char *tag)
{
    display.setTextSize(1);
    display.setTextColor(SH110X_WHITE);
    display.setCursor(3, 3);
    display.print(title);
    display.setCursor(96, 3);
    display.print(tag);
    display.drawFastHLine(0, 13, SCREEN_WIDTH, SH110X_WHITE);
}

void draw_category_menu_impl(const char *title, const char *const *items,
                             uint8_t count, uint8_t selectedItem)
{
    char tag[8];
    snprintf(tag, sizeof(tag), "%u/%u", selectedItem + 1, count);
    draw_list(title, tag, items, count, selectedItem);
}

void draw_list(const char *title, const char *tag, const char *const *items,
               uint8_t count, uint8_t selectedItem)
{
    display.clearDisplay();
    display.setTextSize(1);
    display.setTextColor(SH110X_WHITE);
    display.setCursor(3, 3);
    display.print(title);
    display.setCursor(128 - (int)strlen(tag) * 6 - 3, 3);
    display.print(tag);
    display.drawFastHLine(0, 13, SCREEN_WIDTH, SH110X_WHITE);

    const uint8_t first = selectedItem >= MENU_VISIBLE_ITEMS
                              ? selectedItem - MENU_VISIBLE_ITEMS + 1 : 0;
    for (uint8_t row = 0; row < MENU_VISIBLE_ITEMS && first + row < count; ++row)
    {
        const uint8_t item = first + row;
        const int y = 16 + row * 9;
        const bool selected = item == selectedItem;
        if (selected)
        {
            display.fillRoundRect(3, y, 118, 9, 3, SH110X_WHITE);
            display.setTextColor(SH110X_BLACK);
        }
        else display.setTextColor(SH110X_WHITE);

        char label[20];
        const char *name = items[item];
        const size_t len = strlen(name);
        if (len > 19)
        {
            memcpy(label, name, 18);
            label[18] = '~';
            label[19] = '\0';
        }
        else
            snprintf(label, sizeof(label), "%s", name);
        display.setCursor(6, y + 1);
        display.print(label);
    }

    if (count > MENU_VISIBLE_ITEMS)
    {
        constexpr int trackY = 16;
        constexpr int trackHeight = MENU_VISIBLE_ITEMS * 9;
        const int thumbHeight = trackHeight * MENU_VISIBLE_ITEMS / count;
        const int thumbY = trackY + (trackHeight - thumbHeight) * selectedItem / (count - 1);
        display.drawRoundRect(124, trackY, 3, trackHeight, 1, SH110X_WHITE);
        display.fillRoundRect(124, thumbY, 3, thumbHeight, 1, SH110X_WHITE);
    }

    draw_footer(F("UP/DN move   OK"));
    display.display();
}

void draw_sniffer_screen_impl(const char *title, const SnifferSnapshot &stats)
{
    display.clearDisplay();
    display.setTextSize(1);
    display.setTextColor(SH110X_WHITE);
    display.setCursor(2, 3);
    display.print(title);
    display.setCursor(96, 3);
    display.printf("CH%u", stats.channel);
    display.drawFastHLine(0, 13, SCREEN_WIDTH, SH110X_WHITE);

    display.setCursor(4, 18);
    display.printf("Packets: %lu", (unsigned long)stats.totalPackets);
    display.setCursor(4, 29);
    display.printf("Beacons:%lu Deauth:%lu", (unsigned long)stats.beaconPackets,
                   (unsigned long)stats.deauthPackets);
    display.setCursor(4, 40);
    display.printf("EAPOL:%lu  PPS:%lu", (unsigned long)stats.eapolPackets,
                   (unsigned long)stats.pps);
    display.setCursor(4, 49);
    display.printf("APs:%u  Raw drop:%lu", (unsigned)stats.uniqueCount,
                   (unsigned long)stats.rawDropped);
    draw_footer(F("UP/DN channel  OK stop"));
    display.display();
}

void draw_recent_rows(const SnifferSnapshot &stats, const char *emptyLabel)
{
    bool any = false;
    for (uint8_t i = 0; i < SNIFF_RECENT_LEN; ++i)
    {
        const SniffLogEntry &entry = stats.recent[i];
        if (!entry.valid) continue;
        any = true;
        if (i >= 3) break;
        display.setCursor(3, 30 + i * 8);
        display.printf("%-10.10s %ddB C%u", entry.label, (int)entry.rssi, entry.channel);
    }
    if (!any)
    {
        display.setCursor(5, 36);
        display.print(emptyLabel);
    }
}

void draw_channel_bars(const SnifferSnapshot &stats)
{
    uint32_t peak = 1;
    for (uint8_t i = 0; i < SNIFF_MAX_CHANNEL; ++i)
        if (stats.channels[i].total > peak) peak = stats.channels[i].total;
    for (uint8_t i = 0; i < SNIFF_MAX_CHANNEL; ++i)
    {
        const int x = 5 + i * 9;
        const int h = stats.channels[i].total == 0
                          ? 0 : 1 + (int)((stats.channels[i].total * 11ULL) / peak);
        if (h) display.drawFastVLine(x, 46 - h, h, SH110X_WHITE);
        if (i % 2) continue; // Leave room for two-digit labels.
        display.setCursor(x - (i >= 9 ? 5 : 2), 46);
        display.printf("%u", (unsigned)(i + 1));
    }
}

void draw_mode_dashboard(const char *title, const SnifferSnapshot &stats)
{
    display.clearDisplay();
    display.setTextSize(1);
    display.setTextColor(SH110X_WHITE);
    display.setCursor(2, 3);
    display.print(title);
    display.setCursor(91, 3);
    if (stats.autoHop) display.print(F("AUTO"));
    else display.printf("CH%u", stats.channel);
    display.drawFastHLine(0, 13, SCREEN_WIDTH, SH110X_WHITE);

    switch (stats.mode)
    {
    case SNIFF_PROBE_REQ:
        display.setCursor(3, 14); display.printf("PROBES %lu", (unsigned long)stats.probeReqPackets);
        display.setCursor(3, 22); display.printf("DEVICES %lu", (unsigned long)stats.uniqueCount);
        draw_recent_rows(stats, "No probes yet");
        draw_footer(F("UP/DN CH  OK: stop")); break;
    case SNIFF_BEACON:
        display.setCursor(3, 14); display.printf("BEACONS %lu", (unsigned long)stats.beaconPackets);
        display.setCursor(3, 22); display.printf("APS %lu", (unsigned long)stats.uniqueCount);
        draw_recent_rows(stats, "No beacons yet");
        draw_footer(F("UP/DN CH  OK: stop")); break;
    case SNIFF_DEAUTH:
        display.setCursor(3, 14); display.printf("DEAUTH %lu", (unsigned long)stats.deauthPackets);
        display.setCursor(3, 22); display.printf("DISASSOC %lu", (unsigned long)stats.disassocPackets);
        draw_recent_rows(stats, "No disconnect frames");
        draw_footer(F("UP/DN CH  OK: stop")); break;
    case SNIFF_PACKET_COUNT:
        display.setCursor(3, 14); display.printf("TOTAL %lu", (unsigned long)stats.totalPackets);
        display.setCursor(3, 22); display.printf("MGMT %lu", (unsigned long)stats.mgmtPackets);
        display.setCursor(3, 30); display.printf("DATA %lu", (unsigned long)stats.dataPackets);
        display.setCursor(3, 38); display.printf("CTRL %lu", (unsigned long)stats.ctrlPackets);
        display.setCursor(3, 46); display.printf("RATE %lu PPS", (unsigned long)stats.pps);
        draw_footer(F("UP/DN CH  OK: stop")); break;
    case SNIFF_EAPOL_PMKID:
        display.setCursor(3, 14); display.printf("EAPOL %lu", (unsigned long)stats.eapolPackets);
        display.setCursor(3, 22); display.printf("PMKID %lu", (unsigned long)stats.pmkidFlagged);
        draw_recent_rows(stats, "No EAPOL yet");
        draw_footer(F("UP/DN CH  OK: stop")); break;
    case SNIFF_PACKET_MONITOR:
    {
        uint16_t scale = 19;
        for (uint16_t sample : stats.ppsHistory)
            if (sample > scale) scale = sample;
        display.setCursor(3, 14); display.printf("NOW %lu PPS", (unsigned long)stats.pps);
        display.setCursor(3, 22); display.printf("PEAK %lu PPS", (unsigned long)stats.peakPps);
        for (uint8_t i = 0; i < SNIFF_HISTORY_LEN; ++i)
        {
            const int x = 4 + (i * 117) / (SNIFF_HISTORY_LEN - 1);
            const int h = (stats.ppsHistory[i] * 19u + scale - 1u) / scale;
            if (h) display.drawFastVLine(x, 52 - h, h, SH110X_WHITE);
        }
        draw_footer(F("Auto scale  OK: stop")); break;
    }
    case SNIFF_CHANNEL_ANALYZER:
        display.setCursor(3, 17); display.print(F("PACKETS BY CHANNEL"));
        display.setCursor(3, 25); display.printf("TOTAL %lu", (unsigned long)stats.totalPackets);
        draw_channel_bars(stats);
        draw_footer(F("Auto hop  OK: stop")); break;
    case SNIFF_CHANNEL_SUMMARY:
    {
        // The per-channel counter includes deauth and disassociation frames.
        display.setCursor(3, 14); display.print(F("CH  PKTS AP  DISCON"));
        bool usedChannels[SNIFF_MAX_CHANNEL] = {};
        for (uint8_t i = 0; i < 4; ++i)
        {
            uint8_t best = 0;
            while (best < SNIFF_MAX_CHANNEL && usedChannels[best]) ++best;
            if (best >= SNIFF_MAX_CHANNEL) break;
            for (uint8_t c = 1; c < SNIFF_MAX_CHANNEL; ++c)
                if (!usedChannels[c] && stats.channels[c].total > stats.channels[best].total) best = c;
            if (!stats.channels[best].total)
            {
                if (!i) {
                    display.setCursor(3, 30);
                    display.print(F("No packets yet"));
                }
                break;
            }
            display.setCursor(3, 22 + i * 8);
            display.printf("%2u %5lu %2u %5lu", (unsigned)(best + 1), (unsigned long)stats.channels[best].total,
                           (unsigned)stats.channels[best].uniqueAps, (unsigned long)stats.channels[best].deauths);
            usedChannels[best] = true;
        }
        draw_footer(F("Auto hop  OK: stop")); break;
    }
    case SNIFF_RAW_CAPTURE:
        display.setCursor(3, 18); display.printf("CAPTURED %lu", (unsigned long)stats.rawCaptured);
        display.setCursor(3, 30); display.printf("DROPPED  %lu", (unsigned long)stats.rawDropped);
        display.setCursor(3, 42); display.printf("SERIAL   %lu B", (unsigned long)stats.rawBytes);
        draw_footer(F("PCAP -> serial")); break;
    case SNIFF_DETECT_PWNAGOTCHI:
        display.setCursor(3, 17); display.printf("HINTS %lu", (unsigned long)stats.pwnagotchiHits);
        draw_recent_rows(stats, "No signature yet");
        draw_footer(F("Unverified  OK: stop")); break;
    case SNIFF_DETECT_PINEAPPLE:
        display.setCursor(3, 17); display.printf("HINTS %lu", (unsigned long)stats.pineappleHits);
        draw_recent_rows(stats, "No multi-SSID hints");
        draw_footer(F("Unverified  OK: stop")); break;
    default:
        draw_sniffer_screen_impl(title, stats); return;
    }
    display.display();
}

void draw_footer(const __FlashStringHelper *hint)
{
    display.drawFastHLine(0, 54, SCREEN_WIDTH, SH110X_WHITE);
    display.setCursor(4, 57);
    display.setTextSize(1);
    display.setTextColor(SH110X_WHITE);
    display.print(hint);
}

void draw_signal(int32_t rssi, int x, int y)
{
    const uint8_t bars = rssi >= -55 ? 4 : rssi >= -67 ? 3 : rssi >= -78 ? 2 : rssi >= -90 ? 1 : 0;
    for (uint8_t i = 0; i < 4; ++i)
    {
        const int h = 2 + i * 2;
        if (i < bars)
            display.fillRect(x + i * 4, y + 8 - h, 3, h, SH110X_WHITE);
        else
            display.drawRect(x + i * 4, y + 8 - h, 3, h, SH110X_WHITE);
    }
}

void draw_face_mouth(bool sleepy)
{
    if (sleepy)
    {
        display.drawRoundRect(61, 50, 7, 4, 2, SH110X_WHITE);
        return;
    }

    display.drawLine(53, 49, 58, 52, SH110X_WHITE);
    display.drawLine(58, 52, 64, 53, SH110X_WHITE);
    display.drawLine(64, 53, 70, 52, SH110X_WHITE);
    display.drawLine(70, 52, 75, 49, SH110X_WHITE);
}
}

void draw_category_menu(const char *title, const char *const *items,
                        uint8_t count, uint8_t selectedItem)
{
    draw_category_menu_impl(title, items, count, selectedItem);
}

void draw_sniffer_screen(const char *title, const SnifferSnapshot &stats)
{
    draw_mode_dashboard(title, stats);
}

void draw_beacon_list(const SnifferSnapshot &stats)
{
    display.clearDisplay();
    display.setTextSize(1);
    display.setTextColor(SH110X_WHITE);
    display.setCursor(3, 3);
    display.print(F("BEACON LIST"));
    display.setCursor(93, 3);
    display.printf("%lu", (unsigned long)stats.beaconPackets);
    display.drawFastHLine(0, 13, SCREEN_WIDTH, SH110X_WHITE);

    bool any = false;
    for (uint8_t i = 0; i < SNIFF_RECENT_LEN; ++i)
    {
        const SniffLogEntry &entry = stats.recent[i];
        if (!entry.valid)
            continue;
        any = true;
        char row[22];
        snprintf(row, sizeof(row), "%-9.9s %ddB C%u", entry.label,
                 (int)entry.rssi, entry.channel);
        display.setCursor(2, 16 + i * 9);
        display.print(row);
    }
    if (!any)
    {
        display.setCursor(8, 28);
        display.print(F("Waiting for beacons"));
    }
    draw_footer(F("UP/DN channel  OK stop"));
    display.display();
}

void draw_menu(uint8_t selectedItem, int bootResetReason)
{
    char resetTag[8];
    snprintf(resetTag, sizeof(resetTag), "R%d", bootResetReason);
    draw_list("PELIAS", resetTag, menuItems, MENU_ITEM_COUNT, selectedItem);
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
        draw_one_eye(41 + gazeOffsets[i], 29, 36, eyeHeight, EYE_NORMAL, true);
        draw_one_eye(87 + gazeOffsets[i], 29, 36, eyeHeight, EYE_NORMAL, false);
        draw_face_mouth(false);

        const bool ready = i + 1 == sizeof(eyeOpenSteps) / sizeof(eyeOpenSteps[0]);
        display.setCursor(ready ? 46 : 28, 56);
        display.print(ready ? F("Ready!") : F("Waking up..."));
        display.display();
        delay(FRAME_DELAY_MS);
    }
}

void draw_scan_animation(uint8_t frame)
{
    static const int8_t gazeX[] = {-5, -3, 0, 3, 5, 2, -2, 0, 0, 0};
    static const int8_t gazeY[] = {0, -1, 0, 1, 0, 1, 0, -1, 0, 0};
    constexpr uint8_t FRAME_COUNT = sizeof(gazeX) / sizeof(gazeX[0]);
    const uint8_t phase = frame % FRAME_COUNT;
    const bool blink = phase == 8;

    display.clearDisplay();
    draw_header(F("SEARCHING"), "WIFI");

    // Keep the face still and move only the pupils to scan nearby directions.
    const int eyeHeight = blink ? 4 : 34;
    draw_one_eye(41, 31, 36, eyeHeight, EYE_NORMAL, true, gazeX[phase], gazeY[phase]);
    draw_one_eye(87, 31, 36, eyeHeight, EYE_NORMAL, false, gazeX[phase], gazeY[phase]);
    if (!blink)
        display.drawRoundRect(61, 49, 6, 4, 2, SH110X_WHITE);

    draw_footer(F("Looking nearby..."));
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
        draw_one_eye(41, 29, 36, eyeHeight, EYE_TIRED, true);
        draw_one_eye(87, 29, 36, eyeHeight, EYE_TIRED, false);
        draw_face_mouth(true);

        display.setCursor(112, 18);
        if (i >= 4)
            display.print(F("z"));
        if (i >= 6)
        {
            display.setCursor(118, 10);
            display.print(F("Z"));
        }
        const bool asleep = i >= 7;
        display.setCursor(asleep ? 31 : 13, 56);
        display.print(asleep ? F("Good night!") : F("Getting sleepy..."));
        display.display();
        // Two soft descending tones follow the eyelids as they close.
        if (i == 5)
            tone(BUZZER_PIN, 440, 130);
        else if (i == 7)
            tone(BUZZER_PIN, 330, 180);
        delay(FRAME_DELAY_MS);
    }
}

void draw_scan_results(const ScannedNetwork *networks, int count, int selectedIndex)
{
    display.clearDisplay();
    if (count <= 0)
    {
        draw_header(F("NETWORKS"), "SCAN");
        display.setCursor(10, 25);
        display.println(F("No networks found"));
        draw_footer(F("OK: menu"));
    }
    else
    {
        const String pageTag = String(selectedIndex + 1) + "/" + String(count);
        draw_header(F("NETWORKS"), pageTag.c_str());

        int first = selectedIndex - (NETWORKS_PER_PAGE - 1);
        if (first < 0)
            first = 0;

        for (int row = 0; row < NETWORKS_PER_PAGE && first + row < count; ++row)
        {
            const int index = first + row;
            const int y = 16 + row * 9;
            if (index == selectedIndex)
            {
                display.fillRoundRect(2, y, 124, 9, 2, SH110X_WHITE);
                display.setTextColor(SH110X_BLACK);
            }
            else
                display.setTextColor(SH110X_WHITE);
            display.setCursor(6, y);
            display.print(index == selectedIndex ? F(">") : F(" "));
            const char *ssid = networks[index].ssid[0]
                                   ? networks[index].ssid
                                   : "<hidden>";
            char shortSsid[16];
            strncpy(shortSsid, ssid, sizeof(shortSsid) - 1);
            shortSsid[sizeof(shortSsid) - 1] = '\0';
            display.setCursor(12, y);
            display.print(shortSsid);

            display.drawFastVLine(104, y + 1, 7,
                                  index == selectedIndex ? SH110X_BLACK : SH110X_WHITE);
            const int channelX = networks[index].channel >= 10 ? 111 : 117;
            display.setCursor(channelX, y);
            display.print(networks[index].channel);
        }
        display.setTextColor(SH110X_WHITE);
        draw_footer(F("UP/DN browse  OK open"));
    }
    display.display();
}

void draw_selected_network(const String &ssid, int32_t rssi, int channel)
{
    display.clearDisplay();
    draw_header(F("SELECTED"), "INFO");
    if (ssid.length() == 0)
    {
        display.setCursor(8, 27);
        display.println(F("No network selected"));
    }
    else
    {
        display.setCursor(5, 19);
        display.setTextSize(2);
        String shownSsid = ssid;
        if (shownSsid.length() > 12)
            shownSsid = shownSsid.substring(0, 12);
        display.print(shownSsid);
        display.setTextSize(1);
        display.drawRoundRect(4, 39, 120, 12, 3, SH110X_WHITE);
        display.setCursor(9, 42);
        display.printf("%ld dBm", (long)rssi);
        display.setCursor(77, 42);
        display.printf("CH %d", channel);
        draw_signal(rssi, 105, 17);
    }
    draw_footer(F("OK: menu  HOLD: back"));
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

void draw_music_player(const char *trackName, uint8_t trackIndex, uint8_t trackCount,
                       bool playing, uint8_t noteIndex, uint8_t noteCount)
{
    char trackTag[8];
    snprintf(trackTag, sizeof(trackTag), "%u/%u", trackIndex + 1, trackCount);

    display.clearDisplay();
    draw_header(F("MUSIC"), trackTag);
    display.setCursor(8, 21);
    display.print(trackName);

    display.drawRoundRect(8, 34, 112, 9, 3, SH110X_WHITE);
    if (playing && noteCount > 0)
    {
        int progressWidth = (noteIndex * 108) / noteCount;
        if (progressWidth < 3)
            progressWidth = 3;
        display.fillRoundRect(10, 36, progressWidth, 5, 2, SH110X_WHITE);
    }

    display.setCursor(8, 47);
    display.print(playing ? F("PLAYING") : F("STOPPED"));
    draw_footer(playing ? F("UP/DN track  OK stop") : F("UP/DN track  OK play"));
    display.display();
}

void draw_virtual_pet(uint8_t selectedOption, uint8_t food, uint8_t joy, uint8_t energy,
                      uint8_t expression, uint8_t animationFrame)
{
    static const char *const options[] = {"Feed", "Play", "Rest", "Back"};
    display.clearDisplay();
    draw_header(F("VIRTUAL PET"), "GAME");

    display.setCursor(5, 17);
    display.printf("F%u  J%u  E%u", food, joy, energy);

    const EyeMood mood = expression < EYE_MOOD_COUNT
                             ? (EyeMood)expression : EYE_NORMAL;
    const int bob = (animationFrame % 4 == 0) ? 1 : 0;
    display.drawRoundRect(9, 31 + bob, 30, 27, 8, SH110X_WHITE);
    const int eyeY = 41 + bob;
    const bool blink = animationFrame % 7 == 0;
    if (mood == EYE_LOVE)
    {
        const int heartX[] = {18, 30};
        for (uint8_t i = 0; i < 2; ++i)
        {
            const int cx = heartX[i];
            display.fillCircle(cx - 2, eyeY, 2, SH110X_WHITE);
            display.fillCircle(cx + 2, eyeY, 2, SH110X_WHITE);
            display.fillTriangle(cx - 4, eyeY + 1, cx + 4, eyeY + 1,
                                 cx, eyeY + 6, SH110X_WHITE);
        }
    }
    else
    {
        const uint8_t eyeHeight = blink ? 3 : 9;
        draw_one_eye(18, eyeY, 8, eyeHeight, mood, true,
                     (animationFrame % 3) - 1, 0);
        draw_one_eye(30, eyeY, 8, eyeHeight, mood, false,
                     (animationFrame % 3) - 1, 0);
    }
    if (mood == EYE_HAPPY || mood == EYE_LOVE)
    {
        display.drawLine(17, 50 + bob, 21, 53 + bob, SH110X_WHITE);
        display.drawLine(21, 53 + bob, 26, 53 + bob, SH110X_WHITE);
        display.drawLine(26, 53 + bob, 31, 50 + bob, SH110X_WHITE);
    }
    else if (mood == EYE_SAD)
    {
        display.drawLine(18, 53 + bob, 22, 50 + bob, SH110X_WHITE);
        display.drawLine(22, 50 + bob, 27, 50 + bob, SH110X_WHITE);
        display.drawLine(27, 50 + bob, 30, 53 + bob, SH110X_WHITE);
    }
    else
        display.drawLine(18, 52 + bob, 30, 52 + bob, SH110X_WHITE);

    for (uint8_t i = 0; i < 4; ++i)
    {
        const int y = 26 + i * 9;
        if (i == selectedOption)
        {
            display.fillRoundRect(48, y, 76, 9, 2, SH110X_WHITE);
            display.setTextColor(SH110X_BLACK);
        }
        else
            display.setTextColor(SH110X_WHITE);
        display.setCursor(54, y + 1);
        display.print(options[i]);
    }
    display.setTextColor(SH110X_WHITE);
    display.display();
}
