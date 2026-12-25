#pragma once

#include <Arduino.h>
#include <stdint.h>

enum MenuItem : uint8_t
{
    MENU_ATTACKS,
    MENU_PENTEST,
    MENU_SCAN_WIFI,
    MENU_SELECTED_WIFI,
    MENU_MUSIC,
    MENU_VIRTUAL_PET,
    MENU_SLEEP,
    MENU_ITEM_COUNT
};

struct ScannedNetwork
{
    char ssid[33];
    int32_t rssi;
    int channel;
};

void draw_menu(uint8_t selectedItem, int bootResetReason);
void draw_category_menu(const char *title, const char *const *items,
                        uint8_t count, uint8_t selectedItem);
void draw_sniffer_screen(const char *title, const struct SnifferSnapshot &stats);
void draw_beacon_list(const struct SnifferSnapshot &stats);
void play_startup_animation();
void draw_scan_animation(uint8_t frame);
void play_sleep_animation();
void draw_scan_results(const ScannedNetwork *networks, int count, int selectedIndex);
void draw_selected_network(const String &ssid, int32_t rssi, int channel);
void draw_network_info(const String &ssid, uint32_t sentFrames);
void draw_music_player(const char *trackName, uint8_t trackIndex, uint8_t trackCount,
                       bool playing, uint8_t noteIndex, uint8_t noteCount);
void draw_virtual_pet(uint8_t selectedOption, uint8_t food, uint8_t joy, uint8_t energy,
                      uint8_t expression, uint8_t animationFrame);
