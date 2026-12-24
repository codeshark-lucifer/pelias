#include <ui/menu.h>

#include <definitions.h>
#include <WiFi.h>
#include <esp_system.h>
#include <attacks/deauth.h>
#include <ui/screens.h>

#include <string.h>

namespace
{
enum Screen
{
    SCREEN_MENU,
    SCREEN_SCANNING,
    SCREEN_SCAN_RESULTS,
    SCREEN_SELECTED_NETWORK,
    SCREEN_NETWORK_INFO
};

constexpr int MAX_SCAN_NETWORKS = 64;
constexpr uint32_t MIN_SCAN_ANIMATION_MS = 3500;

Screen screen = SCREEN_MENU;
uint8_t menuIndex = 0;
int bootResetReason = 0;
int scanCount = 0;
int networkIndex = 0;
ScannedNetwork scannedNetworks[MAX_SCAN_NETWORKS] = {};
int selectedNetworkIndex = -1;
String selectedSsid;
int32_t selectedRssi = 0;
int selectedChannel = 0;
bool deauthInit = false;
uint32_t lastStatsMs = 0;
uint32_t lastSnifferHits = 0;
uint32_t lastScanAnimationMs = 0;
uint32_t scanStartedMs = 0;
uint8_t scanAnimationFrame = 0;
bool scanFinished = false;
int pendingScanResult = 0;

void scan_wifi()
{
    Serial.println(F("Scanning for WiFi networks..."));
    Serial.printf("[SCAN] heap before WiFi start: %lu bytes\n",
                  (unsigned long)ESP.getFreeHeap());

    WiFi.scanDelete();
    WiFi.mode(WIFI_STA);
    WiFi.disconnect();
    delay(100);
    beep(800, 45);
    WiFi.scanNetworks(true, true, true, 150);
    screen = SCREEN_SCANNING;
    scanAnimationFrame = 0;
    lastScanAnimationMs = millis();
    scanStartedMs = lastScanAnimationMs;
    scanFinished = false;
    draw_scan_animation(scanAnimationFrame);
}

void finish_scan(int foundNetworks)
{
    scanCount = foundNetworks > MAX_SCAN_NETWORKS ? MAX_SCAN_NETWORKS : foundNetworks;
    if (scanCount < 0)
        scanCount = 0;

    for (int i = 0; i < scanCount; ++i)
    {
        String ssid = WiFi.SSID(i);
        ssid.toCharArray(scannedNetworks[i].ssid, sizeof(scannedNetworks[i].ssid));
        scannedNetworks[i].rssi = WiFi.RSSI(i);
        scannedNetworks[i].channel = WiFi.channel(i);
    }

    networkIndex = 0;
    screen = SCREEN_SCAN_RESULTS;
    Serial.printf("[SCAN] finished: %d networks (stored %d), heap %lu bytes\n",
                  foundNetworks, scanCount, (unsigned long)ESP.getFreeHeap());
    draw_scan_results(scannedNetworks, scanCount, networkIndex);
}

void update_scan()
{
    if (millis() - lastScanAnimationMs >= 140)
    {
        lastScanAnimationMs = millis();
        ++scanAnimationFrame;
        draw_scan_animation(scanAnimationFrame);
    }

    if (!scanFinished)
    {
        const int result = WiFi.scanComplete();
        if (result != WIFI_SCAN_RUNNING)
        {
            if (result == WIFI_SCAN_FAILED)
                Serial.println(F("[SCAN] scan failed"));
            pendingScanResult = result < 0 ? 0 : result;
            scanFinished = true;
        }
    }

    if (scanFinished && millis() - scanStartedMs >= MIN_SCAN_ANIMATION_MS)
    {
        beep(1400, 60);
        finish_scan(pendingScanResult);
    }
}

void move_network(int direction)
{
    if (scanCount <= 0)
        return;

    networkIndex += direction;
    if (networkIndex < 0)
        networkIndex = scanCount - 1;
    else if (networkIndex >= scanCount)
        networkIndex = 0;
    draw_scan_results(scannedNetworks, scanCount, networkIndex);
}

void select_network()
{
    if (scanCount <= 0)
        return;

    selectedSsid = scannedNetworks[networkIndex].ssid;
    selectedRssi = scannedNetworks[networkIndex].rssi;
    selectedChannel = scannedNetworks[networkIndex].channel;
    selectedNetworkIndex = networkIndex;
    Serial.printf("Selected WiFi: %s (RSSI %ld dBm, channel %d)\n",
                  selectedSsid.c_str(), (long)selectedRssi, selectedChannel);
    screen = SCREEN_SELECTED_NETWORK;
    draw_selected_network(selectedSsid, selectedRssi, selectedChannel);
}

void stop_deauth_if_running()
{
    if (screen == SCREEN_NETWORK_INFO && deauthInit)
    {
        stop_deauth();
        deauthInit = false;
    }
}

void start_selected_deauth()
{
    if (selectedNetworkIndex < 0)
    {
        Serial.println(F("No AP selected; run Scan WiFi first"));
        return;
    }

    // Keep the scan cache valid for WiFi.BSSID() in init_deauth().
    WiFi.mode(WIFI_STA);
    if (!init_deauth(selectedNetworkIndex, DEAUTH_TYPE_ALL, 7, selectedChannel))
    {
        Serial.println(F("[DEAUTH] could not initialize selected network"));
        return;
    }

    if (!start_deauth())
    {
        Serial.println(F("[DEAUTH] failed to start; check serial errors"));
        return;
    }

    deauthInit = true;
    perform_deauth();
    lastStatsMs = millis();
    lastSnifferHits = 0;
    screen = SCREEN_NETWORK_INFO;
    draw_network_info(selectedSsid, sent_frames);
}

void handle_button_event(ButtonEvent event)
{
    if (event == EV_OK_DOWN_COMBO)
    {
        Serial.println(F("[RESET] OK + Down pressed; restarting"));
        Serial.flush();
        esp_restart();
        return;
    }

    if (screen == SCREEN_SCANNING)
        return;

    switch (event)
    {
    case EV_UP_DOWN:
        if (screen == SCREEN_MENU)
        {
            menuIndex = (menuIndex + MENU_ITEM_COUNT - 1) % MENU_ITEM_COUNT;
            beep(1200, 25);
            draw_menu(menuIndex, bootResetReason);
        }
        else if (screen == SCREEN_SCAN_RESULTS)
            move_network(-1);
        break;

    case EV_DOWN_DOWN:
        if (screen == SCREEN_MENU)
        {
            menuIndex = (menuIndex + 1) % MENU_ITEM_COUNT;
            beep(1200, 25);
            draw_menu(menuIndex, bootResetReason);
        }
        else if (screen == SCREEN_SCAN_RESULTS)
            move_network(1);
        break;

    case EV_OK_DOWN:
        if (screen == SCREEN_MENU)
        {
            switch (menuIndex)
            {
            case MENU_SCAN_WIFI:
                scan_wifi();
                break;
            case MENU_SELECTED_WIFI:
                screen = SCREEN_SELECTED_NETWORK;
                draw_selected_network(selectedSsid, selectedRssi, selectedChannel);
                break;
            case MENU_DEAUTH:
                start_selected_deauth();
                break;
            case MENU_SLEEP:
                play_sleep_animation();
                sleep_now();
                break;
            }
        }
        else if (screen == SCREEN_SCAN_RESULTS)
            select_network();
        else
        {
            stop_deauth_if_running();
            screen = SCREEN_MENU;
            draw_menu(menuIndex, bootResetReason);
        }
        break;

    case EV_OK_HOLD:
        if (screen != SCREEN_MENU)
        {
            stop_deauth_if_running();
            screen = SCREEN_MENU;
            draw_menu(menuIndex, bootResetReason);
        }
        break;

    default:
        break;
    }
}
}

void ui_init(int resetReason)
{
    bootResetReason = resetReason;
    draw_menu(menuIndex, bootResetReason);
}

void ui_update()
{
    handle_button_event(pull_button_event());

    if (screen == SCREEN_SCANNING)
        update_scan();

    if (screen == SCREEN_NETWORK_INFO && deauthInit)
    {
        draw_network_info(selectedSsid, sent_frames);
        if (millis() - lastStatsMs >= 1000)
        {
            lastStatsMs = millis();
            const uint32_t hits = sniffer_hits;
            Serial.printf("[STATS] sniffer_hits=%lu (+%lu) sent_frames=%lu\n",
                          (unsigned long)hits,
                          (unsigned long)(hits - lastSnifferHits),
                          (unsigned long)sent_frames);
            lastSnifferHits = hits;
        }
    }
}
