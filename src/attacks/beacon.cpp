#include "beacon.h"
#include "utils/display.h"
#include <WiFi.h>
#include <esp_wifi.h>
#include <esp_random.h>

#define BEACON_MAX_SSIDS   100
#define BEACON_PACKET_LEN  128
#define BEACON_CHANNEL_MIN 1
#define BEACON_CHANNEL_MAX 13
#define BEACON_HOP_EVERY   10   // perform_beacon() calls per channel hop

static bool     beacon_running   = false;
static int      beacon_power     = 3;      // 1..5
static int      beacon_idx       = 0;
static int      beacon_channel   = BEACON_CHANNEL_MIN;
static int      beacon_hop_count = 0;
static uint16_t beacon_seq       = 0;
static uint8_t  beacon_packet[BEACON_PACKET_LEN];
static char     beacon_ssids[BEACON_MAX_SSIDS][33];
static uint8_t  beacon_macs[BEACON_MAX_SSIDS][6];
static uint32_t last_tx_error_ms = 0;

static void draw_beacon_screen() {
    display.clearDisplay();
    display.setTextSize(1);
    display.setTextColor(SH110X_WHITE);
    display.setCursor(3, 3);
    display.print(F("BEACON"));
    display.setCursor(96, 3);
    display.print(F("POWER"));
    display.drawFastHLine(0, 13, SCREEN_WIDTH, SH110X_WHITE);

    display.setCursor(8, 19);
    display.print(F("APs: "));
    display.print(BEACON_MAX_SSIDS);
    display.print(F("  Burst: "));
    display.print(beacon_power * 4);
    display.drawRoundRect(8, 31, 112, 20, 3, SH110X_WHITE);
    display.setCursor(48, 37);
    display.print(beacon_power);

    display.drawFastHLine(0, 54, SCREEN_WIDTH, SH110X_WHITE);
    display.setCursor(4, 57);
    display.print(F("UP/DN change  OK back"));
    display.display();
}

static int build_beacon_frame(int idx) {
    const char *ssid    = beacon_ssids[idx];
    uint8_t    *mac     = beacon_macs[idx];
    int         ssidLen = (int)strlen(ssid);
    if (ssidLen > 32) ssidLen = 32;

    int i = 0;

    // --- 802.11 management header (24 bytes) ---
    beacon_packet[i++] = 0x80; beacon_packet[i++] = 0x00;      // Beacon
    beacon_packet[i++] = 0x00; beacon_packet[i++] = 0x00;      // Duration
    for (int m = 0; m < 6; m++) beacon_packet[i++] = 0xFF;     // DA: broadcast
    for (int m = 0; m < 6; m++) beacon_packet[i++] = mac[m];   // SA
    for (int m = 0; m < 6; m++) beacon_packet[i++] = mac[m];   // BSSID
    // Sequence control: fragment=0, seq increments (12-bit)
    beacon_packet[i++] = 0x00;
    beacon_packet[i++] = (uint8_t)((beacon_seq & 0x0F) << 4);
    beacon_seq = (beacon_seq + 1) & 0x0FFF;

    // --- Fixed parameters (12 bytes) ---
    for (int t = 0; t < 8; t++) beacon_packet[i++] = 0x00;     // Timestamp
    beacon_packet[i++] = 0x64; beacon_packet[i++] = 0x00;      // Beacon interval (100 TU)
    beacon_packet[i++] = 0x01; beacon_packet[i++] = 0x00;      // Capability: ESS

    // --- Tagged parameters ---
    // SSID
    beacon_packet[i++] = 0x00;
    beacon_packet[i++] = (uint8_t)ssidLen;
    for (int s = 0; s < ssidLen; s++) beacon_packet[i++] = (uint8_t)ssid[s];

    // Supported rates
    beacon_packet[i++] = 0x01;
    beacon_packet[i++] = 0x01;
    beacon_packet[i++] = 0x82;

    // DS parameter (current channel)
    beacon_packet[i++] = 0x03;
    beacon_packet[i++] = 0x01;
    beacon_packet[i++] = (uint8_t)beacon_channel;

    // TIM (no buffered traffic)
    beacon_packet[i++] = 0x05;
    beacon_packet[i++] = 0x04;
    beacon_packet[i++] = 0x00;
    beacon_packet[i++] = 0x01;
    beacon_packet[i++] = 0x00;
    beacon_packet[i++] = 0x00;

    // Guard (in case BEACON_PACKET_LEN shrinks)
    if (i > BEACON_PACKET_LEN) return 0;
    return i;
}

void init_beacon() {
    WiFi.mode(WIFI_MODE_STA);
    esp_wifi_set_ps(WIFI_PS_NONE);
    esp_wifi_set_channel(BEACON_CHANNEL_MIN, WIFI_SECOND_CHAN_NONE);
    // NOTE: no promiscuous mode needed for esp_wifi_80211_tx

    for (int i = 0; i < BEACON_MAX_SSIDS; i++) {
        snprintf(beacon_ssids[i], 33, "FreeWiFi_%03d", i);
        for (int m = 0; m < 6; m++) beacon_macs[i][m] = esp_random() & 0xFF;
        beacon_macs[i][0] = (beacon_macs[i][0] & 0xFE) | 0x02; // LAA unicast
    }

    beacon_channel   = BEACON_CHANNEL_MIN;
    beacon_hop_count = 0;
    beacon_seq       = 0;
    draw_beacon_screen();
}

void change_beacon_power(int direction) {
    if (direction > 0 && beacon_power < 5) beacon_power++;
    if (direction < 0 && beacon_power > 1) beacon_power--;
    draw_beacon_screen();
}

void start_beacon() {
    if (beacon_running) return;
    beacon_running   = true;
    beacon_idx       = 0;
    beacon_channel   = BEACON_CHANNEL_MIN;
    beacon_hop_count = 0;
    beacon_seq       = 0;
    esp_wifi_set_channel(beacon_channel, WIFI_SECOND_CHAN_NONE);
}

void perform_beacon() {
    if (!beacon_running) return;

    int burst = beacon_power * 4;
    for (int b = 0; b < burst; b++) {
        int len = build_beacon_frame(beacon_idx);
        if (len > 0) {
            esp_err_t txResult = esp_wifi_80211_tx(WIFI_IF_STA, beacon_packet, len, false);
            if (txResult != ESP_OK && millis() - last_tx_error_ms >= 1000) {
                last_tx_error_ms = millis();
                Serial.printf("[BEACON] tx failed: 0x%x\n", (unsigned)txResult);
            }
        }
        beacon_idx = (beacon_idx + 1) % BEACON_MAX_SSIDS;
    }

    // Channel hopping
    if (++beacon_hop_count >= BEACON_HOP_EVERY) {
        beacon_hop_count = 0;
        beacon_channel++;
        if (beacon_channel > BEACON_CHANNEL_MAX) beacon_channel = BEACON_CHANNEL_MIN;
        esp_wifi_set_channel(beacon_channel, WIFI_SECOND_CHAN_NONE);
    }
}

void stop_beacon() {
    beacon_running = false;
}

bool beacon_is_running() { return beacon_running; }