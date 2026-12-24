#include "beacon.h"
#include "utils/display.h"
#include <WiFi.h>
#include <esp_wifi.h>
#include <esp_random.h>

#define BEACON_MAX_SSIDS   100
#define BEACON_CHANNEL     1
#define BEACON_PACKET_LEN  128

static bool     beacon_running   = false;
static int      beacon_power     = 3;      // 1..5, higher = more SSIDs per burst
static int      beacon_idx       = 0;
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
    display.print(F("APs: 100  Burst: "));
    display.print(beacon_power * 4);
    display.drawRoundRect(8, 31, 112, 20, 3, SH110X_WHITE);
    display.setCursor(48, 37);
    display.print(beacon_power);

    display.drawFastHLine(0, 54, SCREEN_WIDTH, SH110X_WHITE);
    display.setCursor(4, 57);
    display.print(F("UP/DN change  OK back"));
    display.display();
}

// Build one beacon frame for SSID index idx into beacon_packet, return length
static int build_beacon_frame(int idx) {
    const char *ssid = beacon_ssids[idx];
    uint8_t    *mac  = beacon_macs[idx];
    int         ssidLen = strlen(ssid);
    int         i = 0;

    beacon_packet[i++] = 0x80; beacon_packet[i++] = 0x00;      // Beacon frame
    beacon_packet[i++] = 0x00; beacon_packet[i++] = 0x00;      // Duration
    for (int m = 0; m < 6; m++) beacon_packet[i++] = 0xFF;     // Dest: broadcast
    for (int m = 0; m < 6; m++) beacon_packet[i++] = mac[m];   // Source MAC
    for (int m = 0; m < 6; m++) beacon_packet[i++] = mac[m];   // BSSID
    beacon_packet[i++] = 0x00; beacon_packet[i++] = 0x00;      // Seq control
    for (int t = 0; t < 8; t++) beacon_packet[i++] = 0x00;     // Timestamp
    beacon_packet[i++] = 0x64; beacon_packet[i++] = 0x00;      // Beacon interval
    beacon_packet[i++] = 0x01; beacon_packet[i++] = 0x00;      // Capability: ESS
    beacon_packet[i++] = 0x00; beacon_packet[i++] = ssidLen;  // SSID tag
    for (int s = 0; s < ssidLen; s++) beacon_packet[i++] = ssid[s];
    beacon_packet[i++] = 0x01; beacon_packet[i++] = 0x01; beacon_packet[i++] = 0x82; // Rates
    beacon_packet[i++] = 0x05; beacon_packet[i++] = 0x04;      // TIM: no buffered traffic
    beacon_packet[i++] = 0x00; beacon_packet[i++] = 0x01;
    beacon_packet[i++] = 0x00; beacon_packet[i++] = 0x00;
    beacon_packet[i++] = 0x03; beacon_packet[i++] = 0x01; beacon_packet[i++] = BEACON_CHANNEL; // Channel

    return i;
}

void init_beacon() {
    WiFi.mode(WIFI_MODE_STA);
    esp_wifi_set_promiscuous(true);
    esp_wifi_set_channel(BEACON_CHANNEL, WIFI_SECOND_CHAN_NONE);
    esp_wifi_start();

    // Pre-generate fake SSIDs + MACs
    for (int i = 0; i < BEACON_MAX_SSIDS; i++) {
        snprintf(beacon_ssids[i], 33, "FreeWiFi_%03d", i);
        for (int m = 0; m < 6; m++) beacon_macs[i][m] = esp_random() & 0xFF;
        // Locally-administered unicast MAC
        beacon_macs[i][0] = (beacon_macs[i][0] & 0xFE) | 0x02;
    }

    draw_beacon_screen();
}

// direction: +1 up, -1 down. Power 1..5 controls SSIDs sent per perform_beacon()
void change_beacon_power(int direction) {
    if (direction > 0 && beacon_power < 5) beacon_power++;
    if (direction < 0 && beacon_power > 1) beacon_power--;
    draw_beacon_screen();
}

void start_beacon() {
    if (beacon_running) return;
    beacon_running = true;
    beacon_idx = 0;
}

void perform_beacon() {
    if (!beacon_running) return;

    // Higher power => more frames per loop iteration
    int burst = beacon_power * 4;   // 4..20 frames per perform_beacon()
    for (int b = 0; b < burst; b++) {
        int len = build_beacon_frame(beacon_idx);
        const esp_err_t txResult = esp_wifi_80211_tx(WIFI_IF_STA, beacon_packet, len, false);
        if (txResult != ESP_OK && millis() - last_tx_error_ms >= 1000)
        {
            last_tx_error_ms = millis();
            Serial.printf("[BEACON] tx failed: 0x%x\n", static_cast<unsigned>(txResult));
        }
        beacon_idx = (beacon_idx + 1) % BEACON_MAX_SSIDS;
    }
}

void stop_beacon() {
    if (!beacon_running) return;
    beacon_running = false;
}
