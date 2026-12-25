#include "attacks/blejam.h"

#include "utils/display.h"
#include "utils/radio.h"
#include <RF24.h>
#include <WiFi.h>
#include <esp32-hal-bt.h>

namespace
{
    constexpr rf24_pa_dbm_e POWER_LEVELS[] = {
        RF24_PA_MIN,
        RF24_PA_LOW,
        RF24_PA_HIGH,
        RF24_PA_MAX};
    constexpr const char *POWER_NAMES[] = {"MIN", "LOW", "HIGH", "MAX"};
    constexpr int POWER_LEVEL_COUNT = sizeof(POWER_LEVELS) / sizeof(POWER_LEVELS[0]);

    int selectedPower = 1; // Start at LOW
    bool radio1Connected = false;
    bool radio2Connected = false;
    bool blejamActive = false;
    wifi_mode_t previousWifiMode = WIFI_MODE_NULL;
    bool previousBluetoothRunning = false;

    // Test mode: set to true to lock both radios on fixed channels
    // (radio1 = ch 2, radio2 = ch 80) so you can verify the carrier works.
    // Set to false for hopping.
    constexpr bool TEST_FIXED_CHANNEL = true;

    uint8_t ch1 = 2;
    uint8_t ch2 = 42;

    void apply_power()
    {
        if (radio1Connected)
            radio1.setPALevel(POWER_LEVELS[selectedPower]);
        if (radio2Connected)
            radio2.setPALevel(POWER_LEVELS[selectedPower]);
    }

    void draw_power_screen()
    {
        display.clearDisplay();
        display.setTextSize(1);
        display.setTextColor(SH110X_WHITE);
        display.setCursor(3, 3);
        display.print(F("BLEJAM"));
        display.setCursor(96, 3);
        display.print(F("POWER"));
        display.drawFastHLine(0, 13, SCREEN_WIDTH, SH110X_WHITE);

        display.setCursor(8, 17);
        display.print(F("R1:"));
        display.print(radio1Connected ? F("OK") : F("FAIL"));
        display.setCursor(66, 17);
        display.print(F("R2:"));
        display.print(radio2Connected ? F("OK") : F("FAIL"));

        display.drawRoundRect(8, 29, 112, 23, 3, SH110X_WHITE);
        display.setTextSize(2);
        if (radio1Connected || radio2Connected)
        {
            display.setCursor(43, 32);
            display.print(POWER_NAMES[selectedPower]);
        }
        else
        {
            display.setCursor(16, 32);
            display.print(F("NO RADIO"));
        }

        display.setTextSize(1);
        display.drawFastHLine(0, 54, SCREEN_WIDTH, SH110X_WHITE);
        display.setCursor(4, 57);
        display.print(F("UP/DN change  OK back"));
        display.display();
    }
}

void init_blejam()
{
    selectedPower = 1;
    init_radio();
    radio1Connected = radio1.isChipConnected();
    radio2Connected = radio2.isChipConnected();

    Serial.print("BLEJAM init: R1=");
    Serial.print(radio1Connected ? "OK" : "FAIL");
    Serial.print(" R2=");
    Serial.println(radio2Connected ? "OK" : "FAIL");

    draw_power_screen();
}

void change_blejam_power(int direction)
{
    if (direction > 0)
        selectedPower = (selectedPower + 1) % POWER_LEVEL_COUNT;
    else if (direction < 0)
        selectedPower = (selectedPower + POWER_LEVEL_COUNT - 1) % POWER_LEVEL_COUNT;

    apply_power();

    // If active, re-enter carrier mode so the new PA level takes effect
    if (blejamActive)
    {
        if (radio1Connected)
            radio1.startConstCarrier(POWER_LEVELS[selectedPower], ch1);
        if (radio2Connected)
            radio2.startConstCarrier(POWER_LEVELS[selectedPower], ch2);
    }

    draw_power_screen();
}

static void configure_rf(RF24 &radio, uint8_t channel)
{
    radio.setAutoAck(false);
    radio.stopListening();
    radio.setRetries(0, 0);
    radio.setPALevel(POWER_LEVELS[selectedPower], true);
    radio.setDataRate(RF24_2MBPS);
    radio.setCRCLength(RF24_CRC_DISABLED);
    radio.setChannel(channel);
}

void start_blejam()
{
    if (blejamActive)
        return;

    // Each nRF24 is optional and is driven by its own SPI bus. Do not
    // suspend Wi-Fi/Bluetooth or report an active session if neither is ready.
    if (!radio1Connected && !radio2Connected)
    {
        Serial.println("BLEJAM not started: no nRF24 radio detected");
        draw_power_screen();
        return;
    }

    previousWifiMode = WiFi.getMode();
    previousBluetoothRunning = btStarted();

    if (previousWifiMode != WIFI_MODE_NULL)
        WiFi.mode(WIFI_MODE_NULL);
    if (previousBluetoothRunning)
        btStop();

    if (radio1Connected)
    {
        radio1.powerUp();
        configure_rf(radio1, ch1);
        radio1.startConstCarrier(POWER_LEVELS[selectedPower], ch1);
        Serial.println("R1 carrier started");
    }

    if (radio2Connected)
    {
        radio2.powerUp();
        configure_rf(radio2, ch2);
        radio2.startConstCarrier(POWER_LEVELS[selectedPower], ch2);
        Serial.println("R2 carrier started");
    }

    blejamActive = true;
}

void perform_blejam()
{
    if (!blejamActive)
        return;

    if (TEST_FIXED_CHANNEL)
        return; // Carrier stays locked; hop logic skipped for testing.

    static uint32_t lastHop = 0;
    if (micros() - lastHop < 200)
        return;
    lastHop = micros();

    if (radio1Connected)
    {
        ch1 += 2;
        if (ch1 > 40) ch1 = 2;
        radio1.setChannel(ch1);
    }

    if (radio2Connected)
    {
        ch2 += 2;
        if (ch2 > 80) ch2 = 42;
        radio2.setChannel(ch2);
    }
}

void stop_blejam()
{
    if (!blejamActive)
        return;

    if (radio1Connected)
    {
        radio1.stopConstCarrier();
        radio1.powerDown();
    }
    if (radio2Connected)
    {
        radio2.stopConstCarrier();
        radio2.powerDown();
    }

    if (previousWifiMode != WIFI_MODE_NULL)
        WiFi.mode(previousWifiMode);
    if (previousBluetoothRunning)
        btStart();

    blejamActive = false;
    Serial.println("BLEJAM stopped");
}
