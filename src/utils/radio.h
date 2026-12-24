#pragma once
#include "config.h"
#include "utils/display.h"
#include <SPI.h>
#include <RF24.h>

extern RF24 radio1;
extern RF24 radio2;
extern SPIClass *hspi;

inline void init_radio()
{
    SPI.begin(RF01_SCK, RF01_MISO, RF01_MOSI, RF01_CSN);
    hspi->begin(RF02_SCK, RF02_MISO, RF02_MOSI, RF02_CSN);

    const bool radio1Ready = radio1.begin(&SPI);
    if (radio1Ready)
        radio1.powerDown();

    const bool radio2Ready = radio2.begin(hspi);
    if (radio2Ready)
        radio2.powerDown();

    if (!radio1Ready)
    {
        Serial.println("RF01 init failed");
        display.clearDisplay();
        display.setCursor(0, 0);
        display.setTextSize(1);
        display.setTextColor(SH110X_WHITE);
        display.println("RF01 init failed");
        display.display();
    }

    if (!radio2Ready)
    {
        Serial.println("RF02 init failed");
        display.clearDisplay();
        display.setCursor(0, 0);
        display.setTextSize(1);
        display.setTextColor(SH110X_WHITE);
        display.println("RF02 init failed");
        display.display();
    }

    display.clearDisplay();
    display.setCursor(0, 0);
    display.setTextSize(1);
    display.setTextColor(SH110X_WHITE);
    display.println("^_^");
    display.println("NRF24L01 status");
    display.print("RF01: ");
    display.println(radio1Ready ? "OK" : "FAILED");
    display.print("RF02: ");
    display.println(radio2Ready ? "OK" : "FAILED");
    display.display();
}
