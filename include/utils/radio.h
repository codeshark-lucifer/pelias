#pragma once
#include "config.h"
#include "utils/display.h"
#include <SPI.h>
#include <RF24.h>

extern RF24 radio2;
extern RF24 radio1; // <-- ADD
extern SPIClass *hspi;

inline bool init_radio()
{
    hspi->begin(RF02_SCK, RF02_MISO, RF02_MOSI, RF02_CSN);
    const bool radioReady = radio2.begin(hspi);
    if (radioReady)
        radio2.powerDown();

    if (!radioReady)
        Serial.println("RF02 init failed");

    return radioReady;
}

inline bool init_radio1()
{
    // Use the default SPI bus for RF01 (separate from hspi used by RF02).
    SPI.begin(RF01_SCK, RF01_MISO, RF01_MOSI, RF01_CSN);

    const bool ok = radio1.begin(&SPI);
    if (ok)
        radio1.powerDown();
    else
        Serial.println("RF01 init failed");

    return ok;
}

inline void check_radios_at_boot()
{
    Serial.println(init_radio1() ? "RF01 ready (powered down)" : "RF01 init failed");
    if (init_radio())
        Serial.println("RF02 ready (powered down)");
}