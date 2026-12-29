#pragma once
#include "config.h"
#include "utils/display.h"
#include <SPI.h>
#include <RF24.h>

extern RF24 radio2;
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
    static RF24 radio1(RF01_CE, RF01_CSN);
    SPI.begin(RF01_SCK, RF01_MISO, RF01_MOSI, RF01_CSN);
    if (!radio1.begin(&SPI))
        return false;
    radio1.powerDown();
    return true;
}

inline void check_radios_at_boot()
{
    Serial.println(init_radio1() ? "RF01 ready (powered down)" : "RF01 init failed");
    if (init_radio())
        Serial.println("RF02 ready (powered down)");
}
