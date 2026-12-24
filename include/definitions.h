#pragma once
#include "config.h"
#include "utils/speaker.h"
#include "utils/display.h"
#include "utils/button.h"

void init_io()
{
    init_buttons();
    init_display();
    init_speaker();

    display.clearDisplay();
    display.setTextSize(1);
    display.setTextColor(SH110X_WHITE);
    display.setCursor(0, 10);
    display.println(F("Loading..."));
    display.println(F("OLED: OK!"));
    display.display();
    
    play_startup_chime();

    delay(1000);
}
