#pragma once
#include "config.h"
#include <Arduino.h>
#include <driver/rtc_io.h>
#include <esp_sleep.h>

enum ButtonEvent
{
    EV_NONE,
    EV_UP_DOWN,
    EV_UP_UP,
    EV_UP_HOLD,
    EV_DOWN_DOWN,
    EV_DOWN_UP,
    EV_DOWN_HOLD,
    EV_OK_DOWN,
    EV_OK_UP,
    EV_OK_HOLD,
    EV_OK_DOWN_COMBO
};

void init_buttons();
ButtonEvent pull_button_event();
void sleep_now();
