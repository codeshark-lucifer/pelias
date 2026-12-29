#pragma once
#include <stdbool.h>

void init_beacon();
void change_beacon_power(int direction);
void start_beacon();
void perform_beacon();
void stop_beacon();
bool beacon_is_running();