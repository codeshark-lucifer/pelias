#pragma once

#include "types.h"

#define CHANNEL_MAX 13
#define NUM_FRAMES_PER_DEAUTH 16
#define DEAUTH_TYPE_SINGLE 0
#define DEAUTH_TYPE_ALL 1

extern volatile uint32_t sent_frames;

// target_wifi_number: scan index (used for SSID/BSSID lookup in SINGLE mode)
// attack_type:        DEAUTH_TYPE_SINGLE or DEAUTH_TYPE_ALL
// reason_p:           deauth reason code (7 = class 3 frame from nonassociated STA)
// channel:            target channel (1-13); 0 = use current channel
bool init_deauth(int target_wifi_number, int attack_type, uint16_t reason_p, int channel);

bool start_deauth();
void stop_deauth();
void perform_deauth();

// Diagnostics: number of times the promiscuous callback has fired.
extern volatile uint32_t sniffer_hits;
