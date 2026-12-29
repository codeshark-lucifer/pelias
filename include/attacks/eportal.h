#pragma once

#include <stdbool.h>
#include <stddef.h>

// Starts a clearly labeled Pelias demo access point and informational portal.
// The portal does not request or store credentials.
void init_eportal();
void start_eportal();
void stop_eportal();
void perform_eportal();

bool eportal_is_running();
int eportal_get_captured_count();

// Custom demo SSIDs must start with "PELIAS-" so the AP remains identifiable.
void eportal_set_ssid(const char *ssid);

// Compatibility API. Always returns false and clears output buffers.
bool eportal_get_last_capture(char *user_out, size_t user_len,
                              char *pass_out, size_t pass_len);
