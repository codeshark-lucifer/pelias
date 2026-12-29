#pragma once

// --- OLED 7-Pin SPI Definitions ---
#define SCREEN_WIDTH 128
#define SCREEN_HEIGHT 64
#define OLED_MOSI 11  // D1 / SDA
#define OLED_CLK 12   // D0 / SCK
#define OLED_DC 13    // DC
#define OLED_CS 10    // CS
#define OLED_RESET 14 // RES

// --- Push Buttons ---
#define BTN_UP 4
#define BTN_OK 5
#define BTN_DOWN 6

#define WAKEUP_GPIO_MASK ((1ULL << BTN_UP) | (1ULL << BTN_OK) | (1ULL << BTN_DOWN))
#define HOLD_TIME_MS 150035

// --- Speaker ---
#define BUZZER_PIN 17

// --- NRF24L01 (Radio 1, Shared SPI with OLED) ---
#define RF01_SCK  39
#define RF01_MOSI 40
#define RF01_MISO 41
#define RF01_CSN  42
#define RF01_CE   38

// --- NRF24L01 (Radio 2, HSPI) ---
#define RF02_SCK  9
#define RF02_MOSI 8
#define RF02_MISO 7
#define RF02_CSN  15
#define RF02_CE   2

// #define RF02_SCK  39
// #define RF02_MOSI 40
// #define RF02_MISO 41
// #define RF02_CSN  42
// #define RF02_CE   38