#include <definitions.h>
#include <esp32-hal-rgb-led.h>
#include <esp_system.h>

#include <ui/menu.h>
#include <ui/screens.h>
#include <utils/radio.h>

Adafruit_SH1106G display(SCREEN_WIDTH, SCREEN_HEIGHT,
                         OLED_MOSI, OLED_CLK, OLED_DC, OLED_RESET, OLED_CS);

RF24 radio2(RF02_CE, RF02_CSN);
RF24 radio1(RF01_CE, RF01_CSN);   // <-- ADD
SPIClass * hspi = new SPIClass(HSPI);

// Override used by the raw-frame experiment. See the README compatibility note.
extern "C" int ieee80211_raw_frame_sanity_check(int32_t a, int32_t b, int32_t c)
{
    return 0;
}

void setup()
{
    Serial.begin(115200);
    delay(100);

    const int bootResetReason = (int)esp_reset_reason();
    Serial.printf("Boot reset reason: %d\n", bootResetReason);
    rgbLedWrite(RGB_BUILTIN, 0, 0, 0);

    init_io();
    check_radios_at_boot();
    Serial.printf("Wakeup cause: %d\n", (int)esp_sleep_get_wakeup_cause());
    play_startup_animation();
    ui_init(bootResetReason);
}

void loop()
{
    ui_update();
}
