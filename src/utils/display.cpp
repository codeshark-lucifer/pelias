#include "utils/display.h"

void init_display()
{
    if (!display.begin(0, true))
    {
        Serial.println(F("OLED init failed! Check wiring."));
        for (;;)
            ;
    };

    // display.setRotation(2);
}
