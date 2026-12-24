#include "utils/button.h"

namespace
{
constexpr unsigned long DEBOUNCE_MS = 25;
constexpr unsigned long CHORD_WINDOW_MS = 150;

struct ButtonState
{
    uint8_t pin;
    bool pressed = false;
    bool holdReported = false;
    bool pressEventReported = false;
    unsigned long pressedAt = 0;
};

ButtonState buttons[] = {
    {BTN_UP, false, false, false, 0},
    {BTN_DOWN, false, false, false, 0},
    {BTN_OK, false, false, false, 0}};
ButtonEvent pendingEvents[8];
uint8_t pendingHead = 0;
uint8_t pendingTail = 0;
unsigned long lastSample = 0;
bool okDownComboReported = false;

void queue_event(ButtonEvent event)
{
    const uint8_t next = (pendingTail + 1) % (sizeof(pendingEvents) / sizeof(pendingEvents[0]));
    if (next != pendingHead)
    {
        pendingEvents[pendingTail] = event;
        pendingTail = next;
    }
}

ButtonEvent dequeue_event()
{
    if (pendingHead == pendingTail)
        return EV_NONE;
    ButtonEvent event = pendingEvents[pendingHead];
    pendingHead = (pendingHead + 1) % (sizeof(pendingEvents) / sizeof(pendingEvents[0]));
    return event;
}
}

void init_buttons()
{
    pinMode(BTN_UP, INPUT_PULLUP);
    pinMode(BTN_DOWN, INPUT_PULLUP);
    pinMode(BTN_OK, INPUT_PULLUP);
}

ButtonEvent pull_button_event()
{
    const unsigned long now = millis();
    if (now - lastSample >= DEBOUNCE_MS)
    {
        lastSample = now;

        for (uint8_t i = 0; i < sizeof(buttons) / sizeof(buttons[0]); ++i)
        {
            ButtonState &button = buttons[i];
            const bool pressed = digitalRead(button.pin) == LOW;
            if (pressed != button.pressed)
            {
                button.pressed = pressed;
                if (pressed)
                {
                    button.pressedAt = now;
                    button.holdReported = false;
                    button.pressEventReported = false;
                    if (i == 0)
                    {
                        queue_event(EV_UP_DOWN);
                        button.pressEventReported = true;
                    }
                }
                else
                {
                    if (i != 0 && !button.pressEventReported)
                    {
                        queue_event(i == 1 ? EV_DOWN_DOWN : EV_OK_DOWN);
                        button.pressEventReported = true;
                    }
                    queue_event(i == 0 ? EV_UP_UP : i == 1 ? EV_DOWN_UP : EV_OK_UP);
                }
            }
            else if (pressed)
            {
                if (i != 0 && !button.pressEventReported && now - button.pressedAt >= CHORD_WINDOW_MS)
                {
                    queue_event(i == 1 ? EV_DOWN_DOWN : EV_OK_DOWN);
                    button.pressEventReported = true;
                }
                if (!button.holdReported && now - button.pressedAt >= HOLD_TIME_MS)
                {
                    button.holdReported = true;
                    queue_event(i == 0 ? EV_UP_HOLD : i == 1 ? EV_DOWN_HOLD : EV_OK_HOLD);
                }
            }
        }

        const bool downAndOkPressed = buttons[1].pressed && buttons[2].pressed;
        if (!downAndOkPressed)
        {
            okDownComboReported = false;
        }
        else
        {
            const unsigned long downAt = buttons[1].pressedAt;
            const unsigned long okAt = buttons[2].pressedAt;
            const unsigned long pressGap = downAt > okAt ? downAt - okAt : okAt - downAt;
            if (!okDownComboReported && pressGap <= CHORD_WINDOW_MS)
            {
                // The combo takes priority over queued individual button actions.
                pendingHead = pendingTail = 0;
                queue_event(EV_OK_DOWN_COMBO);
                buttons[1].pressEventReported = true;
                buttons[2].pressEventReported = true;
                okDownComboReported = true;
            }
        }
    }
    return dequeue_event();
}

void sleep_now()
{
    Serial.println("Going to sleep... Press any button to wake.");

    while (digitalRead(BTN_UP) == LOW || digitalRead(BTN_OK) == LOW || digitalRead(BTN_DOWN) == LOW)
        delay(20);
    delay(100);

    rtc_gpio_pullup_en((gpio_num_t)BTN_UP);
    rtc_gpio_pullup_en((gpio_num_t)BTN_OK);
    rtc_gpio_pullup_en((gpio_num_t)BTN_DOWN);
    rtc_gpio_pulldown_dis((gpio_num_t)BTN_UP);
    rtc_gpio_pulldown_dis((gpio_num_t)BTN_OK);
    rtc_gpio_pulldown_dis((gpio_num_t)BTN_DOWN);

    esp_sleep_enable_ext1_wakeup(WAKEUP_GPIO_MASK, ESP_EXT1_WAKEUP_ANY_LOW);
    Serial.flush();
    esp_deep_sleep_start();
}
