#pragma once
#include "display.h"

enum EyeMood : uint8_t
{
    EYE_NORMAL, EYE_HAPPY, EYE_ANGRY, EYE_SAD, EYE_TIRED,
    EYE_SURPRISED, EYE_WINK, EYE_LOVE, EYE_MOOD_COUNT
};

inline void draw_one_eye(int cx, int cy, int w, int h, EyeMood mood, bool isLeft,
                         int gazeX = 0, int gazeY = 0)
{
    if (h <= 4) // closed eye
    {
        display.fillRoundRect(cx - w / 2, cy - 2, w, 4, 2, SH110X_WHITE);
        return;
    }

    const int x = cx - w / 2;
    const int y = cy - h / 2;
    const int r = min(10, min(w, h) / 2);
    display.fillRoundRect(x, y, w, h, r, SH110X_WHITE);

    const int inner = isLeft ? x + w : x - 1;
    const int outer = isLeft ? x - 1 : x + w;

    switch (mood)
    {
    case EYE_HAPPY: // black shape covers the bottom, leaving an arch
        display.fillRoundRect(x - 2, cy + 2, w + 4, h, r, SH110X_BLACK);
        break;
    case EYE_ANGRY: // eyelid slopes down toward the nose
        display.fillTriangle(x - 1, y - 1, x + w, y - 1, inner, y + h / 2, SH110X_BLACK);
        break;
    case EYE_SAD: // eyelid slopes down toward the outside
        display.fillTriangle(x - 1, y - 1, x + w, y - 1, outer, y + h / 2, SH110X_BLACK);
        break;
    case EYE_TIRED: // flat half-closed eyelid
        display.fillRect(x, y, w, h / 2, SH110X_BLACK);
        break;
    default:
        break;
    }

    // Give open and sleepy eyes a clear pupil so they read as a face.
    if ((mood == EYE_NORMAL || mood == EYE_SURPRISED || mood == EYE_TIRED) && h >= 8)
    {
        const int pupilRadius = min(5, min(w, h) / 4);
        const int pupilX = cx + (isLeft ? 3 : -3) + gazeX;
        const int pupilY = (mood == EYE_TIRED ? cy + h / 4 : cy) + gazeY;
        display.fillCircle(pupilX, pupilY, pupilRadius, SH110X_BLACK);
        display.drawPixel(pupilX - 1, pupilY - 1, SH110X_WHITE);
    }
}

inline void draw_heart(int cx, int cy)
{
    display.fillCircle(cx - 9, cy - 6, 9, SH110X_WHITE);
    display.fillCircle(cx + 9, cy - 6, 9, SH110X_WHITE);
    display.fillTriangle(cx - 18, cy - 3, cx + 18, cy - 3, cx, cy + 18, SH110X_WHITE);
}

// lookX: -18..18, lookY: -10..10, open: 0 (closed) to 100 (fully open)
inline void draw_eyes(EyeMood mood, int lookX = 0, int lookY = 0, uint8_t open = 100)
{
    const int leftX = 41 + lookX;
    const int rightX = 87 + lookX;
    const int cy = 32 + lookY;

    int w = 36, h = 36;
    if (mood == EYE_SURPRISED)
    {
        w = 30;
        h = 44;
    }
    h = h * open / 100;

    display.clearDisplay();
    if (mood == EYE_LOVE)
    {
        draw_heart(leftX, cy);
        draw_heart(rightX, cy);
    }
    else
    {
        draw_one_eye(leftX, cy, w, h, mood, true);
        draw_one_eye(rightX, cy, w, mood == EYE_WINK ? 4 : h, mood, false);
    }
    display.display();
}

inline void blink_eyes(EyeMood mood, int lookX = 0, int lookY = 0)
{
    static const uint8_t steps[] = {60, 25, 0, 25, 60, 100};
    for (uint8_t open : steps)
    {
        draw_eyes(mood, lookX, lookY, open);
        delay(20);
    }
}

// Cycles through every mood. Call repeatedly from loop().
inline void demo_eyes()
{
    for (uint8_t m = 0; m < EYE_MOOD_COUNT; ++m)
    {
        const EyeMood mood = static_cast<EyeMood>(m);
        draw_eyes(mood);
        delay(1000);
        draw_eyes(mood, -18, 0);
        delay(400);
        draw_eyes(mood, 18, 0);
        delay(400);
        blink_eyes(mood);
        delay(500);
    }
}
