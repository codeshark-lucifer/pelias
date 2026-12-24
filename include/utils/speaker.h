#pragma once
#include "config.h"

#include <Arduino.h>

inline void init_speaker() {
    
    pinMode(BUZZER_PIN, OUTPUT);
}

inline void beep(int freq, int durationMs) {
  tone(BUZZER_PIN, freq, durationMs);
  delay(durationMs);
  noTone(BUZZER_PIN);
}

inline void play_startup_chime() {
  const int notes[] = {523, 659, 784, 1047};
  const int lengths[] = {90, 90, 110, 220};

  for (unsigned int i = 0; i < sizeof(notes) / sizeof(notes[0]); ++i) {
    tone(BUZZER_PIN, notes[i], lengths[i]);
    delay(lengths[i]);
    noTone(BUZZER_PIN);
    delay(25);
  }
}
