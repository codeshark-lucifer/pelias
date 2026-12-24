#define MUSIC_IMPLEMENTATION
#include "utils/music.h"

#include "config.h"

namespace
{
uint8_t selectedTrack = 0;
uint8_t noteIndex = 0;
uint32_t nextNoteAt = 0;
bool playing = false;

void start_current_note()
{
    const BuzzerNote &note = MUSIC_TRACKS[selectedTrack].notes[noteIndex];
    tone(BUZZER_PIN, note.frequencyHz, note.durationMs);
    nextNoteAt = millis() + note.durationMs + note.gapAfterMs;
}
}

void music_select(int direction)
{
    if (direction == 0 || MUSIC_TRACK_COUNT == 0)
        return;

    music_stop();
    if (direction > 0)
        selectedTrack = (selectedTrack + 1) % MUSIC_TRACK_COUNT;
    else
        selectedTrack = (selectedTrack + MUSIC_TRACK_COUNT - 1) % MUSIC_TRACK_COUNT;
}

void music_toggle_playback()
{
    if (playing)
    {
        music_stop();
        return;
    }

    if (MUSIC_TRACK_COUNT == 0)
        return;

    noteIndex = 0;
    playing = true;
    start_current_note();
}

void music_stop()
{
    noTone(BUZZER_PIN);
    playing = false;
    noteIndex = 0;
}

bool music_update()
{
    if (!playing || (int32_t)(millis() - nextNoteAt) < 0)
        return false;

    ++noteIndex;
    if (noteIndex >= MUSIC_TRACKS[selectedTrack].noteCount)
        noteIndex = 0;

    start_current_note();
    return true;
}

uint8_t music_selected_track()
{
    return selectedTrack;
}

uint8_t music_current_note()
{
    return noteIndex;
}

bool music_is_playing()
{
    return playing;
}
