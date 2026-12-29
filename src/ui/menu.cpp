#include <ui/menu.h>

#include <definitions.h>
#include <WiFi.h>
#include <esp_wifi.h>

#include <attacks/deauth.h>
#include <attacks/blejam.h>
#include <attacks/beacon.h>
#include <attacks/eportal.h>

#include <utils/music.h>
#include <utils/emoji.h>
#include <ui/screens.h>
#include <wifi/sniffer.h>

#include <string.h>

namespace
{
    enum Screen
    {
        SCREEN_MENU,
        SCREEN_ATTACK_MENU,
        SCREEN_PENTEST_MENU,
        SCREEN_SCANNING,
        SCREEN_SCAN_RESULTS,
        SCREEN_SELECTED_NETWORK,
        SCREEN_BLEJAM,
        SCREEN_EPORTAL,
        SCREEN_MUSIC,
        SCREEN_NETWORK_INFO,
        SCREEN_SNIFFER,
        SCREEN_BEACON_SPAM,
        SCREEN_VIRTUAL_PET
    };

    constexpr int MAX_SCAN_NETWORKS = 64;
    constexpr uint32_t MIN_SCAN_ANIMATION_MS = 3500;
    const char *const attackItems[] = {"Deauth", "BLEJAM", "Beacon", "Portal", "Back"};
    const char *const pentestItems[] = {"Probe Request Sniff", "Beacon Sniff", "Deauth Sniff",
                                        "Packet Count", "EAPOL/PMKID Scan", "Packet Monitor", "Channel Analyzer",
                                        "Channel Summary", "Raw Capture", "Detect Pwnagotchi", "Detect Pineapple", "Back"};
    const char *const sniffTitles[] = {"PROBE REQ", "BEACON", "DEAUTH IDS", "PKT COUNT",
                                       "EAPOL/PMKID", "PKT MONITOR", "CH ANALYZER", "CH SUMMARY", "RAW PCAP",
                                       "PWNAGOTCHI", "PINEAPPLE"};

    Screen screen = SCREEN_MENU;
    uint8_t menuIndex = 0;
    uint8_t categoryIndex = 0;
    SniffMode activeSniffMode = SNIFF_PROBE_REQ;
    uint32_t lastSnifferUiMs = 0;
    uint32_t lastPetTickMs = 0;
    uint32_t lastPetAnimationMs = 0;
    uint32_t petReactionUntilMs = 0;
    uint8_t petReaction = EYE_HAPPY;
    uint8_t petAnimationFrame = 1;
    uint8_t petOptionIndex = 0;
    uint8_t petFood = 3;
    uint8_t petJoy = 3;
    uint8_t petEnergy = 3;
    int bootResetReason = 0;
    int scanCount = 0;
    int networkIndex = 0;
    ScannedNetwork scannedNetworks[MAX_SCAN_NETWORKS] = {};
    int selectedNetworkIndex = -1;
    String selectedSsid;
    int32_t selectedRssi = 0;
    int selectedChannel = 0;
    bool deauthInit = false;
    uint32_t lastStatsMs = 0;
    uint32_t lastSnifferHits = 0;
    uint32_t lastScanAnimationMs = 0;
    uint32_t scanStartedMs = 0;
    uint8_t scanAnimationFrame = 0;
    bool scanFinished = false;
    int pendingScanResult = 0;

    void return_to_menu();

    void adjust_pet_stat(uint8_t &stat, int amount)
    {
        int value = (int)stat + amount;
        if (value < 0) value = 0;
        if (value > 5) value = 5;
        stat = (uint8_t)value;
    }

    void draw_pet()
    {
        uint8_t expression = petJoy <= 1 || petFood == 0 ? EYE_SAD
                             : petEnergy <= 1 ? EYE_TIRED : EYE_HAPPY;
        if ((int32_t)(petReactionUntilMs - millis()) > 0)
            expression = petReaction;
        draw_virtual_pet(petOptionIndex, petFood, petJoy, petEnergy,
                         expression, petAnimationFrame);
    }

    void react_to_pet_action(uint8_t expression)
    {
        petReaction = expression;
        petReactionUntilMs = millis() + 1200;
        draw_pet();
    }

    void choose_pet_action()
    {
        switch (petOptionIndex)
        {
        case 0: // Feed
            adjust_pet_stat(petFood, 2);
            adjust_pet_stat(petJoy, 1);
            beep(1500, 35);
            react_to_pet_action(EYE_LOVE);
            break;
        case 1: // Play
            if (petEnergy > 0)
            {
                adjust_pet_stat(petFood, -1);
                adjust_pet_stat(petEnergy, -1);
                adjust_pet_stat(petJoy, 2);
                beep(1800, 45);
                react_to_pet_action(EYE_HAPPY);
            }
            else
                react_to_pet_action(EYE_SAD);
            break;
        case 2: // Rest
            adjust_pet_stat(petEnergy, 2);
            beep(700, 50);
            react_to_pet_action(EYE_TIRED);
            break;
        default:
            return_to_menu();
            break;
        }
    }

    void draw_current_music()
    {
        const uint8_t index = music_selected_track();
        const BuzzerTrack &track = MUSIC_TRACKS[index];
        draw_music_player(track.name, index, MUSIC_TRACK_COUNT, music_is_playing(),
                          music_current_note(), track.noteCount);
    }

    void draw_category()
    {
        if (screen == SCREEN_ATTACK_MENU)
            draw_category_menu("ATTACKS", attackItems, sizeof(attackItems) / sizeof(attackItems[0]), categoryIndex);
        else if (screen == SCREEN_PENTEST_MENU)
            draw_category_menu("PENTEST", pentestItems, sizeof(pentestItems) / sizeof(pentestItems[0]), categoryIndex);
    }

    void start_pentest_mode(uint8_t index)
    {
        if (index >= SNIFF_MODE_COUNT || !sniffer_start((SniffMode)index))
        {
            Serial.println(F("[SNIFF] failed to start mode"));
            return;
        }
        activeSniffMode = (SniffMode)index;
        screen = SCREEN_SNIFFER;
        lastSnifferUiMs = 0;
    }

    void scan_wifi()
    {
        Serial.println(F("Scanning for WiFi networks..."));
        Serial.printf("[SCAN] heap before WiFi start: %lu bytes\n",
                      (unsigned long)ESP.getFreeHeap());

        WiFi.scanDelete();
        WiFi.mode(WIFI_STA);
        WiFi.disconnect();
        delay(100);
        beep(800, 45);
        WiFi.scanNetworks(true, true, true, 150);
        screen = SCREEN_SCANNING;
        scanAnimationFrame = 0;
        lastScanAnimationMs = millis();
        scanStartedMs = lastScanAnimationMs;
        scanFinished = false;
        draw_scan_animation(scanAnimationFrame);
    }

    void finish_scan(int foundNetworks)
    {
        scanCount = foundNetworks > MAX_SCAN_NETWORKS ? MAX_SCAN_NETWORKS : foundNetworks;
        if (scanCount < 0)
            scanCount = 0;

        for (int i = 0; i < scanCount; ++i)
        {
            String ssid = WiFi.SSID(i);
            ssid.toCharArray(scannedNetworks[i].ssid, sizeof(scannedNetworks[i].ssid));
            scannedNetworks[i].rssi = WiFi.RSSI(i);
            scannedNetworks[i].channel = WiFi.channel(i);
        }

        networkIndex = 0;
        screen = SCREEN_SCAN_RESULTS;
        Serial.printf("[SCAN] finished: %d networks (stored %d), heap %lu bytes\n",
                      foundNetworks, scanCount, (unsigned long)ESP.getFreeHeap());
        draw_scan_results(scannedNetworks, scanCount, networkIndex);
    }

    void update_scan()
    {
        if (millis() - lastScanAnimationMs >= 140)
        {
            lastScanAnimationMs = millis();
            ++scanAnimationFrame;
            draw_scan_animation(scanAnimationFrame);
        }

        if (!scanFinished)
        {
            const int result = WiFi.scanComplete();
            if (result != WIFI_SCAN_RUNNING)
            {
                if (result == WIFI_SCAN_FAILED)
                    Serial.println(F("[SCAN] scan failed"));
                pendingScanResult = result < 0 ? 0 : result;
                scanFinished = true;
            }
        }

        if (scanFinished && millis() - scanStartedMs >= MIN_SCAN_ANIMATION_MS)
        {
            beep(1400, 60);
            finish_scan(pendingScanResult);
        }
    }

    void move_network(int direction)
    {
        if (scanCount <= 0)
            return;

        networkIndex += direction;
        if (networkIndex < 0)
            networkIndex = scanCount - 1;
        else if (networkIndex >= scanCount)
            networkIndex = 0;
        draw_scan_results(scannedNetworks, scanCount, networkIndex);
    }

    void select_network()
    {
        if (scanCount <= 0)
            return;

        selectedSsid = scannedNetworks[networkIndex].ssid;
        selectedRssi = scannedNetworks[networkIndex].rssi;
        selectedChannel = scannedNetworks[networkIndex].channel;
        selectedNetworkIndex = networkIndex;
        Serial.printf("Selected WiFi: %s (RSSI %ld dBm, channel %d)\n",
                      selectedSsid.c_str(), (long)selectedRssi, selectedChannel);
        screen = SCREEN_SELECTED_NETWORK;
        draw_selected_network(selectedSsid, selectedRssi, selectedChannel);
    }

    void stop_deauth_if_running()
    {
        if (screen == SCREEN_NETWORK_INFO && deauthInit)
        {
            stop_deauth();
            deauthInit = false;
        }
    }

    void return_to_menu()
    {
        if (screen == SCREEN_MENU)
            return;

        if (screen == SCREEN_SCANNING)
        {
            if (WiFi.scanComplete() == WIFI_SCAN_RUNNING)
                esp_wifi_scan_stop();
            WiFi.scanDelete();
            scanFinished = false;
        }

        if (screen == SCREEN_BLEJAM)
            stop_blejam();
        if (screen == SCREEN_MUSIC)
            music_stop();
        if (screen == SCREEN_SNIFFER)
            sniffer_stop();
        if (screen == SCREEN_BEACON_SPAM)
            stop_beacon();
        if (screen == SCREEN_EPORTAL)
            stop_eportal();
        stop_deauth_if_running();

        screen = SCREEN_MENU;
        draw_menu(menuIndex, bootResetReason);
    }

    void start_selected_deauth()
    {
        if (selectedNetworkIndex < 0)
        {
            Serial.println(F("No AP selected; run Scan WiFi first"));
            return;
        }

        // Keep the scan cache valid for WiFi.BSSID() in init_deauth().
        WiFi.mode(WIFI_STA);
        if (!init_deauth(selectedNetworkIndex, DEAUTH_TYPE_ALL, 7, selectedChannel))
        {
            Serial.println(F("[DEAUTH] could not initialize selected network"));
            return;
        }

        if (!start_deauth())
        {
            Serial.println(F("[DEAUTH] failed to start; check serial errors"));
            return;
        }

        deauthInit = true;
        perform_deauth();
        lastStatsMs = millis();
        lastSnifferHits = 0;
        screen = SCREEN_NETWORK_INFO;
        draw_network_info(selectedSsid, sent_frames);
    }

    void handle_button_event(ButtonEvent event)
    {
        if (event == EV_OK_DOWN_COMBO)
        {
            return_to_menu();
            return;
        }

        // Give the same navigation cue for Up and Down on every screen.
        if (event == EV_UP_DOWN || event == EV_DOWN_DOWN)
            beep(1200, 25);

        if (screen == SCREEN_SCANNING)
            return;

        switch (event)
        {
        case EV_UP_DOWN:
            if (screen == SCREEN_MENU)
            {
                menuIndex = (menuIndex + MENU_ITEM_COUNT - 1) % MENU_ITEM_COUNT;
                draw_menu(menuIndex, bootResetReason);
            }
            else if (screen == SCREEN_SCAN_RESULTS)
                move_network(-1);
            else if (screen == SCREEN_ATTACK_MENU || screen == SCREEN_PENTEST_MENU)
            {
                const uint8_t count = screen == SCREEN_ATTACK_MENU
                                          ? sizeof(attackItems) / sizeof(attackItems[0])
                                          : sizeof(pentestItems) / sizeof(pentestItems[0]);
                categoryIndex = (categoryIndex + count - 1) % count;
                draw_category();
            }
            else if (screen == SCREEN_SNIFFER)
                sniffer_step_channel(-1);
            else if (screen == SCREEN_BLEJAM)
                change_blejam_power(-1);
            else if (screen == SCREEN_BEACON_SPAM)
                change_beacon_power(-1);
            else if (screen == SCREEN_MUSIC)
            {
                music_select(-1);
                draw_current_music();
            }
            else if (screen == SCREEN_VIRTUAL_PET)
            {
                petOptionIndex = (petOptionIndex + 3) % 4;
                draw_pet();
            }
            break;

        case EV_DOWN_DOWN:
            if (screen == SCREEN_MENU)
            {
                menuIndex = (menuIndex + 1) % MENU_ITEM_COUNT;
                draw_menu(menuIndex, bootResetReason);
            }
            else if (screen == SCREEN_SCAN_RESULTS)
                move_network(1);
            else if (screen == SCREEN_ATTACK_MENU || screen == SCREEN_PENTEST_MENU)
            {
                const uint8_t count = screen == SCREEN_ATTACK_MENU
                                          ? sizeof(attackItems) / sizeof(attackItems[0])
                                          : sizeof(pentestItems) / sizeof(pentestItems[0]);
                categoryIndex = (categoryIndex + 1) % count;
                draw_category();
            }
            else if (screen == SCREEN_SNIFFER)
                sniffer_step_channel(1);
            else if (screen == SCREEN_BLEJAM)
                change_blejam_power(1);
            else if (screen == SCREEN_BEACON_SPAM)
                change_beacon_power(1);
            else if (screen == SCREEN_MUSIC)
            {
                music_select(1);
                draw_current_music();
            }
            else if (screen == SCREEN_VIRTUAL_PET)
            {
                petOptionIndex = (petOptionIndex + 1) % 4;
                draw_pet();
            }
            break;

        case EV_OK_DOWN:
            if (screen == SCREEN_MENU)
            {
                switch (menuIndex)
                {
                case MENU_ATTACKS:
                    screen = SCREEN_ATTACK_MENU;
                    categoryIndex = 0;
                    draw_category();
                    break;
                case MENU_PENTEST:
                    screen = SCREEN_PENTEST_MENU;
                    categoryIndex = 0;
                    draw_category();
                    break;
                case MENU_SCAN_WIFI:
                    scan_wifi();
                    break;
                case MENU_SELECTED_WIFI:
                    screen = SCREEN_SELECTED_NETWORK;
                    draw_selected_network(selectedSsid, selectedRssi, selectedChannel);
                    break;
                case MENU_MUSIC:
                    screen = SCREEN_MUSIC;
                    music_stop();
                    draw_current_music();
                    break;
                case MENU_VIRTUAL_PET:
                    screen = SCREEN_VIRTUAL_PET;
                    petOptionIndex = 0;
                    lastPetTickMs = millis();
                    lastPetAnimationMs = lastPetTickMs;
                    petReactionUntilMs = 0;
                    petAnimationFrame = 1;
                    draw_pet();
                    break;
                case MENU_SLEEP:
                    play_sleep_animation();
                    sleep_now();
                    break;
                }
            }
            else if (screen == SCREEN_SCAN_RESULTS)
            {
                if (scanCount <= 0)
                {
                    screen = SCREEN_MENU;
                    draw_menu(menuIndex, bootResetReason);
                }
                else
                    select_network();
            }
            else if (screen == SCREEN_ATTACK_MENU)
            {
                if (categoryIndex == 0)
                    start_selected_deauth();
                else if (categoryIndex == 1)
                {
                    screen = SCREEN_BLEJAM;
                    init_blejam();
                    start_blejam();
                }
                else if (categoryIndex == 2)
                {
                    screen = SCREEN_BEACON_SPAM;
                    init_beacon();
                    start_beacon();
                }
                else if (categoryIndex == 3)
                {
                    screen = SCREEN_EPORTAL;
                    init_eportal();
                    start_eportal();
                }
                else
                {
                    screen = SCREEN_MENU;
                    draw_menu(menuIndex, bootResetReason);
                }
            }
            else if (screen == SCREEN_PENTEST_MENU)
            {
                if (categoryIndex < SNIFF_MODE_COUNT)
                    start_pentest_mode(categoryIndex);
                else
                {
                    screen = SCREEN_MENU;
                    draw_menu(menuIndex, bootResetReason);
                }
            }
            else if (screen == SCREEN_SNIFFER)
                return_to_menu();
            else if (screen == SCREEN_EPORTAL)
            {
                if (eportal_is_running())
                    stop_eportal();
                else
                    start_eportal();
            }
            else if (screen == SCREEN_VIRTUAL_PET)
                choose_pet_action();
            else if (screen == SCREEN_MUSIC)
            {
                music_toggle_playback();
                draw_current_music();
            }
            else
                return_to_menu();
            break;

        case EV_OK_HOLD:
            if (screen != SCREEN_MENU)
                return_to_menu();
            break;

        default:
            break;
        }
    }
}

void ui_init(int resetReason)
{
    bootResetReason = resetReason;
    draw_menu(menuIndex, bootResetReason);
}

void ui_update()
{
    handle_button_event(pull_button_event());

    if (screen == SCREEN_SCANNING)
        update_scan();

    if (screen == SCREEN_NETWORK_INFO && deauthInit)
    {
        draw_network_info(selectedSsid, sent_frames);
        if (millis() - lastStatsMs >= 1000)
        {
            lastStatsMs = millis();
            const uint32_t hits = sniffer_hits;
            Serial.printf("[STATS] sniffer_hits=%lu (+%lu) sent_frames=%lu\n",
                          (unsigned long)hits,
                          (unsigned long)(hits - lastSnifferHits),
                          (unsigned long)sent_frames);
            lastSnifferHits = hits;
        }
    }

    if (screen == SCREEN_BLEJAM)
        perform_blejam();

    if (screen == SCREEN_BEACON_SPAM)
        perform_beacon();

    if (screen == SCREEN_EPORTAL)
        perform_eportal();

    if (screen == SCREEN_SNIFFER && sniffer_update() && millis() - lastSnifferUiMs >= 200)
    {
        SnifferSnapshot stats;
        sniffer_get_snapshot(&stats);
        if (activeSniffMode == SNIFF_BEACON)
            draw_beacon_list(stats);
        else
            draw_sniffer_screen(sniffTitles[activeSniffMode], stats);
        lastSnifferUiMs = millis();
    }

    if (screen == SCREEN_MUSIC && music_update())
        draw_current_music();

    if (screen == SCREEN_VIRTUAL_PET && millis() - lastPetTickMs >= 60000)
    {
        lastPetTickMs += 60000;
        adjust_pet_stat(petFood, -1);
        adjust_pet_stat(petEnergy, -1);
        if (petFood == 0)
            adjust_pet_stat(petJoy, -1);
        draw_pet();
    }

    if (screen == SCREEN_VIRTUAL_PET && millis() - lastPetAnimationMs >= 180)
    {
        lastPetAnimationMs = millis();
        ++petAnimationFrame;
        draw_pet();
    }
}
