#pragma once

#include <stdint.h>

enum SniffMode : uint8_t
{
    SNIFF_PROBE_REQ = 0,
    SNIFF_BEACON,
    SNIFF_DEAUTH,
    SNIFF_PACKET_COUNT,
    SNIFF_EAPOL_PMKID,
    SNIFF_PACKET_MONITOR,
    SNIFF_CHANNEL_ANALYZER,
    SNIFF_CHANNEL_SUMMARY,
    SNIFF_RAW_CAPTURE,
    SNIFF_DETECT_PWNAGOTCHI,
    SNIFF_DETECT_PINEAPPLE,
    SNIFF_MODE_COUNT
};

constexpr uint8_t SNIFF_MAX_CHANNEL = 13;
constexpr uint8_t SNIFF_HISTORY_LEN = 32;
constexpr uint8_t SNIFF_RECENT_LEN = 4;
constexpr uint8_t SNIFF_MAX_SUMMARY_TRACK = 64;

struct SniffLogEntry
{
    char label[20];
    uint8_t mac[6];
    int8_t rssi;
    uint8_t channel;
    uint16_t extra; // reason code for deauth, flags for EAPOL/PMKID, SSID count for Pineapple
    uint32_t count;
    bool valid;
};

struct ChannelStats
{
    uint32_t total;
    uint32_t beacons;
    uint32_t probes;
    uint32_t deauths;
    uint32_t eapol;
    int8_t maxRssi;
    uint8_t uniqueAps;
};

struct SnifferSnapshot
{
    SniffMode mode;
    bool active;
    bool autoHop;
    uint8_t channel;

    // Frame totals
    uint32_t totalPackets;
    uint32_t mgmtPackets;
    uint32_t ctrlPackets;
    uint32_t dataPackets;
    uint32_t beaconPackets;
    uint32_t probeReqPackets;
    uint32_t probeRespPackets;
    uint32_t deauthPackets;
    uint32_t disassocPackets;
    uint32_t eapolPackets;
    uint32_t pmkidFlagged;

    // Detection totals
    uint32_t pwnagotchiHits;
    uint32_t pineappleHits;
    uint32_t uniqueCount;

    // Live rate / signal
    uint32_t pps;
    uint32_t peakPps;
    int8_t lastRssi;

    // Raw capture stats
    uint32_t rawCaptured;
    uint32_t rawDropped;
    uint32_t rawBytes;

    // Packet monitor history (oldest -> newest)
    uint16_t ppsHistory[SNIFF_HISTORY_LEN];

    // Per-channel stats (index 0 = CH 1 .. index 12 = CH 13)
    ChannelStats channels[SNIFF_MAX_CHANNEL];

    // Rolling recent items for display (index 0 = newest)
    SniffLogEntry recent[SNIFF_RECENT_LEN];
};

const char *sniffer_mode_name(SniffMode mode);
const char *sniffer_mode_title(SniffMode mode);
bool sniffer_mode_uses_auto_channel_only(SniffMode mode);

bool sniffer_start(SniffMode mode, uint8_t initialChannel = 0);
void sniffer_stop();
bool sniffer_is_active();
SniffMode sniffer_current_mode();

// Returns true when UI should redraw.
bool sniffer_update();

// channel = 0 enables auto-hopping (1..13); 1..13 locks to a single channel.
void sniffer_set_channel(uint8_t channel);
void sniffer_step_channel(int direction);
uint8_t sniffer_get_channel();
bool sniffer_is_auto_hop();

void sniffer_get_snapshot(SnifferSnapshot *out);
void sniffer_reset_stats();
