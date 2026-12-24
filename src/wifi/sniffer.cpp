#include <wifi/sniffer.h>

#include <Arduino.h>
#include <WiFi.h>
#include <esp_wifi.h>
#include <utils/speaker.h>

#include <stdio.h>
#include <string.h>

namespace
{
constexpr uint32_t HOP_INTERVAL_MS = 220;
constexpr uint32_t STATS_INTERVAL_MS = 250;
constexpr uint32_t UI_REFRESH_MS = 200;
constexpr uint32_t ALERT_COOLDOWN_MS = 1200;

constexpr uint16_t RAW_SNAP_LEN = 256;
constexpr uint8_t RAW_RING_SLOTS = 24;
constexpr uint8_t MAX_UNIQUE_MACS = 64;
constexpr uint8_t MAX_PINEAPPLE_APS = 12;
constexpr uint8_t MAX_PINEAPPLE_SSIDS = 6;
constexpr uint8_t PINEAPPLE_SSID_THRESHOLD = 4;

constexpr uint8_t PWNAGOTCHI_MAC[6] = {0xDE, 0xAD, 0xBE, 0xEF, 0xDE, 0xAD};

// Known default/common OUI prefixes sometimes seen on lab pineapples / rogue APs.
// Note: OUI alone is only a weak hint; multi-SSID Karma behavior is the primary trigger.
constexpr uint8_t PINEAPPLE_OUI_LIST[][3] = {
    {0x00, 0x13, 0x37},
    {0x00, 0xC0, 0xCA},
};

const char *const MODE_NAMES[SNIFF_MODE_COUNT] = {
    "Probe Req Sniff",
    "Beacon Sniff",
    "Deauth Sniff",
    "Packet Count",
    "EAPOL/PMKID Scan",
    "Packet Monitor",
    "Channel Analyzer",
    "Channel Summary",
    "Raw Capture",
    "Detect Pwnagotchi",
    "Detect Pineapple",
};

const char *const MODE_TITLES[SNIFF_MODE_COUNT] = {
    "PROBE REQ",
    "BEACON",
    "DEAUTH IDS",
    "PKT COUNT",
    "EAPOL/PMKID",
    "PKT MONITOR",
    "CH ANALYZER",
    "CH SUMMARY",
    "RAW PCAP",
    "PWNAGOTCHI",
    "PINEAPPLE",
};

struct RawSlot
{
    uint32_t tsSec;
    uint32_t tsUsec;
    uint16_t origLen;
    uint16_t inclLen;
    uint8_t data[RAW_SNAP_LEN];
};

struct PineappleApTrack
{
    bool used;
    uint8_t bssid[6];
    uint32_t ssidHashes[MAX_PINEAPPLE_SSIDS];
    uint8_t ssidCount;
    uint8_t channel;
    int8_t rssi;
    bool flagged;
    uint32_t lastSeenMs;
};

struct PcapGlobalHeader
{
    uint32_t magicNumber;
    uint16_t versionMajor;
    uint16_t versionMinor;
    int32_t thisZone;
    uint32_t sigFigs;
    uint32_t snapLen;
    uint32_t network;
} __attribute__((packed));

struct PcapPacketHeader
{
    uint32_t tsSec;
    uint32_t tsUsec;
    uint32_t inclLen;
    uint32_t origLen;
} __attribute__((packed));

struct EventLogQueueItem
{
    uint8_t type; // 1=probe, 2=beacon, 3=deauth, 4=eapol, 5=pwnagotchi, 6=pineapple
    char label[20];
    uint8_t mac[6];
    int8_t rssi;
    uint8_t channel;
    uint16_t extra;
};

constexpr uint8_t EVENT_QUEUE_LEN = 12;

portMUX_TYPE gMux = portMUX_INITIALIZER_UNLOCKED;

SniffMode gMode = SNIFF_PROBE_REQ;
bool gActive = false;
bool gAutoHop = true;
uint8_t gChannel = 1;
uint32_t gLastHopMs = 0;
uint32_t gLastStatsMs = 0;
uint32_t gLastUiMs = 0;
uint32_t gLastAlertMs = 0;
uint32_t gWindowStartPackets = 0;
bool gPendingAlertBeep = false;

SnifferSnapshot gStats = {};

// Unique MAC tracking (best-effort ring cache)
uint8_t gUniqueMacs[MAX_UNIQUE_MACS][6] = {};
uint8_t gUniqueMacCount = 0;

// Per-channel unique AP hashes (lightweight)
uint32_t gChApHashes[SNIFF_MAX_CHANNEL][16] = {};
uint8_t gChApCounts[SNIFF_MAX_CHANNEL] = {};

// Pineapple multi-SSID tracker
PineappleApTrack gPineappleAps[MAX_PINEAPPLE_APS] = {};

// Raw capture ring buffer
RawSlot *gRawRing = nullptr;
volatile uint8_t gRawHead = 0;
volatile uint8_t gRawTail = 0;
bool gPcapHeaderSent = false;

// Serial log queue (written inside RX callback, drained in main loop)
EventLogQueueItem gEventQueue[EVENT_QUEUE_LEN] = {};
volatile uint8_t gEventHead = 0;
volatile uint8_t gEventTail = 0;

uint32_t hash_bytes(const uint8_t *data, size_t len)
{
    uint32_t h = 2166136261u;
    for (size_t i = 0; i < len; ++i)
    {
        h ^= data[i];
        h *= 16777619u;
    }
    return h;
}

uint32_t hash_bssid(const uint8_t mac[6])
{
    return hash_bytes(mac, 6);
}

bool mac_equal(const uint8_t a[6], const uint8_t b[6])
{
    return memcmp(a, b, 6) == 0;
}

bool track_unique_mac(const uint8_t mac[6])
{
    for (uint8_t i = 0; i < gUniqueMacCount; ++i)
    {
        if (mac_equal(gUniqueMacs[i], mac))
            return false;
    }
    if (gUniqueMacCount < MAX_UNIQUE_MACS)
    {
        memcpy(gUniqueMacs[gUniqueMacCount], mac, 6);
        ++gUniqueMacCount;
        gStats.uniqueCount = gUniqueMacCount;
        return true;
    }
    return false;
}

void track_channel_ap(uint8_t chIdx, const uint8_t bssid[6])
{
    if (chIdx >= SNIFF_MAX_CHANNEL)
        return;
    const uint32_t h = hash_bssid(bssid);
    const uint8_t count = gChApCounts[chIdx];
    for (uint8_t i = 0; i < count; ++i)
    {
        if (gChApHashes[chIdx][i] == h)
            return;
    }
    if (count < 16)
    {
        gChApHashes[chIdx][count] = h;
        gChApCounts[chIdx] = count + 1;
        gStats.channels[chIdx].uniqueAps = gChApCounts[chIdx];
    }
}

void push_recent_entry(const char *label, const uint8_t mac[6], int8_t rssi,
                       uint8_t channel, uint16_t extra)
{
    for (int i = 0; i < SNIFF_RECENT_LEN; ++i)
    {
        if (gStats.recent[i].valid &&
            mac_equal(gStats.recent[i].mac, mac) &&
            strncmp(gStats.recent[i].label, label, sizeof(gStats.recent[i].label)) == 0)
        {
            gStats.recent[i].rssi = rssi;
            gStats.recent[i].channel = channel;
            gStats.recent[i].extra = extra;
            gStats.recent[i].count++;
            if (i > 0)
            {
                SniffLogEntry tmp = gStats.recent[i];
                for (int j = i; j > 0; --j)
                    gStats.recent[j] = gStats.recent[j - 1];
                gStats.recent[0] = tmp;
            }
            return;
        }
    }

    for (int j = SNIFF_RECENT_LEN - 1; j > 0; --j)
        gStats.recent[j] = gStats.recent[j - 1];

    SniffLogEntry &dst = gStats.recent[0];
    memset(&dst, 0, sizeof(dst));
    strncpy(dst.label, label, sizeof(dst.label) - 1);
    memcpy(dst.mac, mac, 6);
    dst.rssi = rssi;
    dst.channel = channel;
    dst.extra = extra;
    dst.count = 1;
    dst.valid = true;
}

void enqueue_event(uint8_t type, const char *label, const uint8_t mac[6],
                   int8_t rssi, uint8_t channel, uint16_t extra)
{
    const uint8_t next = (gEventHead + 1) % EVENT_QUEUE_LEN;
    if (next == gEventTail)
        return; // drop serial log if queue full
    EventLogQueueItem &item = gEventQueue[gEventHead];
    item.type = type;
    memset(item.label, 0, sizeof(item.label));
    strncpy(item.label, label, sizeof(item.label) - 1);
    memcpy(item.mac, mac, 6);
    item.rssi = rssi;
    item.channel = channel;
    item.extra = extra;
    gEventHead = next;
}

// Parse SSID IE (tag 0) from management frame IEs starting at ieOffset.
bool extract_ssid(const uint8_t *payload, uint16_t len, uint16_t ieOffset,
                  char *outSsid, size_t outSize)
{
    if (!outSsid || outSize == 0)
        return false;
    outSsid[0] = '\0';

    uint16_t pos = ieOffset;
    while (pos + 2 <= len)
    {
        const uint8_t tag = payload[pos];
        const uint8_t tagLen = payload[pos + 1];
        if (pos + 2 + tagLen > len)
            break;
        if (tag == 0) // SSID
        {
            if (tagLen == 0)
                return false;
            size_t copyLen = tagLen < (outSize - 1) ? tagLen : (outSize - 1);
            for (size_t i = 0; i < copyLen; ++i)
            {
                const uint8_t c = payload[pos + 2 + i];
                outSsid[i] = (c >= 32 && c <= 126) ? (char)c : '?';
            }
            outSsid[copyLen] = '\0';
            return true;
        }
        pos += 2 + tagLen;
    }
    return false;
}

// Passive check: does beacon RSN IE (tag 48) advertise a PMKID count > 0 or strong RSN info?
bool check_beacon_rsn_pmkid_hint(const uint8_t *payload, uint16_t len, uint16_t ieOffset)
{
    uint16_t pos = ieOffset;
    while (pos + 2 <= len)
    {
        const uint8_t tag = payload[pos];
        const uint8_t tagLen = payload[pos + 1];
        if (pos + 2 + tagLen > len)
            break;
        if (tag == 48 && tagLen >= 22) // RSN IE
        {
            // Minimal RSN structure: version(2) + group(4) + pairwiseCount(2) + ...
            const uint8_t *ie = payload + pos + 2;
            uint16_t p = 6;
            if (p + 2 > tagLen)
                return false;
            const uint16_t pwCount = ie[p] | (ie[p + 1] << 8);
            p += 2 + pwCount * 4;
            if (p + 2 > tagLen)
                return false;
            const uint16_t akmCount = ie[p] | (ie[p + 1] << 8);
            p += 2 + akmCount * 4;
            if (p + 2 <= tagLen)
            {
                // RSN Capabilities present; check PMKID count if present right after (optional in beacon)
                if (p + 4 <= tagLen)
                {
                    const uint16_t pmkidCount = ie[p + 2] | (ie[p + 3] << 8);
                    if (pmkidCount > 0)
                        return true;
                }
            }
        }
        pos += 2 + tagLen;
    }
    return false;
}

bool contains_bytes(const uint8_t *haystack, uint16_t hayLen, const char *needle)
{
    const size_t nLen = strlen(needle);
    if (nLen == 0 || hayLen < nLen)
        return false;
    for (uint16_t i = 0; i + nLen <= hayLen; ++i)
    {
        if (memcmp(haystack + i, needle, nLen) == 0)
            return true;
    }
    return false;
}

bool check_pwnagotchi_signature(const uint8_t *payload, uint16_t len, const uint8_t src[6], const uint8_t bssid[6])
{
    if (mac_equal(src, PWNAGOTCHI_MAC) || mac_equal(bssid, PWNAGOTCHI_MAC))
        return true;

    if (len > 36)
    {
        const uint8_t *ies = payload + 36;
        const uint16_t ieLen = len - 36;
        if (contains_bytes(ies, ieLen, "\"pwnd_tot\"") ||
            contains_bytes(ies, ieLen, "\"pwnagotchi\"") ||
            (contains_bytes(ies, ieLen, "\"pal\"") && contains_bytes(ies, ieLen, "\"face\"")))
        {
            return true;
        }
    }
    return false;
}

bool is_known_pineapple_oui(const uint8_t mac[6])
{
    for (size_t i = 0; i < sizeof(PINEAPPLE_OUI_LIST) / sizeof(PINEAPPLE_OUI_LIST[0]); ++i)
    {
        if (mac[0] == PINEAPPLE_OUI_LIST[i][0] &&
            mac[1] == PINEAPPLE_OUI_LIST[i][1] &&
            mac[2] == PINEAPPLE_OUI_LIST[i][2])
        {
            return true;
        }
    }
    return false;
}

// Returns distinct SSID count for this BSSID, and sets *newlyFlagged when crossing threshold.
uint8_t track_pineapple_ap(const uint8_t bssid[6], const char *ssid, int8_t rssi,
                           uint8_t channel, bool *newlyFlagged)
{
    *newlyFlagged = false;
    const uint32_t now = millis();
    const uint32_t ssidHash = hash_bytes((const uint8_t *)ssid, strlen(ssid));

    int slot = -1;
    int oldest = 0;
    uint32_t oldestMs = 0xFFFFFFFFu;

    for (int i = 0; i < MAX_PINEAPPLE_APS; ++i)
    {
        if (gPineappleAps[i].used && mac_equal(gPineappleAps[i].bssid, bssid))
        {
            slot = i;
            break;
        }
        if (!gPineappleAps[i].used && slot < 0)
            slot = i;
        if (gPineappleAps[i].lastSeenMs < oldestMs)
        {
            oldestMs = gPineappleAps[i].lastSeenMs;
            oldest = i;
        }
    }

    if (slot < 0)
    {
        slot = oldest;
        memset(&gPineappleAps[slot], 0, sizeof(PineappleApTrack));
    }

    PineappleApTrack &ap = gPineappleAps[slot];
    if (!ap.used || !mac_equal(ap.bssid, bssid))
    {
        memset(&ap, 0, sizeof(PineappleApTrack));
        ap.used = true;
        memcpy(ap.bssid, bssid, 6);
    }

    ap.rssi = rssi;
    ap.channel = channel;
    ap.lastSeenMs = now;

    bool seenSsid = false;
    for (uint8_t i = 0; i < ap.ssidCount; ++i)
    {
        if (ap.ssidHashes[i] == ssidHash)
        {
            seenSsid = true;
            break;
        }
    }
    if (!seenSsid && ap.ssidCount < MAX_PINEAPPLE_SSIDS)
    {
        ap.ssidHashes[ap.ssidCount++] = ssidHash;
    }

    const bool ouiHint = is_known_pineapple_oui(bssid);
    if (!ap.flagged && (ap.ssidCount >= PINEAPPLE_SSID_THRESHOLD || ouiHint))
    {
        ap.flagged = true;
        *newlyFlagged = true;
    }
    return ap.ssidCount;
}

bool is_eapol_data_frame(const uint8_t *payload, uint16_t len, uint8_t subtype, uint16_t frameCtrl,
                         bool *hasPmkidHint)
{
    *hasPmkidHint = false;
    uint16_t hdrLen = 24;
    const bool toDs = (frameCtrl & (1u << 8)) != 0;
    const bool fromDs = (frameCtrl & (1u << 9)) != 0;
    if (toDs && fromDs)
        hdrLen += 6;
    if (subtype & 0x08) // QoS data
        hdrLen += 2;

    if (len < hdrLen + 8)
        return false;

    const uint8_t *llc = payload + hdrLen;
    // LLC/SNAP: AA AA 03 00 00 00 88 8E
    if (llc[0] == 0xAA && llc[1] == 0xAA && llc[2] == 0x03 &&
        llc[3] == 0x00 && llc[4] == 0x00 && llc[5] == 0x00 &&
        llc[6] == 0x88 && llc[7] == 0x8E)
    {
        // EAPOL-Key (type 3) in body after 8-byte LLC header
        const uint16_t eapolOffset = hdrLen + 8;
        if (len >= eapolOffset + 99 && payload[eapolOffset + 1] == 0x03)
        {
            // Check Key Data Length (bytes 97..98 of EAPOL frame)
            const uint16_t keyDataLen = (payload[eapolOffset + 97] << 8) | payload[eapolOffset + 98];
            if (keyDataLen >= 22 && eapolOffset + 99 + keyDataLen <= len)
            {
                // Passive check for KDE PMKID indicator (DD 14 00 0F AC 04 ...)
                const uint8_t *kd = payload + eapolOffset + 99;
                for (uint16_t i = 0; i + 6 <= keyDataLen; ++i)
                {
                    if (kd[i] == 0xDD && kd[i + 2] == 0x00 && kd[i + 3] == 0x0F &&
                        kd[i + 4] == 0xAC && kd[i + 5] == 0x04)
                    {
                        *hasPmkidHint = true;
                        break;
                    }
                }
            }
        }
        return true;
    }
    return false;
}

void IRAM_ATTR promiscuous_rx_cb(void *buf, wifi_promiscuous_pkt_type_t pktType)
{
    if (!gActive || !buf)
        return;

    const wifi_promiscuous_pkt_t *pkt = (const wifi_promiscuous_pkt_t *)buf;
    const uint8_t *payload = pkt->payload;
    const uint16_t len = (uint16_t)pkt->rx_ctrl.sig_len;
    if (len < 10)
        return;

    const int8_t rssi = (int8_t)pkt->rx_ctrl.rssi;
    uint8_t ch = pkt->rx_ctrl.channel;
    if (ch < 1 || ch > SNIFF_MAX_CHANNEL)
        ch = gChannel;
    const uint8_t chIdx = (ch >= 1 && ch <= SNIFF_MAX_CHANNEL) ? (ch - 1) : 0;

    const uint16_t fc = (uint16_t)payload[0] | ((uint16_t)payload[1] << 8);
    const uint8_t type = (fc >> 2) & 0x03;
    const uint8_t subtype = (fc >> 4) & 0x0F;

    portENTER_CRITICAL(&gMux);

    gStats.totalPackets++;
    gStats.lastRssi = rssi;
    gStats.channels[chIdx].total++;
    if (rssi > gStats.channels[chIdx].maxRssi || gStats.channels[chIdx].total == 1)
        gStats.channels[chIdx].maxRssi = rssi;

    if (type == 0)
        gStats.mgmtPackets++;
    else if (type == 1)
        gStats.ctrlPackets++;
    else if (type == 2)
        gStats.dataPackets++;

    // Raw PCAP ring buffer capture (only when in RAW_CAPTURE mode)
    if (gMode == SNIFF_RAW_CAPTURE && gRawRing != nullptr)
    {
        const uint8_t next = (gRawHead + 1) % RAW_RING_SLOTS;
        if (next != gRawTail)
        {
            RawSlot &slot = gRawRing[gRawHead];
            const uint64_t us = (uint64_t)micros();
            slot.tsSec = (uint32_t)(us / 1000000ULL);
            slot.tsUsec = (uint32_t)(us % 1000000ULL);
            slot.origLen = len;
            slot.inclLen = len < RAW_SNAP_LEN ? len : RAW_SNAP_LEN;
            memcpy(slot.data, payload, slot.inclLen);
            gRawHead = next;
            gStats.rawCaptured++;
        }
        else
        {
            gStats.rawDropped++;
        }
    }

    if (type == 0 && len >= 24) // Management frame
    {
        const uint8_t *src = payload + 10;
        const uint8_t *bssid = payload + 16;

        if (subtype == 0x04) // Probe Request
        {
            gStats.probeReqPackets++;
            gStats.channels[chIdx].probes++;
            if (gMode == SNIFF_PROBE_REQ)
            {
                char ssid[20];
                const bool hasSsid = extract_ssid(payload, len, 24, ssid, sizeof(ssid));
                const char *shown = hasSsid ? ssid : "<wildcard>";
                track_unique_mac(src);
                push_recent_entry(shown, src, rssi, ch, 0);
                enqueue_event(1, shown, src, rssi, ch, 0);
            }
        }
        else if (subtype == 0x05) // Probe Response
        {
            gStats.probeRespPackets++;
        }
        else if (subtype == 0x08) // Beacon
        {
            gStats.beaconPackets++;
            gStats.channels[chIdx].beacons++;
            track_channel_ap(chIdx, bssid);

            if (gMode == SNIFF_BEACON && len >= 36)
            {
                char ssid[20];
                const bool hasSsid = extract_ssid(payload, len, 36, ssid, sizeof(ssid));
                const char *shown = hasSsid ? ssid : "<hidden>";
                track_unique_mac(bssid);
                push_recent_entry(shown, bssid, rssi, ch, 0);
                enqueue_event(2, shown, bssid, rssi, ch, 0);
            }
            else if (gMode == SNIFF_EAPOL_PMKID && len >= 36)
            {
                if (check_beacon_rsn_pmkid_hint(payload, len, 36))
                {
                    gStats.pmkidFlagged++;
                    char ssid[20];
                    const bool hasSsid = extract_ssid(payload, len, 36, ssid, sizeof(ssid));
                    const char *shown = hasSsid ? ssid : "<rsn-pmkid>";
                    push_recent_entry(shown, bssid, rssi, ch, 1);
                    enqueue_event(4, shown, bssid, rssi, ch, 1);
                }
            }
            else if (gMode == SNIFF_DETECT_PWNAGOTCHI)
            {
                if (check_pwnagotchi_signature(payload, len, src, bssid))
                {
                    gStats.pwnagotchiHits++;
                    char ssid[20];
                    const bool hasSsid = (len >= 36) && extract_ssid(payload, len, 36, ssid, sizeof(ssid));
                    const char *shown = hasSsid ? ssid : "Pwnagotchi!";
                    push_recent_entry(shown, bssid, rssi, ch, 1);
                    enqueue_event(5, shown, bssid, rssi, ch, 1);
                    gPendingAlertBeep = true;
                }
            }
            else if (gMode == SNIFF_DETECT_PINEAPPLE && len >= 36)
            {
                char ssid[20];
                if (extract_ssid(payload, len, 36, ssid, sizeof(ssid)))
                {
                    bool newlyFlagged = false;
                    const uint8_t ssidCnt = track_pineapple_ap(bssid, ssid, rssi, ch, &newlyFlagged);
                    if (newlyFlagged || ssidCnt >= PINEAPPLE_SSID_THRESHOLD || is_known_pineapple_oui(bssid))
                    {
                        gStats.pineappleHits++;
                        push_recent_entry(ssid, bssid, rssi, ch, ssidCnt);
                        enqueue_event(6, ssid, bssid, rssi, ch, ssidCnt);
                        if (newlyFlagged)
                            gPendingAlertBeep = true;
                    }
                }
            }
        }
        else if (subtype == 0x0C || subtype == 0x0A) // Deauth or Disassoc
        {
            if (subtype == 0x0C)
                gStats.deauthPackets++;
            else
                gStats.disassocPackets++;
            gStats.channels[chIdx].deauths++;

            if (gMode == SNIFF_DEAUTH)
            {
                uint16_t reason = 0;
                if (len >= 26)
                    reason = (uint16_t)payload[24] | ((uint16_t)payload[25] << 8);
                const char *tag = (subtype == 0x0C) ? "DEAUTH" : "DISASSOC";
                push_recent_entry(tag, src, rssi, ch, reason);
                enqueue_event(3, tag, src, rssi, ch, reason);
                gPendingAlertBeep = true;
            }
        }
    }
    else if (type == 2 && len >= 32) // Data frame
    {
        bool pmkidHint = false;
        if (is_eapol_data_frame(payload, len, subtype, fc, &pmkidHint))
        {
            gStats.eapolPackets++;
            gStats.channels[chIdx].eapol++;
            if (pmkidHint)
                gStats.pmkidFlagged++;

            if (gMode == SNIFF_EAPOL_PMKID)
            {
                const uint8_t *src = payload + 10;
                const uint16_t flag = pmkidHint ? 2 : 0; // 2 = EAPOL w/ PMKID KDE
                const char *tag = pmkidHint ? "EAPOL+PMKID" : "EAPOL";
                push_recent_entry(tag, src, rssi, ch, flag);
                enqueue_event(4, tag, src, rssi, ch, flag);
                gPendingAlertBeep = true;
            }
        }
    }

    portEXIT_CRITICAL(&gMux);
}

void drain_raw_pcap()
{
    if (gMode != SNIFF_RAW_CAPTURE || gRawRing == nullptr)
        return;

    if (!gPcapHeaderSent)
    {
        PcapGlobalHeader gh = {};
        gh.magicNumber = 0xA1B2C3D4;
        gh.versionMajor = 2;
        gh.versionMinor = 4;
        gh.thisZone = 0;
        gh.sigFigs = 0;
        gh.snapLen = RAW_SNAP_LEN;
        gh.network = 105; // LINKTYPE_IEEE802_11
        Serial.write((const uint8_t *)&gh, sizeof(gh));
        gStats.rawBytes += sizeof(gh);
        gPcapHeaderSent = true;
    }

    // Drain a bounded batch per loop iteration so buttons stay responsive.
    uint8_t sent = 0;
    while (gRawTail != gRawHead && sent < 6)
    {
        const RawSlot &slot = gRawRing[gRawTail];
        PcapPacketHeader ph = {};
        ph.tsSec = slot.tsSec;
        ph.tsUsec = slot.tsUsec;
        ph.inclLen = slot.inclLen;
        ph.origLen = slot.origLen;
        Serial.write((const uint8_t *)&ph, sizeof(ph));
        Serial.write(slot.data, slot.inclLen);
        gStats.rawBytes += sizeof(ph) + slot.inclLen;
        gRawTail = (gRawTail + 1) % RAW_RING_SLOTS;
        ++sent;
    }
}

void drain_event_logs()
{
    if (gMode == SNIFF_RAW_CAPTURE)
    {
        // Do not mix ASCII logs into binary PCAP stream.
        gEventTail = gEventHead;
        return;
    }

    while (gEventTail != gEventHead)
    {
        const EventLogQueueItem &e = gEventQueue[gEventTail];
        Serial.printf("[%s] %02X:%02X:%02X:%02X:%02X:%02X ch=%u rssi=%d",
                      sniffer_mode_title(gMode),
                      e.mac[0], e.mac[1], e.mac[2], e.mac[3], e.mac[4], e.mac[5],
                      e.channel, e.rssi);
        if (e.type == 3)
            Serial.printf(" %s reason=%u", e.label, e.extra);
        else if (e.type == 6)
            Serial.printf(" ssid=\"%s\" distinct=%u", e.label, e.extra);
        else if (e.type == 4)
            Serial.printf(" %s flag=%u", e.label, e.extra);
        else
            Serial.printf(" ssid=\"%s\"", e.label);
        Serial.println();
        gEventTail = (gEventTail + 1) % EVENT_QUEUE_LEN;
    }
}

void apply_channel(uint8_t ch)
{
    if (ch < 1)
        ch = 1;
    if (ch > SNIFF_MAX_CHANNEL)
        ch = SNIFF_MAX_CHANNEL;
    gChannel = ch;
    esp_wifi_set_channel(gChannel, WIFI_SECOND_CHAN_NONE);
}
} // namespace

const char *sniffer_mode_name(SniffMode mode)
{
    if (mode >= SNIFF_MODE_COUNT)
        return "Unknown";
    return MODE_NAMES[mode];
}

const char *sniffer_mode_title(SniffMode mode)
{
    if (mode >= SNIFF_MODE_COUNT)
        return "SNIFF";
    return MODE_TITLES[mode];
}

bool sniffer_mode_uses_auto_channel_only(SniffMode mode)
{
    return mode == SNIFF_CHANNEL_ANALYZER || mode == SNIFF_CHANNEL_SUMMARY;
}

void sniffer_reset_stats()
{
    portENTER_CRITICAL(&gMux);
    const SniffMode savedMode = gMode;
    const bool savedActive = gActive;
    const bool savedAuto = gAutoHop;
    const uint8_t savedCh = gChannel;
    memset(&gStats, 0, sizeof(gStats));
    for (int i = 0; i < SNIFF_MAX_CHANNEL; ++i)
        gStats.channels[i].maxRssi = -100;
    gStats.mode = savedMode;
    gStats.active = savedActive;
    gStats.autoHop = savedAuto;
    gStats.channel = savedCh;
    memset(gUniqueMacs, 0, sizeof(gUniqueMacs));
    gUniqueMacCount = 0;
    memset(gChApHashes, 0, sizeof(gChApHashes));
    memset(gChApCounts, 0, sizeof(gChApCounts));
    memset(gPineappleAps, 0, sizeof(gPineappleAps));
    gEventHead = 0;
    gEventTail = 0;
    gRawHead = 0;
    gRawTail = 0;
    gWindowStartPackets = 0;
    gPendingAlertBeep = false;
    portEXIT_CRITICAL(&gMux);
}

bool sniffer_start(SniffMode mode, uint8_t initialChannel)
{
    if (mode >= SNIFF_MODE_COUNT)
        return false;

    if (gActive)
        sniffer_stop();

    gMode = mode;
    if (sniffer_mode_uses_auto_channel_only(mode) || initialChannel == 0)
    {
        gAutoHop = true;
        gChannel = 1;
    }
    else
    {
        gAutoHop = false;
        gChannel = initialChannel > SNIFF_MAX_CHANNEL ? SNIFF_MAX_CHANNEL : initialChannel;
    }

    if (mode == SNIFF_RAW_CAPTURE)
    {
        if (!gRawRing)
            gRawRing = (RawSlot *)malloc(sizeof(RawSlot) * RAW_RING_SLOTS);
        if (!gRawRing)
        {
            Serial.println(F("[SNIFF] Failed to allocate raw capture buffer"));
            return false;
        }
        gPcapHeaderSent = false;
    }

    sniffer_reset_stats();

    WiFi.mode(WIFI_STA);
    WiFi.disconnect(false, false);
    delay(40);

    wifi_promiscuous_filter_t filter = {};
    filter.filter_mask = WIFI_PROMIS_FILTER_MASK_MGMT |
                         WIFI_PROMIS_FILTER_MASK_CTRL |
                         WIFI_PROMIS_FILTER_MASK_DATA;

    esp_wifi_set_promiscuous(false);
    esp_wifi_set_promiscuous_filter(&filter);
    esp_wifi_set_promiscuous_rx_cb(&promiscuous_rx_cb);
    esp_wifi_set_promiscuous(true);
    apply_channel(gChannel);

    const uint32_t now = millis();
    gLastHopMs = now;
    gLastStatsMs = now;
    gLastUiMs = 0;
    gLastAlertMs = 0;
    gActive = true;

    portENTER_CRITICAL(&gMux);
    gStats.active = true;
    gStats.mode = gMode;
    gStats.autoHop = gAutoHop;
    gStats.channel = gChannel;
    portEXIT_CRITICAL(&gMux);

    if (mode != SNIFF_RAW_CAPTURE)
    {
        Serial.printf("[SNIFF] Started %s (ch=%u, autoHop=%d)\n",
                      sniffer_mode_name(mode), gChannel, gAutoHop ? 1 : 0);
    }
    beep(1050, 30);
    return true;
}

void sniffer_stop()
{
    if (!gActive)
        return;

    esp_wifi_set_promiscuous(false);
    esp_wifi_set_promiscuous_rx_cb(nullptr);

    gActive = false;
    portENTER_CRITICAL(&gMux);
    gStats.active = false;
    portEXIT_CRITICAL(&gMux);

    if (gMode == SNIFF_RAW_CAPTURE && gRawRing)
    {
        free(gRawRing);
        gRawRing = nullptr;
        gPcapHeaderSent = false;
    }
    else
    {
        Serial.printf("[SNIFF] Stopped %s (total=%lu)\n",
                      sniffer_mode_name(gMode), (unsigned long)gStats.totalPackets);
    }
    beep(700, 30);
}

bool sniffer_is_active()
{
    return gActive;
}

SniffMode sniffer_current_mode()
{
    return gMode;
}

void sniffer_set_channel(uint8_t channel)
{
    if (sniffer_mode_uses_auto_channel_only(gMode))
        return;

    if (channel == 0)
    {
        gAutoHop = true;
    }
    else
    {
        gAutoHop = false;
        apply_channel(channel);
    }
    portENTER_CRITICAL(&gMux);
    gStats.autoHop = gAutoHop;
    gStats.channel = gChannel;
    portEXIT_CRITICAL(&gMux);
}

void sniffer_step_channel(int direction)
{
    if (sniffer_mode_uses_auto_channel_only(gMode))
        return;

    // Cycle: 0 (Auto) -> 1 -> 2 -> ... -> 13 -> 0 (Auto)
    int cur = gAutoHop ? 0 : (int)gChannel;
    cur += direction;
    if (cur < 0)
        cur = SNIFF_MAX_CHANNEL;
    else if (cur > SNIFF_MAX_CHANNEL)
        cur = 0;
    sniffer_set_channel((uint8_t)cur);
}

uint8_t sniffer_get_channel()
{
    return gChannel;
}

bool sniffer_is_auto_hop()
{
    return gAutoHop;
}

void sniffer_get_snapshot(SnifferSnapshot *out)
{
    if (!out)
        return;
    portENTER_CRITICAL(&gMux);
    *out = gStats;
    portEXIT_CRITICAL(&gMux);
}

bool sniffer_update()
{
    if (!gActive)
        return false;

    const uint32_t now = millis();

    // Auto channel hopping
    if (gAutoHop && (now - gLastHopMs >= HOP_INTERVAL_MS))
    {
        gLastHopMs = now;
        const uint8_t nextCh = (gChannel % SNIFF_MAX_CHANNEL) + 1;
        apply_channel(nextCh);
        portENTER_CRITICAL(&gMux);
        gStats.channel = gChannel;
        portEXIT_CRITICAL(&gMux);
    }

    // Stream raw PCAP packets or ASCII event logs
    drain_raw_pcap();
    drain_event_logs();

    // Throttled buzzer alert for IDS detections
    bool doBeep = false;
    portENTER_CRITICAL(&gMux);
    if (gPendingAlertBeep && (now - gLastAlertMs >= ALERT_COOLDOWN_MS))
    {
        gPendingAlertBeep = false;
        gLastAlertMs = now;
        doBeep = true;
    }
    portEXIT_CRITICAL(&gMux);
    if (doBeep && gMode != SNIFF_RAW_CAPTURE)
    {
        beep(gMode == SNIFF_DETECT_PWNAGOTCHI ? 1900 : 1500, 45);
    }

    // Compute PPS & update history graph
    if (now - gLastStatsMs >= STATS_INTERVAL_MS)
    {
        const uint32_t dt = now - gLastStatsMs;
        gLastStatsMs = now;
        portENTER_CRITICAL(&gMux);
        const uint32_t delta = gStats.totalPackets - gWindowStartPackets;
        gWindowStartPackets = gStats.totalPackets;
        const uint32_t pps = dt > 0 ? (delta * 1000u) / dt : 0;
        gStats.pps = pps;
        if (pps > gStats.peakPps)
            gStats.peakPps = pps;
        for (int i = 0; i < SNIFF_HISTORY_LEN - 1; ++i)
            gStats.ppsHistory[i] = gStats.ppsHistory[i + 1];
        gStats.ppsHistory[SNIFF_HISTORY_LEN - 1] = (uint16_t)(pps > 65535u ? 65535u : pps);
        portEXIT_CRITICAL(&gMux);
    }

    if (now - gLastUiMs >= UI_REFRESH_MS)
    {
        gLastUiMs = now;
        return true;
    }
    return false;
}
