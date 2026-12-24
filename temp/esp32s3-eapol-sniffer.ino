/*
 * ESP32-S3 WiFi EAPOL / 4-Way Handshake Sniffer
 * -----------------------------------------------
 * Passively captures 802.11 frames in promiscuous mode, filters for
 * EAPOL frames (WPA/WPA2 4-way handshake, EtherType 0x888E), and
 * writes them to a PCAP file (with a Radiotap header) on LittleFS.
 * Hosts its own small WiFi access point with a web page so you can
 * start/stop a capture and download the .pcap straight to your laptop.
 *
 * This firmware does NOT transmit deauth or any other injected frames.
 * It only listens. Pair it with whatever deauth tool you already have.
 *
 * Use only on networks and devices you own or have explicit permission
 * to test.
 *
 * Board:    ESP32-S3 (DevKitC-1 or similar)
 * Arduino core: esp32 by Espressif (install via Boards Manager)
 * Libraries used: WiFi, WebServer, LittleFS, esp_wifi (all bundled with
 * the esp32 Arduino core, no extra installs needed)
 */

#include <WiFi.h>
#include <WebServer.h>
#include "esp_wifi.h"
#include "FS.h"
#include "LittleFS.h"

// ---------------- Configuration ----------------
#define CAPTURE_CHANNEL_DEFAULT 6        // WiFi channel to lock onto (must match your target AP)
#define PCAP_FILENAME            "/capture.pcap"
#define SAVE_BEACONS             true    // also save beacons from the target channel (gives Wireshark context: SSID, BSSID)
#define AP_SSID                  "esp32s3-sniffer"
#define AP_PASSWORD              "changeme123"   // must be 8+ chars for WPA2; change this
#define LED_PIN                  2       // onboard LED, blinks on each EAPOL frame caught

// ---------------- Globals ----------------
WebServer server(80);
File pcapFile;
volatile uint32_t frameCount = 0;
volatile uint32_t eapolCount = 0;
volatile uint32_t beaconCount = 0;
volatile uint8_t  eapolMsgSeen = 0;   // bitmask of handshake messages 1-4 seen (bit0=msg1 ... bit3=msg4)
volatile bool capturing = false;
int captureChannel = CAPTURE_CHANNEL_DEFAULT;

// Minimal 8-byte Radiotap header: version=0, pad=0, length=8, no present flags.
// This is the smallest valid header Wireshark will accept for LINKTYPE_IEEE802_11_RADIOTAP.
static const uint8_t radiotapHeader[8] = {
  0x00, 0x00,              // version, pad
  0x08, 0x00,               // header length (8), little-endian
  0x00, 0x00, 0x00, 0x00    // present flags (none set)
};

// ---------------- 802.11 frame helpers ----------------
#define FC_TYPE(frame)    (((frame)[0] >> 2) & 0x3)   // 0=mgmt 1=ctrl 2=data
#define FC_SUBTYPE(frame) (((frame)[0] >> 4) & 0xF)

// ---------------- PCAP file helpers ----------------
void writePcapGlobalHeader(File &f) {
  struct __attribute__((packed)) {
    uint32_t magic;
    uint16_t version_major;
    uint16_t version_minor;
    int32_t  thiszone;
    uint32_t sigfigs;
    uint32_t snaplen;
    uint32_t network;
  } hdr;

  hdr.magic         = 0xa1b2c3d4;
  hdr.version_major = 2;
  hdr.version_minor = 4;
  hdr.thiszone      = 0;
  hdr.sigfigs       = 0;
  hdr.snaplen       = 65535;
  hdr.network       = 127; // LINKTYPE_IEEE802_11_RADIOTAP

  f.write((uint8_t *)&hdr, sizeof(hdr));
  f.flush();
}

void writePcapPacket(File &f, const uint8_t *payload, uint16_t len) {
  struct __attribute__((packed)) {
    uint32_t ts_sec;
    uint32_t ts_usec;
    uint32_t incl_len;
    uint32_t orig_len;
  } rec;

  uint64_t us = (uint64_t)micros();
  rec.ts_sec   = (uint32_t)(us / 1000000ULL);
  rec.ts_usec  = (uint32_t)(us % 1000000ULL);
  rec.incl_len = sizeof(radiotapHeader) + len;
  rec.orig_len = rec.incl_len;

  f.write((uint8_t *)&rec, sizeof(rec));
  f.write(radiotapHeader, sizeof(radiotapHeader));
  f.write(payload, len);
  // Flushing every packet is safer against crashes/power loss but slower.
  // Comment this out if you're dropping frames on a busy channel.
  f.flush();
}

// ---------------- Frame classification ----------------
// Returns the EAPOL key-frame message number (1-4) if this is an EAPOL frame, else 0.
int classifyEapol(const uint8_t *frame, uint16_t len) {
  if (FC_TYPE(frame) != 2) return 0; // must be a Data frame

  uint8_t fc1     = frame[1];
  bool toDS       = fc1 & 0x1;
  bool fromDS     = fc1 & 0x2;
  uint8_t subtype = FC_SUBTYPE(frame);
  bool qos        = (subtype == 0x8) || (subtype == 0xC);

  uint16_t hdrLen = 24;                 // base 802.11 header
  if (toDS && fromDS) hdrLen += 6;      // 4-address (WDS) format
  if (qos) hdrLen += 2;                 // QoS control field

  if (len < hdrLen + 8 + 4) return 0;   // not enough room for LLC/SNAP + EAPOL key info

  const uint8_t *llc = frame + hdrLen;
  // LLC/SNAP: AA AA 03 00 00 00 <ethertype 2 bytes>
  if (!(llc[0] == 0xAA && llc[1] == 0xAA && llc[2] == 0x03)) return 0;
  uint16_t ethertype = (llc[6] << 8) | llc[7];
  if (ethertype != 0x888E) return 0; // not EAPOL

  // EAPOL header starts right after the 8-byte LLC/SNAP.
  // EAPOL: version(1) type(1) length(2) ... for key frames, type == 3
  const uint8_t *eapol = llc + 8;
  if ((len - hdrLen - 8) < 1 + 1 + 2 + 1 + 2) return 0; // too short for key descriptor
  uint8_t eapolType = eapol[1];
  if (eapolType != 3) return 0; // not an EAPOL-Key frame

  // Key Info field is 2 bytes, big-endian, right after version/type/length/descriptor_type
  uint16_t keyInfo = (eapol[5] << 8) | eapol[6];
  bool keyAck   = keyInfo & 0x0080;
  bool keyMic   = keyInfo & 0x0100;
  bool secure   = keyInfo & 0x0200;
  bool install  = keyInfo & 0x0040;

  // Standard heuristic used to tell the 4 messages apart:
  if (keyAck && !keyMic)              return 1; // M1: AP -> client, ANonce
  if (!keyAck && keyMic && !secure)   return 2; // M2: client -> AP, SNonce + MIC
  if (keyAck && keyMic && install)    return 3; // M3: AP -> client, GTK + MIC
  if (!keyAck && keyMic && secure)    return 4; // M4: client -> AP, confirm
  return 0;
}

bool isBeacon(const uint8_t *frame) {
  return FC_TYPE(frame) == 0 && FC_SUBTYPE(frame) == 8;
}

// ---------------- Promiscuous callback ----------------
void IRAM_ATTR snifferCallback(void *buf, wifi_promiscuous_pkt_type_t type) {
  if (!capturing) return;

  wifi_promiscuous_pkt_t *pkt = (wifi_promiscuous_pkt_t *)buf;
  uint16_t len = pkt->rx_ctrl.sig_len;
  const uint8_t *frame = pkt->payload;
  if (len < 24) return;

  frameCount++;

  int msg = classifyEapol(frame, len);
  bool save = false;

  if (msg > 0) {
    eapolCount++;
    eapolMsgSeen |= (1 << (msg - 1));
    save = true;
    digitalWrite(LED_PIN, HIGH);
  } else if (SAVE_BEACONS && isBeacon(frame)) {
    beaconCount++;
    save = true;
  }

  if (save && pcapFile) {
    writePcapPacket(pcapFile, frame, len);
  }

  if (msg > 0) digitalWrite(LED_PIN, LOW);
}

// ---------------- Capture control ----------------
void startCapture() {
  if (capturing) return;

  if (LittleFS.exists(PCAP_FILENAME)) LittleFS.remove(PCAP_FILENAME);
  pcapFile = LittleFS.open(PCAP_FILENAME, FILE_WRITE);
  if (!pcapFile) {
    Serial.println("ERROR: failed to open pcap file for writing");
    return;
  }
  writePcapGlobalHeader(pcapFile);

  frameCount = 0;
  eapolCount = 0;
  beaconCount = 0;
  eapolMsgSeen = 0;

  esp_wifi_set_promiscuous(true);
  wifi_promiscuous_filter_t filter = {
    .filter_mask = WIFI_PROMIS_FILTER_MASK_MGMT | WIFI_PROMIS_FILTER_MASK_DATA
  };
  esp_wifi_set_promiscuous_filter(&filter);
  esp_wifi_set_promiscuous_rx_cb(&snifferCallback);
  esp_wifi_set_channel(captureChannel, WIFI_SECOND_CHAN_NONE);

  capturing = true;
  Serial.printf("Capture started on channel %d\n", captureChannel);
}

void stopCapture() {
  if (!capturing) return;
  capturing = false;
  esp_wifi_set_promiscuous(false);
  if (pcapFile) {
    pcapFile.flush();
    pcapFile.close();
  }
  Serial.printf("Capture stopped. Frames seen: %u, EAPOL saved: %u, beacons saved: %u\n",
                frameCount, eapolCount, beaconCount);
}

// ---------------- Web UI ----------------
String handshakeStatusText() {
  String s = "";
  s += (eapolMsgSeen & 0x1) ? "M1 \u2713 " : "M1 \u2717 ";
  s += (eapolMsgSeen & 0x2) ? "M2 \u2713 " : "M2 \u2717 ";
  s += (eapolMsgSeen & 0x4) ? "M3 \u2713 " : "M3 \u2717 ";
  s += (eapolMsgSeen & 0x8) ? "M4 \u2713" : "M4 \u2717";
  return s;
}

void handleRoot() {
  String html = "<!DOCTYPE html><html><head><meta charset='utf-8'>"
    "<meta name='viewport' content='width=device-width,initial-scale=1'>"
    "<title>ESP32-S3 EAPOL Sniffer</title>"
    "<style>body{font-family:sans-serif;max-width:480px;margin:2em auto;padding:0 1em}"
    "button{padding:0.6em 1.2em;margin:0.3em;font-size:1em}"
    "code{background:#eee;padding:0.1em 0.3em}</style></head><body>"
    "<h2>ESP32-S3 EAPOL Sniffer</h2>"
    "<p>Channel: <b>" + String(captureChannel) + "</b> &nbsp; "
    "Status: <b>" + String(capturing ? "capturing" : "stopped") + "</b></p>"
    "<p>Frames seen: " + String(frameCount) + "<br>"
    "EAPOL frames saved: " + String(eapolCount) + "<br>"
    "Beacons saved: " + String(beaconCount) + "<br>"
    "Handshake progress: " + handshakeStatusText() + "</p>"
    "<form action='/start' method='GET' style='display:inline'><button>Start</button></form>"
    "<form action='/stop' method='GET' style='display:inline'><button>Stop</button></form>"
    "<form action='/download' method='GET' style='display:inline'><button>Download PCAP</button></form>"
    "<p>Set channel: <form action='/channel' method='GET'>"
    "<input type='number' name='ch' min='1' max='13' value='" + String(captureChannel) + "'>"
    "<button>Set</button></form></p>"
    "<p style='color:#666;font-size:0.9em'>Download the .pcap and open it in Wireshark "
    "(filter: <code>eapol</code>), or convert for hashcat with "
    "<code>hcxpcapngtool -o out.22000 capture.pcap</code>.</p>"
    "</body></html>";
  server.send(200, "text/html", html);
}

void handleStart() {
  startCapture();
  server.sendHeader("Location", "/");
  server.send(303);
}

void handleStop() {
  stopCapture();
  server.sendHeader("Location", "/");
  server.send(303);
}

void handleChannel() {
  if (server.hasArg("ch")) {
    int ch = server.arg("ch").toInt();
    if (ch >= 1 && ch <= 13) {
      captureChannel = ch;
      if (capturing) esp_wifi_set_channel(captureChannel, WIFI_SECOND_CHAN_NONE);
    }
  }
  server.sendHeader("Location", "/");
  server.send(303);
}

void handleDownload() {
  if (!LittleFS.exists(PCAP_FILENAME)) {
    server.send(404, "text/plain", "No capture file yet.");
    return;
  }
  File f = LittleFS.open(PCAP_FILENAME, FILE_READ);
  server.sendHeader("Content-Disposition", "attachment; filename=capture.pcap");
  server.streamFile(f, "application/octet-stream");
  f.close();
}

// ---------------- Setup / loop ----------------
void setup() {
  Serial.begin(115200);
  delay(500);
  pinMode(LED_PIN, OUTPUT);

  if (!LittleFS.begin(true)) {
    Serial.println("ERROR: LittleFS mount failed");
    return;
  }

  // Run as an access point on the capture channel so you can connect
  // your laptop to pull the pcap, while the radio still promiscuously
  // listens to everything else on that same channel.
  WiFi.mode(WIFI_AP);
  WiFi.softAP(AP_SSID, AP_PASSWORD, captureChannel);

  server.on("/", handleRoot);
  server.on("/start", handleStart);
  server.on("/stop", handleStop);
  server.on("/channel", handleChannel);
  server.on("/download", handleDownload);
  server.begin();

  Serial.println("Ready.");
  Serial.printf("Connect to WiFi \"%s\" (password: %s) then browse to http://%s/\n",
                AP_SSID, AP_PASSWORD, WiFi.softAPIP().toString().c_str());
  Serial.println("Serial commands: s=start  x=stop  i=info  c<n>=set channel (e.g. c11)");
}

void loop() {
  server.handleClient();

  if (Serial.available()) {
    char c = Serial.read();
    if (c == 's') startCapture();
    else if (c == 'x') stopCapture();
    else if (c == 'i') {
      Serial.printf("Frames: %u  EAPOL: %u  Beacons: %u  Capturing: %d  Channel: %d\n",
                    frameCount, eapolCount, beaconCount, capturing, captureChannel);
      Serial.printf("Handshake: %s\n", handshakeStatusText().c_str());
    } else if (c == 'c') {
      String num = Serial.readStringUntil('\n');
      int ch = num.toInt();
      if (ch >= 1 && ch <= 13) {
        captureChannel = ch;
        if (capturing) esp_wifi_set_channel(captureChannel, WIFI_SECOND_CHAN_NONE);
        Serial.printf("Channel set to %d\n", captureChannel);
      }
    }
  }
}