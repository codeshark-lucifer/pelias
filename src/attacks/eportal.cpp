#include "attacks/eportal.h"

#include "utils/display.h"
#include <WiFi.h>
#include <WebServer.h>
#include <DNSServer.h>
#include <string.h>

namespace
{
    constexpr uint8_t DNS_PORT = 53;
    constexpr const char *DEFAULT_SSID = "PELIAS-PORTAL";

    WebServer webServer(80);
    DNSServer dnsServer;
    char portalSsid[33] = {};
    bool initialized = false;
    bool running = false;
    bool routesRegistered = false;
    wifi_mode_t previousWifiMode = WIFI_MODE_NULL;

    void handle_portal_page()
    {
        static const char page[] PROGMEM =
            "<!doctype html><html><head>"
            "<meta name='viewport' content='width=device-width,initial-scale=1'>"
            "<title>Pelias Portal Demo</title>"
            "<style>body{font:16px sans-serif;max-width:38rem;margin:3rem auto;"
            "padding:0 1rem;background:#101820;color:#f2f5f7}"
            "main{padding:1.25rem;border:1px solid #52616b;border-radius:8px}"
            "</style></head><body><main><h1>Pelias Portal Demo</h1>"
            "<p>This is a local captive-portal demonstration.</p>"
            "<p>It does not ask for or store account details or passwords.</p>"
            "</main></body></html>";

        webServer.send(200, "text/html; charset=utf-8", page);
    }

    void redirect_to_portal()
    {
        String location = "http://";
        location += WiFi.softAPIP().toString();
        location += "/";
        webServer.sendHeader("Location", location, true);
        webServer.send(302, "text/plain", "Redirecting to the Pelias demo portal");
    }

    void draw_eportal_screen()
    {
        display.clearDisplay();
        display.setTextSize(1);
        display.setTextColor(SH110X_WHITE);

        display.setCursor(3, 3);
        display.print(F("PORTAL"));
        display.setCursor(96, 3);
        display.print(running ? F("RUN") : F("IDLE"));
        display.drawFastHLine(0, 13, SCREEN_WIDTH, SH110X_WHITE);

        display.setCursor(4, 19);
        display.print(F("SSID:"));
        display.print(String(portalSsid).substring(0, 15));

        display.setCursor(4, 31);
        display.print(F("IP:"));
        if (running)
            display.print(WiFi.softAPIP());
        else
            display.print(F("--"));

        display.setCursor(4, 43);
        display.print(F("No login data stored"));

        display.drawFastHLine(0, 54, SCREEN_WIDTH, SH110X_WHITE);
        display.setCursor(4, 57);
        display.print(F("OK start/stop  BACK"));
        display.display();
    }
}

void init_eportal()
{
    if (!initialized)
    {
        strncpy(portalSsid, DEFAULT_SSID, sizeof(portalSsid) - 1);
        initialized = true;
    }

    if (!routesRegistered)
    {
        webServer.on("/", HTTP_GET, handle_portal_page);
        webServer.onNotFound(redirect_to_portal);
        routesRegistered = true;
    }

    draw_eportal_screen();
}

void start_eportal()
{
    if (running)
        return;

    init_eportal();
    previousWifiMode = WiFi.getMode();
    if (!WiFi.mode(WIFI_AP))
    {
        Serial.println(F("[PORTAL] failed to enable access-point mode"));
        if (previousWifiMode != WIFI_MODE_NULL)
            WiFi.mode(previousWifiMode);
        draw_eportal_screen();
        return;
    }

    if (!WiFi.softAP(portalSsid))
    {
        Serial.println(F("[PORTAL] failed to start demo access point"));
        if (previousWifiMode != WIFI_MODE_NULL)
            WiFi.mode(previousWifiMode);
        draw_eportal_screen();
        return;
    }

    dnsServer.start(DNS_PORT, "*", WiFi.softAPIP());
    webServer.begin();
    running = true;

    Serial.printf("[PORTAL] demo AP '%s' at http://%s\n",
                  portalSsid, WiFi.softAPIP().toString().c_str());
    draw_eportal_screen();
}

void stop_eportal()
{
    if (!running)
        return;

    dnsServer.stop();
    webServer.stop();
    WiFi.softAPdisconnect(true);
    WiFi.mode(previousWifiMode);
    running = false;

    Serial.println(F("[PORTAL] demo portal stopped"));
    draw_eportal_screen();
}

void perform_eportal()
{
    if (!running)
        return;

    dnsServer.processNextRequest();
    webServer.handleClient();
}

bool eportal_is_running()
{
    return running;
}

int eportal_get_captured_count()
{
    return 0;
}

void eportal_set_ssid(const char *ssid)
{
    if (running || ssid == nullptr || ssid[0] == '\0')
        return;

    if (strncmp(ssid, "PELIAS-", 7) != 0)
        return;

    strncpy(portalSsid, ssid, sizeof(portalSsid) - 1);
    portalSsid[sizeof(portalSsid) - 1] = '\0';
    initialized = true;
    draw_eportal_screen();
}

bool eportal_get_last_capture(char *user_out, size_t user_len,
                              char *pass_out, size_t pass_len)
{
    if (user_out != nullptr && user_len > 0)
        user_out[0] = '\0';
    if (pass_out != nullptr && pass_len > 0)
        pass_out[0] = '\0';

    return false;
}
