// SureFlap Local Hub for ESP32-C5 (ESP-IDF v5.5+)
//
// Universal, NVS-configurable IEEE 802.15.4 / MiWi coordinator for SureFlap Microchip
// Pet Door / Cat Flap Connect on Channel 15 (PAN 0x3421).
//
// First boot (empty NVS, no compiled secrets.h):
//   Starts open Wi-Fi AP "SureFlap-Hub-Setup" -> http://192.168.4.1/ to configure
//   Wi-Fi SSID/password, bridge server IP, and country code (persisted in NVS across OTAs).
//
// Runtime UDP control (port 17755):
//   setlock <0..4|unlocked|keepin|keepout|locked|curfew> [op_hex] [retries]
//   writereg <reg_dec> <val_hex_or_dec> [op_hex] [retries]
//   txraw <hex_payload> [retries]
//   setkey <hdr4> <k4..k11_16> <chk12_2>
//   getkey | cancel | sink <ipv4> | wifi <ssid> <pass> | factoryreset
//   lock <ch> | hop [dwell_ms] | kb <i> <v> | ota http://<sink_ip>:<port>/path
//   link uart|wifi   (persisted; reboots)
//
// Wired link (always on): UART0 = the DevKitC "UART" USB port (GPIO16 TX, GPIO17 RX,
// 460800 8N1). Out: "S <status line>" and "Z <frame hex>"; in: the commands above, one
// per line. Status lines and commands also work on the native USB console. With
// "link uart" Wi-Fi is never started, so the shared 2.4 GHz radio listens to the flap
// full-time (Wi-Fi coexistence forced timed RX windows that missed most check-ins).

#include <string.h>
#include <stdlib.h>
#include <stdio.h>
#include <ctype.h>
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "freertos/queue.h"
#include "esp_log.h"
#include "esp_wifi.h"
#include "esp_event.h"
#include "esp_netif.h"
#include "esp_mac.h"
#include "nvs_flash.h"
#include "nvs.h"
#include "esp_ieee802154.h"
#include "esp_coexist.h"
#include "esp_system.h"
#include "esp_timer.h"
#include "esp_task_wdt.h"
#include "esp_ota_ops.h"
#include "esp_app_desc.h"
#include "lwip/sockets.h"
#include "led_strip.h"
#include "esp_rom_sys.h"
#include "freertos/semphr.h"
#include "driver/uart.h"
#include <unistd.h>
#include <fcntl.h>
#if __has_include("hub_cfg.h")
#include "hub_cfg.h"
#include "esp_http_client.h"
#include "esp_crt_bundle.h"
#include "nimble/nimble_port.h"
#include "nimble/nimble_port_freertos.h"
#include "host/ble_hs.h"
#include "host/ble_gap.h"
#include "host/ble_hs_adv.h"
#include "host/ble_hs_mbuf.h"
#include "host/ble_uuid.h"
#include "host/util/util.h"
#include "services/gap/ble_svc_gap.h"
#include "services/gatt/ble_svc_gatt.h"
#include "mbedtls/aes.h"
#include "esp_http_server.h"
#define HA_ENABLED 1
#endif

// ESP32-C6 802.15.4 timing and power (found by sniffing a Cat Flap Connect):
// the flap only listens again a few ms after it transmits. The C6 answers in
// ~0.1 ms, so every reply (beacon, association response, ...) is delayed.
#define HUB_REPLY_DELAY_HALF_MS 8      // 4 ms; runtime knob kb[11]
#define HUB_154_TXPOWER_DBM     20     // C6 default; pairing also works at 0 dBm
// Measured online-beacon check-in period on this Cat Flap Connect is ~5.0587 s
// (10-minute ZEP capture, 21-12-2026); the old 5.56 s prediction missed 2 of 3 windows.
#define BEACON_PERIOD_US        5058700LL

#if __has_include("secrets.h")
#include "secrets.h"
#endif

#ifndef WIFI5_SSID
#define WIFI5_SSID ""
#endif
#ifndef WIFI5_PASS
#define WIFI5_PASS ""
#endif
#ifndef WIFI_SSID
#define WIFI_SSID WIFI5_SSID
#endif
#ifndef WIFI_PASS
#define WIFI_PASS WIFI5_PASS
#endif
#ifndef SINK_IP
#define SINK_IP ""
#endif
#ifndef WIFI_COUNTRY
#define WIFI_COUNTRY "GB"
#endif
#ifndef OTA_PORT
#define OTA_PORT 8000
#endif

#define ZEP_PORT   17754
#define CTRL_PORT  17755
#define STAT_PORT  17756
#define HUB_PAN    0x3421
#define NVS_NS     "sfhub"

static const char *TAG = "sureflap_hub";

typedef struct {
    char wifi5_ssid[33];
    char wifi5_pass[65];
    char wifi2_ssid[33];
    char wifi2_pass[65];
    char sink_ip[20];
    char country[4];
    uint16_t ota_port;
    uint8_t hub_mac[8];
} hub_cfg_t;

static hub_cfg_t g_cfg;

static void cfg_save(void)
{
    nvs_handle_t h;
    if (nvs_open(NVS_NS, NVS_READWRITE, &h) != ESP_OK) return;
    nvs_set_str(h, "w5s", g_cfg.wifi5_ssid);
    nvs_set_str(h, "w5p", g_cfg.wifi5_pass);
    nvs_set_str(h, "w2s", g_cfg.wifi2_ssid);
    nvs_set_str(h, "w2p", g_cfg.wifi2_pass);
    nvs_set_str(h, "sink", g_cfg.sink_ip);
    nvs_set_str(h, "cc", g_cfg.country);
    nvs_set_u16(h, "otap", g_cfg.ota_port);
    nvs_set_blob(h, "mac", g_cfg.hub_mac, 8);
    nvs_commit(h);
    nvs_close(h);
}

static void sanitize_cfg(void);

static void cfg_load(void)
{
    memset(&g_cfg, 0, sizeof g_cfg);
    strncpy(g_cfg.wifi5_ssid, WIFI5_SSID, sizeof(g_cfg.wifi5_ssid) - 1);
    strncpy(g_cfg.wifi5_pass, WIFI5_PASS, sizeof(g_cfg.wifi5_pass) - 1);
    strncpy(g_cfg.wifi2_ssid, WIFI_SSID, sizeof(g_cfg.wifi2_ssid) - 1);
    strncpy(g_cfg.wifi2_pass, WIFI_PASS, sizeof(g_cfg.wifi2_pass) - 1);
    strncpy(g_cfg.sink_ip, SINK_IP, sizeof(g_cfg.sink_ip) - 1);
    strncpy(g_cfg.country, WIFI_COUNTRY, sizeof(g_cfg.country) - 1);
    g_cfg.ota_port = OTA_PORT;

#ifdef HUB_EUI64_INIT
    uint8_t def_mac[8] = HUB_EUI64_INIT;
    memcpy(g_cfg.hub_mac, def_mac, 8);
#else
    uint8_t base_mac[6] = { 0 };
    esp_read_mac(base_mac, ESP_MAC_WIFI_STA);
    g_cfg.hub_mac[0] = 0x80; g_cfg.hub_mac[1] = 0x1f; g_cfg.hub_mac[2] = 0x12;
    g_cfg.hub_mac[3] = 0xff; g_cfg.hub_mac[4] = 0xfe;
    g_cfg.hub_mac[5] = base_mac[3]; g_cfg.hub_mac[6] = base_mac[4]; g_cfg.hub_mac[7] = base_mac[5];
#endif

    nvs_handle_t h;
    if (nvs_open(NVS_NS, NVS_READONLY, &h) == ESP_OK) {
        size_t l;
        l = sizeof g_cfg.wifi5_ssid; nvs_get_str(h, "w5s", g_cfg.wifi5_ssid, &l);
        l = sizeof g_cfg.wifi5_pass; nvs_get_str(h, "w5p", g_cfg.wifi5_pass, &l);
        l = sizeof g_cfg.wifi2_ssid; nvs_get_str(h, "w2s", g_cfg.wifi2_ssid, &l);
        l = sizeof g_cfg.wifi2_pass; nvs_get_str(h, "w2p", g_cfg.wifi2_pass, &l);
        l = sizeof g_cfg.sink_ip;    nvs_get_str(h, "sink", g_cfg.sink_ip, &l);
        l = sizeof g_cfg.country;    nvs_get_str(h, "cc", g_cfg.country, &l);
        uint16_t p = 0; if (nvs_get_u16(h, "otap", &p) == ESP_OK && p > 0) g_cfg.ota_port = p;
        l = 8; nvs_get_blob(h, "mac", g_cfg.hub_mac, &l);
        nvs_close(h);
    }
    sanitize_cfg();
}

static void sanitize_cfg(void)
{
    // Trim leading/trailing whitespace on sink_ip and country
    char *s = g_cfg.sink_ip;
    while (*s == ' ' || *s == '\t') s++;
    if (s != g_cfg.sink_ip) memmove(g_cfg.sink_ip, s, strlen(s) + 1);
    size_t n = strlen(g_cfg.sink_ip);
    while (n > 0 && (g_cfg.sink_ip[n - 1] == ' ' || g_cfg.sink_ip[n - 1] == '\t')) g_cfg.sink_ip[--n] = '\0';

    // Uppercase 2-letter ISO country code; default to GB if invalid
    if (isalpha((unsigned char)g_cfg.country[0]) && isalpha((unsigned char)g_cfg.country[1])) {
        g_cfg.country[0] = (char)toupper((unsigned char)g_cfg.country[0]);
        g_cfg.country[1] = (char)toupper((unsigned char)g_cfg.country[1]);
        g_cfg.country[2] = '\0';
        if (!strcmp(g_cfg.country, "UK")) strcpy(g_cfg.country, "GB");
    } else {
        strcpy(g_cfg.country, "GB");
    }
    if (!g_cfg.wifi2_ssid[0]) {
        strncpy(g_cfg.wifi2_ssid, g_cfg.wifi5_ssid, sizeof(g_cfg.wifi2_ssid) - 1);
        strncpy(g_cfg.wifi2_pass, g_cfg.wifi5_pass, sizeof(g_cfg.wifi2_pass) - 1);
    }
    if (!g_cfg.ota_port) g_cfg.ota_port = 8000;
}

static bool cfg_is_ready(void)
{
    struct in_addr tmp;
    return g_cfg.wifi5_ssid[0] != '\0' && inet_pton(AF_INET, g_cfg.sink_ip, &tmp) == 1;
}

static void url_decode(const char *src, char *dst, size_t max_len)
{
    size_t i = 0;
    while (*src && i + 1 < max_len) {
        if (*src == '+') { dst[i++] = ' '; src++; }
        else if (*src == '%' && isxdigit((unsigned char)src[1]) && isxdigit((unsigned char)src[2])) {
            int hi = isdigit((unsigned char)src[1]) ? src[1] - '0' : tolower((unsigned char)src[1]) - 'a' + 10;
            int lo = isdigit((unsigned char)src[2]) ? src[2] - '0' : tolower((unsigned char)src[2]) - 'a' + 10;
            dst[i++] = (char)((hi << 4) | lo);
            src += 3;
        } else { dst[i++] = *src++; }
    }
    dst[i] = '\0';
}

static bool form_get(const char *body, const char *key, char *out, size_t max_len)
{
    size_t klen = strlen(key);
    const char *p = body;
    while (p && *p) {
        if (!strncmp(p, key, klen) && p[klen] == '=') {
            const char *v = p + klen + 1;
            const char *amp = strchr(v, '&');
            size_t vlen = amp ? (size_t)(amp - v) : strlen(v);
            char tmp[192];
            if (vlen >= sizeof tmp) vlen = sizeof(tmp) - 1;
            memcpy(tmp, v, vlen); tmp[vlen] = '\0';
            url_decode(tmp, out, max_len);
            return true;
        }
        p = strchr(p, '&');
        if (p) p++;
    }
    return false;
}

// ---------------------------------------------------------------------------
// Status LED: the ESP32-C6-DevKitC-1 RGB LED (WS2812) on GPIO8.
//   boot:         3 white flashes (firmware flashed and running)
//   setup portal: blue, 1 s on / 1 s off
//   no Wi-Fi:     orange, fast blink
//   Wi-Fi up:     short green blink every 3 s
//   flap frame:   short cyan flash for each received 802.15.4 frame
// ---------------------------------------------------------------------------
#define STATUS_LED_GPIO 8
static led_strip_handle_t status_led;
static volatile bool led_portal, led_wifi, led_rx;

static void led_set(uint8_t r, uint8_t g, uint8_t b)
{
    if (!status_led) return;
    if (r | g | b) {
        led_strip_set_pixel(status_led, 0, r, g, b);
        led_strip_refresh(status_led);
    } else {
        led_strip_clear(status_led);
    }
}

static void led_task(void *a)
{
    for (int i = 0; i < 3; i++) {
        led_set(30, 30, 30); vTaskDelay(pdMS_TO_TICKS(150));
        led_set(0, 0, 0);    vTaskDelay(pdMS_TO_TICKS(150));
    }
    int t = 0;  // 50 ms ticks
    for (;;) {
        if (led_rx) {
            led_rx = false;
            led_set(0, 30, 30); vTaskDelay(pdMS_TO_TICKS(60));
            led_set(0, 0, 0);   vTaskDelay(pdMS_TO_TICKS(60));
        }
        if (led_portal)    led_set(0, 0, (t % 40) < 20 ? 30 : 0);
        else if (!led_wifi) led_set((t % 6) < 3 ? 40 : 0, (t % 6) < 3 ? 15 : 0, 0);
        else               led_set(0, (t % 60) < 2 ? 25 : 0, 0);
        t++;
        vTaskDelay(pdMS_TO_TICKS(50));
    }
}

static void status_led_start(void)
{
    led_strip_config_t sc = {
        .strip_gpio_num = STATUS_LED_GPIO,
        .max_leds = 1,
    };
    led_strip_rmt_config_t rc = {
        .resolution_hz = 10 * 1000 * 1000,
        .flags.with_dma = false,
    };
    if (led_strip_new_rmt_device(&sc, &rc, &status_led) != ESP_OK) {
        ESP_LOGW(TAG, "status LED init failed; continuing without it");
        status_led = NULL;
        return;
    }
    led_strip_clear(status_led);
    xTaskCreate(led_task, "led", 2560, NULL, 2, NULL);
}

static void run_setup_portal(int timeout_sec)
{
    led_portal = true;
    ESP_LOGW(TAG,"Starting SoftAP 'SureFlap-Hub-Setup' on http://192.168.4.1/ (timeout=%ds)", timeout_sec);
    ESP_ERROR_CHECK(esp_netif_init());
    ESP_ERROR_CHECK(esp_event_loop_create_default());
    esp_netif_create_default_wifi_ap();
    wifi_init_config_t wcfg = WIFI_INIT_CONFIG_DEFAULT();
    ESP_ERROR_CHECK(esp_wifi_init(&wcfg));
    wifi_config_t ap = { 0 };
    strcpy((char *)ap.ap.ssid, "SureFlap-Hub-Setup");
    ap.ap.ssid_len = strlen("SureFlap-Hub-Setup");
    ap.ap.channel = 6;
    ap.ap.max_connection = 4;
    ap.ap.authmode = WIFI_AUTH_OPEN;
    ESP_ERROR_CHECK(esp_wifi_set_mode(WIFI_MODE_AP));
    ESP_ERROR_CHECK(esp_wifi_set_config(WIFI_IF_AP, &ap));
    ESP_ERROR_CHECK(esp_wifi_start());

    int srv = socket(AF_INET, SOCK_STREAM, 0);
    int opt = 1;
    setsockopt(srv, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof opt);
    struct timeval stv = { .tv_sec = 5 };
    setsockopt(srv, SOL_SOCKET, SO_RCVTIMEO, &stv, sizeof stv);
    struct sockaddr_in a = { .sin_family = AF_INET, .sin_port = htons(80), .sin_addr.s_addr = htonl(INADDR_ANY) };
    bind(srv, (struct sockaddr *)&a, sizeof a);
    listen(srv, 4);

    static const char *HTML_PAGE =
        "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nConnection: close\r\n\r\n"
        "<!doctype html><html><head><meta name=viewport content='width=device-width,initial-scale=1'>"
        "<title>SureFlap ESP32-C5 Setup</title><style>"
        "body{font-family:system-ui,sans-serif;background:#0d1117;color:#e6edf3;max-width:420px;margin:24px auto;padding:16px}"
        "input,button{width:100%;box-sizing:border-box;padding:10px;margin:6px 0 14px;border-radius:8px;border:1px solid #30363d;background:#161b22;color:#e6edf3;font-size:15px}"
        "button{background:#238636;border:none;font-weight:600;cursor:pointer}"
        "label{font-size:13px;color:#9198a1}h2{margin-top:0}"
        "</style></head><body><h2>SureFlap ESP32-C5 Hub Setup</h2>"
        "<form method=POST action=/save>"
        "<label>Primary Wi-Fi SSID (5 GHz recommended)</label><input name=w5s required>"
        "<label>Primary Wi-Fi Password</label><input name=w5p type=password>"
        "<label>2.4 GHz Fallback SSID (optional)</label><input name=w2s>"
        "<label>2.4 GHz Fallback Password (optional)</label><input name=w2p type=password>"
        "<label>Bridge / Docker Server IPv4 (e.g. 192.168.1.50)</label><input name=sink required>"
        "<label>Wi-Fi Country Code (2-letter ISO, e.g. GB, US, DE)</label><input name=cc value=GB maxlength=2>"
        "<button type=submit>Save &amp; Reboot</button></form></body></html>";

    static char req[2560];
    int64_t deadline = timeout_sec > 0 ? esp_timer_get_time() + (int64_t)timeout_sec * 1000000LL : 0;
    for (;;) {
        if (deadline > 0 && esp_timer_get_time() >= deadline) {
            ESP_LOGW(TAG, "Setup portal fallback timeout reached — rebooting to retry Wi-Fi");
            esp_restart();
        }
        int c = accept(srv, NULL, NULL);
        if (c < 0) continue;
        struct timeval tv = { .tv_sec = 3 };
        setsockopt(c, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);

        // Read full HTTP headers + POST body across multiple TCP segments
        int total_n = 0;
        char *body = NULL;
        int content_len = 0;
        while (total_n < (int)sizeof(req) - 1) {
            int n = recv(c, req + total_n, sizeof(req) - 1 - total_n, 0);
            if (n <= 0) break;
            total_n += n;
            req[total_n] = '\0';
            if (!body) {
                body = strstr(req, "\r\n\r\n");
                if (body) {
                    body += 4;
                    const char *cl = req;
                    while (cl < body) {
                        if (!strncasecmp(cl, "Content-Length:", 15)) {
                            content_len = atoi(cl + 15);
                            break;
                        }
                        cl = strchr(cl, '\n');
                        if (!cl) break;
                        cl++;
                    }
                }
            }
            if (body && (total_n - (int)(body - req)) >= content_len) break;
        }

        if (total_n > 0) {
            if (!strncmp(req, "POST /save", 10) && body) {
                form_get(body, "w5s", g_cfg.wifi5_ssid, sizeof g_cfg.wifi5_ssid);
                form_get(body, "w5p", g_cfg.wifi5_pass, sizeof g_cfg.wifi5_pass);
                form_get(body, "w2s", g_cfg.wifi2_ssid, sizeof g_cfg.wifi2_ssid);
                form_get(body, "w2p", g_cfg.wifi2_pass, sizeof g_cfg.wifi2_pass);
                form_get(body, "sink", g_cfg.sink_ip, sizeof g_cfg.sink_ip);
                form_get(body, "cc", g_cfg.country, sizeof g_cfg.country);
                sanitize_cfg();
                if (cfg_is_ready()) {
                    cfg_save();
                    const char *ok = "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nConnection: close\r\n\r\n"
                                     "<html><body style='font-family:sans-serif;background:#0d1117;color:#e6edf3;padding:24px'>"
                                     "<h2>Saved!</h2><p>Rebooting into SureFlap Hub mode...</p></body></html>";
                    send(c, ok, strlen(ok), 0);
                    close(c);
                    vTaskDelay(pdMS_TO_TICKS(1000));
                    esp_restart();
                } else {
                    const char *err = "HTTP/1.1 400 Bad Request\r\nContent-Type: text/html\r\nConnection: close\r\n\r\n"
                                      "<html><body style='font-family:sans-serif;background:#0d1117;color:#e6edf3;padding:24px'>"
                                      "<h2>Invalid Settings</h2><p>Please enter a Wi-Fi SSID and a valid IPv4 address (e.g. 192.168.1.50).</p>"
                                      "<p><a href='/' style='color:#58a6ff'>Go back</a></p></body></html>";
                    send(c, err, strlen(err), 0);
                    close(c);
                    continue;
                }
            }
            send(c, HTML_PAGE, strlen(HTML_PAGE), 0);
        }
        close(c);
    }
}

typedef struct {
    uint8_t len;
    uint8_t ch;
    int8_t rssi;
    uint64_t ts;
    uint8_t d[127];
} rxf_t;

static QueueHandle_t q;
static volatile uint32_t dropped, total;
static volatile uint32_t per_ch[27];
static volatile bool hopping = false;
static volatile uint32_t dwell_ms = 4000;
static volatile uint8_t cur_ch = 15;
static volatile bool wifi_up = false;
static int fails;
static RTC_NOINIT_ATTR volatile uint8_t fail5, fail5_magic;
static bool use5g = false;
static RTC_NOINIT_ATTR volatile uint8_t crumb[4];
static uint8_t prev_crumb[4];
static RTC_NOINIT_ATTR volatile uint8_t disc_last, disc_cnt;
static uint8_t prev_disc[2];
static uint32_t zseq;

static uint8_t hub_mac[8] = { 0x80, 0x1f, 0x12, 0xff, 0xfe, 0x00, 0x01, 0x02 };
static volatile bool r154_started, radio_paused;
static volatile bool ha_bursting;  // Wi-Fi intentionally held down for full 802.15.4 RX (HA push burst)
static void hub_log_str(const char *ev, const char *t);

// Runtime tuning knobs kb[0..11]:
//   0: beacon reply (0=auto, 1=0x0a, 2=0x09)
//   1: data reply (0=0x02, 1=0x09, 2=auto)
//   2: echo dev_ctr
//   3: request MAC ACK on data-reply
//   4: start-reply type (0=0x14, 1=0x02)
//   5: mute TX (1=listen-only)
//   6: rx window mode (0=always-on, 1=sleep, 2=timed 5.56 s sync window)
//   7: wifi power-save override
//   8: reserved
//   9: when to send a queued command: 0 after the flap's 0x0a, 1 instead of 0x09, 2 right after 0x09
//  10: disable MAC ACK request on outbound command TX
//  11: delay before every 802.15.4 reply, in 0.5 ms units (ESP32-C6: 8 = 4 ms)
// ESP32-C6: kb[6] = 2 (timed RX windows around the flap's check-ins). With
// always-on RX (0) Wi-Fi barely receives: most bridge commands were lost.
// kb[7] = 2: no Wi-Fi power save; more bridge commands arrive (14/20 vs 10/20).
static volatile int kb[12] = { 0, 0, 0, 0, 0, 0, 2, 2, 0, 0, 0, HUB_REPLY_DELAY_HALF_MS };
#ifdef HA_ENABLED
static volatile bool lux_scan_pause = true;
static volatile bool lux_scan_active;
static volatile bool lux_synced;
static volatile bool lux_ctrl_active;
static uint8_t lux_own_addr_type;
#endif
static volatile bool dev_online;
static volatile int radio_cmd; // 1 = sleep, 2 = wake
static volatile int64_t last_beacon_us;
static volatile int64_t hold_awake_until_us;
static volatile int wake_err, sleep_err, wakes, kbps_applied = -1;

static volatile uint32_t tx_ok, tx_acked, tx_fail, tx_err;
static volatile bool tx_busy;
static volatile int8_t last_rssi;
static uint8_t hub_seq, hub_txseq, dev_ctr;
static int stat_sock = -1;
static struct sockaddr_in stat_to;

// Per-session XOR keystream for SureFlap Pet Door Connect register frames.
// Auto-learned from the first 24B movement frame and 12B register frame after pairing,
// or pushed explicitly via UDP "setkey <hdr4> <k4..k11_16> <chk12_2>".
static portMUX_TYPE cmd_mux = portMUX_INITIALIZER_UNLOCKED;
static uint8_t sess_hdr[2] = { 0x00, 0x00 };
static uint8_t sess_k[12]  = { 0 };
static uint8_t sess_chk12  = 0x00;
static bool sess_valid = false;

// Outbound command queue (delivered on the flap's next 0x08 check-in after 0x09 stay-awake)
static uint8_t cmd_buf[64];
static int cmd_len = 0;
static int cmd_retries = 0;
static bool cmd_auto_seq = false;
static bool cmd_waiting_ack = false;
static bool cmd_armed = false;   // 0x09 sent; send the command when the flap answers 0x0a

static void log_scan(void)
{
    uint16_t n = 0;
    esp_wifi_scan_get_ap_num(&n);
    if (n > 20) n = 20;
    static wifi_ap_record_t r[20];
    esp_wifi_scan_get_ap_records(&n, r);
    ESP_LOGW(TAG, "scan: %d APs", n);
    for (int i = 0; i < n; i++) {
        ESP_LOGW(TAG, "  ap '%s' ch=%d rssi=%d auth=%d", r[i].ssid, r[i].primary, r[i].rssi, r[i].authmode);
    }
}

void IRAM_ATTR esp_ieee802154_receive_done(uint8_t *frame, esp_ieee802154_frame_info_t *info)
{
    rxf_t f;
    f.len = frame[0] > 127 ? 127 : frame[0];
    f.ch = info->channel;
    f.rssi = info->rssi;
    f.ts = info->timestamp;
    memcpy(f.d, frame + 1, f.len);
    esp_ieee802154_receive_handle_done(frame);
    BaseType_t hp = pdFALSE;
    if (xQueueSendFromISR(q, &f, &hp) != pdTRUE) dropped++;
    total++;
    if (f.ch < 27) per_ch[f.ch]++;
    if (hp) portYIELD_FROM_ISR();
}

void IRAM_ATTR esp_ieee802154_transmit_done(const uint8_t *frame, const uint8_t *ack, esp_ieee802154_frame_info_t *ack_info)
{
    tx_ok++;
    tx_busy = false;
    if (ack) {
        tx_acked++;
        esp_ieee802154_receive_handle_done((uint8_t *)ack);
    }
}

void IRAM_ATTR esp_ieee802154_transmit_failed(const uint8_t *frame, esp_ieee802154_tx_error_t error)
{
    tx_fail++;
    tx_busy = false;
    tx_err = error;
}

static void set_ch(uint8_t ch)
{
    cur_ch = ch;
    esp_ieee802154_set_channel(ch);
    esp_ieee802154_receive();
}

static void hop_task(void *a)
{
    uint8_t ch = cur_ch;
    set_ch(ch);
    for (;;) {
        vTaskDelay(pdMS_TO_TICKS(hopping ? dwell_ms : 500));
        if (hopping) {
            ch = (cur_ch >= 26) ? 11 : cur_ch + 1;
            set_ch(ch);
        }
    }
}

static void radio_task(void *a)
{
    int64_t next_on = 0, off_at = 0, seen = 0, lastlog = 0;
    bool awake = true, synced = false, hit = false;
    int misses = 0;
    for (;;) {
        vTaskDelay(pdMS_TO_TICKS(100));
        int c = radio_cmd;
        radio_cmd = 0;
        if (kb[7] != kbps_applied) {
            kbps_applied = kb[7];
            // kb[7]: 0 = default, 1 = modem sleep, 2 = no power save (Wi-Fi always listening)
            esp_wifi_set_ps(kb[7] == 2 ? WIFI_PS_NONE : kb[7] ? WIFI_PS_MIN_MODEM
                                       : (use5g ? WIFI_PS_NONE : WIFI_PS_MIN_MODEM));
        }
        if (!r154_started) continue;
#ifdef HA_ENABLED
        // While Wi-Fi is not connected, give it the shared antenna so its scan can see the
        // access point (otherwise: "reason 201 / scan: 0 APs" for minutes after every boot).
        // The flap radio resumes in the timed windows below as soon as we have an IP.
        if (!wifi_up) {
            if (!radio_paused) { esp_ieee802154_sleep(); radio_paused = true; }
            awake = false;
            continue;
        }
#endif
        if (kb[6] == 1) {
            if (!radio_paused) { esp_ieee802154_sleep(); radio_paused = true; }
            continue;
        }
        if (kb[6] == 2) {
            int64_t now = esp_timer_get_time();
            if (last_beacon_us != seen) {
                seen = last_beacon_us;
                synced = true;
                hit = true;
                misses = 0;
                next_on = seen + BEACON_PERIOD_US - 250000;
                off_at = seen + 700000;
            }
            if (hold_awake_until_us > off_at) off_at = hold_awake_until_us;
#ifdef HA_ENABLED
            // Stop scanning well before the next 802.15.4 listen window (task ticks at 100 ms;
            // the BLE scan controller task polls every 20 ms).
            if (!awake && now >= next_on - 150000) lux_scan_pause = true;
#endif
            if (awake && now > off_at) {
                if (esp_ieee802154_sleep() != ESP_OK) sleep_err++;
                awake = false;
                radio_paused = true;
#ifdef HA_ENABLED
                lux_scan_pause = false;   // 802.15.4 asleep: let the BLE observer scan
#endif
                if (!hit && ++misses >= 2) synced = false;
                hit = false;
                if (synced) {
                    while (next_on <= now) next_on += BEACON_PERIOD_US;
                } else {
                    next_on = now + 600000;
                }
            } else if (!awake && now >= next_on) {
                esp_ieee802154_set_channel(cur_ch);
                if (esp_ieee802154_receive() != ESP_OK) wake_err++;
#ifdef HA_ENABLED
                lux_scan_pause = true;    // keep BLE quiet during the 802.15.4 window
#endif
                wakes++;
                awake = true;
                radio_paused = false;
                hit = false;
                off_at = now + (synced ? 700000 : 1500000);
            }
            if (now - lastlog > 15000000) {
                lastlog = now;
                char t[80];
                snprintf(t, sizeof t, "wakes=%d wake_err=%d sleep_err=%d synced=%d awake=%d",
                         wakes, wake_err, sleep_err, synced, awake);
                hub_log_str("rx2 ", t);
            }
            continue;
        }
        if (c == 1 && !radio_paused) { esp_ieee802154_sleep(); radio_paused = true; }
        else if (c == 2 && radio_paused) { esp_ieee802154_receive(); radio_paused = false; }
    }
}

static void start_154(void)
{
    if (r154_started) return;
    r154_started = true;
    ESP_ERROR_CHECK(esp_ieee802154_enable());
    ESP_ERROR_CHECK(esp_ieee802154_set_promiscuous(false));
    ESP_ERROR_CHECK(esp_ieee802154_set_panid(HUB_PAN));
    ESP_ERROR_CHECK(esp_ieee802154_set_extended_address(hub_mac));
    ESP_ERROR_CHECK(esp_ieee802154_set_coordinator(true));
    ESP_ERROR_CHECK(esp_ieee802154_set_short_address(0xfffe));
    ESP_ERROR_CHECK(esp_ieee802154_set_rx_when_idle(true));
    esp_ieee802154_set_txpower(HUB_154_TXPOWER_DBM);
    xTaskCreate(hop_task, "hop", 4096, NULL, 5, NULL);
    if (!use5g && kb[7] != 2) esp_wifi_set_ps(WIFI_PS_MIN_MODEM);
    esp_coex_preference_set(ESP_COEX_PREFER_BALANCE);
    ESP_LOGW(TAG, "802.15.4 started on ch %u PAN 0x%04x", cur_ch, HUB_PAN);
}

static void wifi_ev(void *a, esp_event_base_t b, int32_t id, void *d)
{
    if (b == WIFI_EVENT && id == WIFI_EVENT_STA_START) {
        esp_wifi_set_band_mode(use5g ? WIFI_BAND_MODE_5G_ONLY : WIFI_BAND_MODE_2G_ONLY);
        esp_wifi_connect();
    } else if (b == WIFI_EVENT && id == WIFI_EVENT_STA_DISCONNECTED) {
        wifi_event_sta_disconnected_t *e = d;
        wifi_up = false;
        led_wifi = false;
        if (ha_bursting) { disc_last = e->reason; return; }  // intentional Wi-Fi stop during a burst
        if (r154_started && !use5g) radio_cmd = 1;
        disc_last = e->reason;
        if (disc_cnt < 255) disc_cnt++;
        ESP_LOGW(TAG, "wifi down reason=%d fails=%d", e->reason, fails);
        ++fails;
        if (fails % 3 == 1) esp_wifi_scan_start(NULL, false);
        else esp_wifi_connect();
    } else if (b == WIFI_EVENT && id == WIFI_EVENT_SCAN_DONE) {
        log_scan();
        esp_wifi_connect();
    } else if (b == IP_EVENT && id == IP_EVENT_STA_GOT_IP) {
        wifi_up = true;
        led_wifi = true;
        ip_event_got_ip_t *e = d;
        ESP_LOGW(TAG, "got ip " IPSTR, IP2STR(&e->ip_info.ip));
        // A Wi-Fi drop puts 802.15.4 to sleep (radio_cmd = 1); wake it again,
        // otherwise it stays asleep when the timed RX window mode is off.
        if (r154_started && radio_paused) radio_cmd = 2;
    }
}

static void wifi_start(void)
{
    ESP_ERROR_CHECK(esp_netif_init());
    ESP_ERROR_CHECK(esp_event_loop_create_default());
    esp_netif_create_default_wifi_sta();
    wifi_init_config_t cfg = WIFI_INIT_CONFIG_DEFAULT();
    ESP_ERROR_CHECK(esp_wifi_init(&cfg));
    if (esp_wifi_set_country_code(g_cfg.country, true) != ESP_OK) {
        ESP_LOGW(TAG, "Invalid Wi-Fi country '%s', falling back to GB", g_cfg.country);
        esp_wifi_set_country_code("GB", true);
    }
    ESP_ERROR_CHECK(esp_event_handler_register(WIFI_EVENT, ESP_EVENT_ANY_ID, wifi_ev, NULL));
    ESP_ERROR_CHECK(esp_event_handler_register(IP_EVENT, IP_EVENT_STA_GOT_IP, wifi_ev, NULL));
    wifi_config_t wc = { 0 };
    strncpy((char *)wc.sta.ssid, use5g ? g_cfg.wifi5_ssid : g_cfg.wifi2_ssid, sizeof(wc.sta.ssid) - 1);
    strncpy((char *)wc.sta.password, use5g ? g_cfg.wifi5_pass : g_cfg.wifi2_pass, sizeof(wc.sta.password) - 1);
    wc.sta.threshold.authmode = wc.sta.password[0] ? WIFI_AUTH_WPA2_PSK : WIFI_AUTH_OPEN;
    wc.sta.scan_method = WIFI_ALL_CHANNEL_SCAN;
    wc.sta.sort_method = WIFI_CONNECT_AP_BY_SIGNAL;
    wc.sta.sae_pwe_h2e = WPA3_SAE_PWE_BOTH;
    wc.sta.pmf_cfg.capable = true;
    wc.sta.pmf_cfg.required = false;
    ESP_ERROR_CHECK(esp_wifi_set_mode(WIFI_MODE_STA));
    ESP_ERROR_CHECK(esp_wifi_set_config(WIFI_IF_STA, &wc));
    ESP_ERROR_CHECK(esp_wifi_set_ps(WIFI_PS_NONE));
    ESP_ERROR_CHECK(esp_wifi_start());
}

// ---- Wired link ------------------------------------------------------------
#define LINK_UART      UART_NUM_0
#define LINK_UART_TX   16
#define LINK_UART_RX   17
#define LINK_BAUD      460800
static bool link_uart;      // NVS "link" = 1: Wi-Fi off, wired link only
static bool link_uart_ok;   // UART0 driver installed

// One line out on the wired link, and (usb) mirrored on the native USB console.
static void link_out(const char *pre, const char *s, int n, bool usb)
{
    char o[340];
    int k = snprintf(o, sizeof o, "%s%.*s\n", pre, n, s);
    if (k >= (int)sizeof o) { k = (int)sizeof o - 1; o[k - 1] = '\n'; }
    if (link_uart_ok) uart_write_bytes(LINK_UART, o, k);
    if (usb) { fwrite(o, 1, k, stdout); fflush(stdout); }
}

static void hub_log(const char *ev, const uint8_t *p, int n)
{
    char b[300];
    int k = snprintf(b, sizeof b, "HUB rssi=%d tx[ok=%u acked=%u fail=%u err=%u] %s",
                     last_rssi, (unsigned)tx_ok, (unsigned)tx_acked, (unsigned)tx_fail, (unsigned)tx_err, ev);
    if (k > (int)sizeof b - 1) k = (int)sizeof b - 1;
    for (int i = 0; i < n && k < (int)sizeof b - 3; i++) k += snprintf(b + k, sizeof b - k, "%02x", p[i]);
    link_out("S ", b, k, true);
    if (stat_sock < 0 || !wifi_up) return;
    sendto(stat_sock, b, k, MSG_DONTWAIT, (struct sockaddr *)&stat_to, sizeof(stat_to));
    sendto(stat_sock, b, k, MSG_DONTWAIT, (struct sockaddr *)&stat_to, sizeof(stat_to));
}

static void hub_log_str(const char *ev, const char *t)
{
    char b[180];
    int k = snprintf(b, sizeof b, "HUB %s%s", ev, t);
    if (k > (int)sizeof b - 1) k = (int)sizeof b - 1;
    link_out("S ", b, k, true);
    if (stat_sock < 0 || !wifi_up) return;
    sendto(stat_sock, b, k, MSG_DONTWAIT, (struct sockaddr *)&stat_to, sizeof(stat_to));
}

static void log_key_state(void)
{
    char t[128];
    taskENTER_CRITICAL(&cmd_mux);
    snprintf(t, sizeof t, "hdr=%02x%02x k4..11=%02x%02x%02x%02x%02x%02x%02x%02x chk12=%02x valid=%d pend=%d",
             sess_hdr[0], sess_hdr[1],
             sess_k[4], sess_k[5], sess_k[6], sess_k[7], sess_k[8], sess_k[9], sess_k[10], sess_k[11],
             sess_chk12, sess_valid ? 1 : 0, cmd_retries);
    taskEXIT_CRITICAL(&cmd_mux);
    hub_log_str("key ", t);
}

static void learn_session_from_rx(const uint8_t *p, int n)
{
    if (n < 12 || p[0] != 0x01) return;
    bool changed = false;
    taskENTER_CRITICAL(&cmd_mux);
    if (p[2] != sess_hdr[0] || p[3] != sess_hdr[1]) {
        sess_hdr[0] = p[2];
        sess_hdr[1] = p[3];
        sess_k[4] = p[4] ^ (uint8_t)(n - 2);
        sess_k[5] = p[5] ^ 0x84;
        sess_k[8] = p[8];
        sess_valid = false;
        changed = true;
    }
    if (n == 24) {
        // 24B Pet Door movement frame is always reg 1024 (0x0400), rlen = 13
        uint8_t k6 = p[6] ^ 0x04, k7 = p[7] ^ 0x00, k9 = p[9] ^ 13;
        if (sess_k[6] != k6 || sess_k[7] != k7 || sess_k[9] != k9) {
            sess_k[6] = k6; sess_k[7] = k7; sess_k[9] = k9;
            changed = true;
        }
    } else if (n == 12) {
        uint8_t x = 0;
        for (int i = 4; i < 12; i++) x ^= p[i];
        if (sess_chk12 != x) { sess_chk12 = x; changed = true; }
    }
    taskEXIT_CRITICAL(&cmd_mux);
    if (changed) log_key_state();
}

static int queue_writereg1(uint16_t reg, uint8_t val, uint8_t op, int retries)
{
    uint8_t pkt[12];
    taskENTER_CRITICAL(&cmd_mux);
    if (!sess_valid) {
        taskEXIT_CRITICAL(&cmd_mux);
        hub_log_str("cmd-err ", "session key not verified/set yet (waiting for bridge setkey)");
        return -1;
    }
    pkt[0]  = 0x01;
    pkt[1]  = 0x00;                       // stamped with hub_txseq++ at TX time
    pkt[2]  = sess_hdr[0];
    pkt[3]  = sess_hdr[1];
    pkt[4]  = 10 ^ sess_k[4];             // len - 2 = 10
    pkt[5]  = op ^ sess_k[5];             // opcode (0x02 = Write Register)
    pkt[6]  = (uint8_t)(reg >> 8) ^ sess_k[6];
    pkt[7]  = (uint8_t)(reg & 0xff) ^ sess_k[7];
    pkt[8]  = 0x00 ^ sess_k[8];
    pkt[9]  = 0x01 ^ sess_k[9];           // rlen = 1
    pkt[10] = val ^ sess_k[10];
    uint8_t x = sess_chk12;
    for (int i = 4; i <= 10; i++) x ^= pkt[i];
    pkt[11] = x;                          // preserves XOR(pkt[4..11]) == sess_chk12
    memcpy(cmd_buf, pkt, 12);
    cmd_len = 12;
    cmd_retries = retries > 0 ? retries : 3;
    cmd_auto_seq = true;
    cmd_waiting_ack = false;
    taskEXIT_CRITICAL(&cmd_mux);
    hub_log("cmd-queued ", pkt, 12);
    return 0;
}

static int parse_hex_bytes(const char *s, uint8_t *out, int max_n)
{
    int n = 0;
    while (*s && n < max_n) {
        while (*s == ' ' || *s == ':' || *s == '-') s++;
        if (!isxdigit((unsigned char)s[0]) || !isxdigit((unsigned char)s[1])) break;
        int hi = isdigit((unsigned char)s[0]) ? s[0] - '0' : tolower((unsigned char)s[0]) - 'a' + 10;
        int lo = isdigit((unsigned char)s[1]) ? s[1] - '0' : tolower((unsigned char)s[1]) - 'a' + 10;
        out[n++] = (uint8_t)((hi << 4) | lo);
        s += 2;
    }
    return n;
}

static void hub_tx(uint8_t type, bool ack, const uint8_t *dst, const uint8_t *pl, int n)
{
    if (kb[5]) return;
    // A frame handed to the radio while the previous one is still being sent
    // is dropped silently; wait (max ~10 ms) for the previous TX to finish.
    for (int w = 0; w < 100 && tx_busy; w++) esp_rom_delay_us(100);
    if (kb[11] > 0) esp_rom_delay_us((uint32_t)(kb[11] > 100 ? 100 : kb[11]) * 500);
    tx_busy = true;
    static uint8_t txb[4][128];
    static unsigned txi;
    uint8_t *f = txb[txi++ & 3];
    int i = 1;
    uint16_t fcf = type | (1 << 14) | (1 << 15);
    if (dst) fcf |= (1 << 6) | (ack ? 1 << 5 : 0) | (3 << 10);
    f[i++] = fcf & 0xff;
    f[i++] = fcf >> 8;
    f[i++] = hub_seq++;
    f[i++] = HUB_PAN & 0xff;
    f[i++] = HUB_PAN >> 8;
    if (dst) { memcpy(f + i, dst, 8); i += 8; }
    memcpy(f + i, hub_mac, 8);
    i += 8;
    memcpy(f + i, pl, n);
    i += n;
    f[0] = i - 1 + 2; // PHR includes 2-byte hardware FCS
    crumb[0] = 20;
    esp_ieee802154_transmit(f, false);
    crumb[0] = 21;
}

// Transmit the queued command (cmd_buf) to the flap now; hub_tx adds the reply delay.
static void send_cmd_now(const uint8_t *dst)
{
    uint8_t txpkt[64];
    int txlen = 0;
    bool auto_seq = false;
    taskENTER_CRITICAL(&cmd_mux);
    if (cmd_len > 0) {
        txlen = cmd_len;
        memcpy(txpkt, cmd_buf, txlen);
        auto_seq = cmd_auto_seq;
    }
    taskEXIT_CRITICAL(&cmd_mux);
    if (txlen <= 0) return;
    if (auto_seq && txlen >= 2) txpkt[1] = hub_txseq++;
    hub_tx(1, kb[10] == 0, dst, txpkt, txlen);
    hub_log("txcmd ", txpkt, txlen);
}

#ifdef HA_ENABLED
static void ha_decode(const uint8_t *b, int len);
static void ha_raw(const uint8_t *b, int len, int rssi);
#endif

static void hub_handle(const rxf_t *r)
{
    last_rssi = r->rssi;
    const uint8_t *d = r->d;
    int len = r->len - 2; // strip FCS
    if (len < 4) return;
    uint16_t fcf = d[0] | (d[1] << 8);
    int dam = (fcf >> 10) & 3, sam = (fcf >> 14) & 3, panc = (fcf >> 6) & 1;
    int o = 3;
    if (dam) o += 2 + (dam == 2 ? 2 : 8);
    if (!sam) return;
    if (!panc) o += 2;
    if (sam != 3 || o + 8 > len) return;
    const uint8_t *src = d + o;
    o += 8;
    const uint8_t *p = d + o;
    int n = len - o;
    if (n < 1) return;
#ifdef HA_ENABLED
    ha_decode(p, n);   // SureFlap payload (MAC header + FCS stripped)
    ha_raw(p, n, r->rssi);
#endif

    uint8_t out[8];
    if (p[0] == 0x07) { // Beacon Request -> Coordinator Beacon
        dev_online = false;
        uint8_t b[7] = { 0xff, 0x45, 0x00, 0x00, 0x7e, 0x02, 0x00 };
        if (n > 1 && p[1] == 0x0f) b[5] = 0x01;
        else if (n > 1 && p[1] == 0x2f) b[5] = 0x02;
        hub_tx(0, false, NULL, b, 7);
        hub_log("beaconreq ", p, n);
        ESP_LOGI(TAG, "beacon request %02x rssi=%d, beacon sent", n > 1 ? p[1] : 0, r->rssi);
    } else if (p[0] == 0x01 && !dev_online && (fcf & 7) == 3) { // Association Request
        uint8_t a[4] = { 0x02, 0xfe, 0xff, 0x00 };
        hub_tx(3, true, src, a, 4);
        hub_log("assoc ", p, n);
        ESP_LOGW(TAG, "association request rssi=%d, response sent", r->rssi);
    } else if (p[0] == 0x13 && n > 1) { // Session Start -> Online
        dev_online = true;
        dev_ctr = p[1];
        out[0] = kb[4] ? 0x02 : 0x14;
        out[1] = hub_txseq++;
        out[2] = p[1];
        out[3] = 0;
        hub_tx(1, true, src, out, 4);
        hub_log("start ", p, n);
        ESP_LOGW(TAG, "session start ctr=%02x rssi=%d: flap paired", p[1], r->rssi);
    } else if (p[0] == 0x08 && n > 2) { // 5.56 s Periodic Online Beacon
        last_beacon_us = esp_timer_get_time();
        dev_online = true;
        // Answer with this check-in's counter. Using the previous 0x0a's value
        // made every reply one behind, and the flap answered each with a resync.
        if (kb[2] == 0) dev_ctr = p[1];
        int txlen = 0;
        taskENTER_CRITICAL(&cmd_mux);
        if (cmd_retries > 0 && cmd_len > 0) {
            txlen = cmd_len;
            cmd_retries--;
            cmd_waiting_ack = true;
        }
        taskEXIT_CRITICAL(&cmd_mux);

        if (txlen > 0) {
            // When to send a queued command (kb[9], diagnostic while the
            // flap's expected timing is unknown):
            //   0: send 0x09 (stay awake), then the command as the reply to the flap's 0x0a
            //   1: send the command instead of 0x09, as the reply to this check-in
            //   2: send 0x09, then the command right after it
            hub_log("online ", p, n);
            hold_awake_until_us = esp_timer_get_time() + 1800000;
            if (kb[9] == 1) {
                send_cmd_now(src);
            } else {
                out[0] = 0x09;
                out[1] = hub_txseq++;
                out[2] = dev_ctr;
                hub_tx(1, false, src, out, 3);
                if (kb[9] == 2) send_cmd_now(src);
                else cmd_armed = true;
            }
        } else {
            out[0] = kb[0] == 1 ? 0x0a : kb[0] == 2 ? 0x09 : ((p[2] & 1) ? 0x09 : 0x0a);
            out[1] = hub_txseq++;
            out[2] = dev_ctr;
            hub_tx(1, false, src, out, 3);
            hub_log("online ", p, n);
        }
    } else if (p[0] == 0x01 && dev_online && n > 2) { // Flap Data Frame
        dev_ctr = p[1];
        out[0] = kb[1] == 1 ? 0x09 : kb[1] == 2 ? ((p[2] & 1) ? 0x09 : 0x02) : 0x02;
        out[1] = hub_txseq++;
        out[2] = kb[2] ? dev_ctr : p[1];
        out[3] = 0;
        hub_tx(1, kb[3] != 0, src, out, 4);
        hub_log("data ", p, n);
        learn_session_from_rx(p, n);
    } else if (p[0] == 0x02 && n > 2) { // Flap MiWi ACK
        dev_online = true;
        bool was_waiting = false;
        taskENTER_CRITICAL(&cmd_mux);
        if (cmd_waiting_ack) {
            was_waiting = true;
            cmd_waiting_ack = false;
            cmd_retries = 0;
        }
        taskEXIT_CRITICAL(&cmd_mux);
        out[0] = was_waiting ? 0x0a : ((p[2] & 1) ? 0x09 : 0x0a);
        out[1] = hub_txseq++;
        out[2] = dev_ctr;
        out[3] = 0;
        hub_tx(1, false, src, out, 4);
        hub_log(was_waiting ? "txcmd-ack " : "ack ", p, n);
    } else if (p[0] == 0x0a && n > 1) {
        dev_ctr = p[1];
        bool armed;
        taskENTER_CRITICAL(&cmd_mux);
        armed = cmd_armed;
        cmd_armed = false;
        taskEXIT_CRITICAL(&cmd_mux);
        if (armed) send_cmd_now(src);
        else hub_log("resync ", p, n);
    } else {
        hub_log("unknown ", p, n);
    }
}

static struct sockaddr_in zep_to;

static void update_sink_addrs(void)
{
    zep_to.sin_family = AF_INET;
    zep_to.sin_port = htons(ZEP_PORT);
    inet_pton(AF_INET, g_cfg.sink_ip, &zep_to.sin_addr);
    stat_to = zep_to;
    stat_to.sin_port = htons(STAT_PORT);
}

#ifdef HA_ENABLED
// ---- Standalone Home Assistant push: decode a first-record movement with the baked keystream,
//      map chip -> pet, and POST in/out crossings to the Home Assistant webhook. ----
typedef struct { char pet[20]; char io[12]; } ha_ev_t;   // io: in / out / looked in / looked out
static QueueHandle_t ha_q;
static volatile int64_t ha_last_flap_us;   // when we last heard any flap frame
static volatile int ha_last_rssi;
static volatile uint16_t ha_last_hdr;      // session header of the last data-like frame
static volatile uint32_t ha_decoded;       // crossings decoded so far
static volatile uint32_t ha_seen;          // flap frames heard since the last heartbeat

static inline int ha_ks(int p) { return (p >= 0 && p < 96) ? HUB_KS[p] : -1; }

static void ha_decode(const uint8_t *b, int len)
{
    if (!ha_q || len < 33) return;
    if (b[0] == 0x01) ha_last_hdr = ((uint16_t)b[2] << 8) | b[3];
    if (b[2] != HUB_SESSION_H0 || b[3] != HUB_SESSION_H1) return;
    if (ha_ks(5) < 0 || (b[5] ^ ha_ks(5)) != 0x84) return;   // uplink
    if (ha_ks(7) < 0 || (b[7] ^ ha_ks(7)) != 0x13) return;   // first record = movement
    if (ha_ks(23) < 0 || ha_ks(24) < 0) return;
    int dir = ((b[23] ^ ha_ks(23)) << 8) | (b[24] ^ ha_ks(24));
    const char *io = dir == 0x0101 ? "in" : dir == 0x0000 ? "out"
                   : dir == 0x0201 ? "looked in" : dir == 0x0200 ? "looked out" : NULL;
    if (!io) return;                                              // status codes, not pet activity
    for (int i = 25; i <= 31; i++) if (ha_ks(i) < 0) return;
    uint8_t chip[7];
    for (int i = 0; i < 7; i++) chip[i] = b[25 + i] ^ ha_ks(25 + i);
    if (chip[6] != 0x01) return;                                 // not an FDX-B pet chip
    uint64_t v = 0;
    for (int i = 0; i < 6; i++) v |= (uint64_t)chip[i] << (8 * i);
    char chipstr[24];
    snprintf(chipstr, sizeof chipstr, "%03u%012llu",
             (unsigned)(v >> 38), (unsigned long long)(v & ((1ULL << 38) - 1)));
    const char *pet = NULL;
    for (int i = 0; i < HUB_PET_COUNT; i++)
        if (!strcmp(chipstr, HUB_PET_CHIP[i])) pet = HUB_PET_NAME[i];
    if (!pet) return;
    // dedup: ignore a repeat of the same pet+direction within 5 s (frame retransmits)
    static char lp[20]; static char li[12]; static int64_t lt;
    int64_t now = esp_timer_get_time();
    if (!strcmp(lp, pet) && !strcmp(li, io) && now - lt < 5000000) return;
    snprintf(lp, sizeof lp, "%s", pet); snprintf(li, sizeof li, "%s", io); lt = now;
    ha_ev_t ev;
    snprintf(ev.pet, sizeof ev.pet, "%s", pet);
    snprintf(ev.io, sizeof ev.io, "%s", io);
    ha_decoded++;
    xQueueSend(ha_q, &ev, 0);
}

// POST to the Home Assistant webhook (HA_WEBHOOK_URL), retrying: on the shared antenna a
// connect occasionally fails (ESP_ERR_HTTP_CONNECT), and a dropped upload would lose a cat
// crossing. The webhook id in the URL is the only credential; no auth header is sent.
static SemaphoreHandle_t ha_http_lock;

static bool ha_http_post(const char *label, const char *json)
{
    if (ha_http_lock) xSemaphoreTake(ha_http_lock, portMAX_DELAY);
    bool ok = false;
    for (int attempt = 1; attempt <= 3; attempt++) {
        if (!wifi_up) break;
        esp_http_client_config_t cfg = {
            .url = HA_WEBHOOK_URL,
            .method = HTTP_METHOD_POST,
            .crt_bundle_attach = esp_crt_bundle_attach,
            .timeout_ms = 8000,
        };
        esp_http_client_handle_t c = esp_http_client_init(&cfg);
        if (!c) break;
        esp_http_client_set_header(c, "Content-Type", "application/json");
        esp_http_client_set_post_field(c, json, strlen(json));
        esp_err_t e = esp_http_client_perform(c);
        int code = e == ESP_OK ? esp_http_client_get_status_code(c) : -1;
        esp_http_client_cleanup(c);
        ESP_LOGW(TAG, "ha %s try %d -> %s (http %d)", label, attempt,
                 e == ESP_OK ? "ok" : esp_err_to_name(e), code);
        if (e == ESP_OK && code >= 200 && code < 300) { ok = true; break; }
        vTaskDelay(pdMS_TO_TICKS(attempt * 1500));
    }
    if (ha_http_lock) xSemaphoreGive(ha_http_lock);
    return ok;
}

static void ha_post_event(const ha_ev_t *ev)
{
    // only real crossings set in/out (and so the "Now" status); looks are history-only
    const char *inout = !strcmp(ev->io, "in") ? "\"in\"" : !strcmp(ev->io, "out") ? "\"out\"" : "null";
    char json[180];
    snprintf(json, sizeof json,
             "{\"events\":[{\"pet\":\"%s\",\"direction\":\"%s\",\"inout\":%s}]}",
             ev->pet, ev->io, inout);
    ha_http_post(ev->pet, json);
}

static void ha_post_status(void)
{
    int64_t now = esp_timer_get_time();
    int age = ha_last_flap_us ? (int)((now - ha_last_flap_us) / 1000000) : -1;
    char ssid[33] = "";
    int wrssi = 0;
    wifi_ap_record_t ap;
    if (esp_wifi_sta_get_ap_info(&ap) == ESP_OK) {
        snprintf(ssid, sizeof ssid, "%s", (const char *)ap.ssid);
        wrssi = ap.rssi;
    }
    char json[360];
    snprintf(json, sizeof json,
             "{\"status\":{\"last_flap_s\":%d,\"rssi\":%d,\"fw\":\"%s\",\"ssid\":\"%s\",\"wifi_rssi\":%d,\"diag\":\"hdr=%04x dec=%u seen=%u\"}}",
             age, ha_last_rssi, esp_app_get_description()->version, ssid, wrssi, ha_last_hdr,
             (unsigned)ha_decoded, (unsigned)ha_seen);
    ha_http_post("status", json);
    ha_seen = 0;   // reset the per-heartbeat check-in counter
}

// ---- Raw data-frame log (debugging): every SureFlap data frame the hub hears,
//      uploaded in batches; Home Assistant keeps the history. Check-ins are not logged. ----
typedef struct { uint8_t len; int8_t rssi; int64_t t_us; uint8_t d[120]; } ha_raw_t;
static QueueHandle_t ha_rawq;

static void ha_raw(const uint8_t *b, int len, int rssi)
{
    if (!ha_rawq || len < 8 || b[0] != 0x01) return;   // SureFlap data frames only
    static uint8_t last[120]; static int last_len; static int64_t last_t;
    int64_t now = esp_timer_get_time();
    int n = len > 120 ? 120 : len;
    if (n == last_len && !memcmp(last, b, n) && now - last_t < 2000000) return;  // retransmit
    memcpy(last, b, n); last_len = n; last_t = now;
    ha_raw_t r = { .len = (uint8_t)n, .rssi = (int8_t)rssi, .t_us = now };
    memcpy(r.d, b, n);
    xQueueSend(ha_rawq, &r, 0);   // drop if the buffer is full
}

static void ha_post_raw(void)
{
    if (!ha_rawq || !uxQueueMessagesWaiting(ha_rawq)) return;
    const int cap = 6000;
    char *json = malloc(cap);
    if (!json) return;
    int k = snprintf(json, cap, "{\"raw\":[");
    ha_raw_t r;
    int cnt = 0;
    int64_t now = esp_timer_get_time();
    while (k < cap - 320 && xQueueReceive(ha_rawq, &r, 0) == pdTRUE) {
        k += snprintf(json + k, cap - k, "%s{\"rssi\":%d,\"age_ms\":%d,\"hex\":\"",
                      cnt ? "," : "", r.rssi, (int)((now - r.t_us) / 1000));
        for (int i = 0; i < r.len; i++) k += snprintf(json + k, cap - k, "%02x", r.d[i]);
        k += snprintf(json + k, cap - k, "\"}");
        cnt++;
    }
    snprintf(json + k, cap - k, "]}");
    ha_http_post("raw", json);
    free(json);
}

static void ha_task(void *a)
{
    ha_ev_t ev;
    int64_t last_status = 0;
    for (;;) {
        if (xQueueReceive(ha_q, &ev, pdMS_TO_TICKS(20000)) == pdTRUE) {
            for (int i = 0; i < 300 && !wifi_up; i++) vTaskDelay(pdMS_TO_TICKS(100));
            if (wifi_up) { ha_post_event(&ev); ha_post_raw(); }   // ship the event's frames too
            else ESP_LOGW(TAG, "ha: wifi down, dropped %s %s", ev.pet, ev.io);
        }
        int64_t now = esp_timer_get_time();
        if (wifi_up && now - last_status > 30000000LL) {    // heartbeat every ~30 s
            last_status = now;
            ha_post_status();
            ha_post_raw();
        } else if (wifi_up && uxQueueMessagesWaiting(ha_rawq) >= 12) {
            ha_post_raw();                                 // buffer filling up: flush early
        }
    }
}

// ---- Luxaflex PowerView Gen 3 BLE listener ----------------------------------
// Listens for the shades' BLE advertisements (company ID 2073, 9-byte V2 record)
// and pushes their absolute positions/tilt/battery to the HA webhook alongside the
// cat flap feed.  No GATT connection or home key is needed just to see state.
#define LUX_MAX 8
typedef struct {
    char name[32];
    uint8_t addr[6];
    uint8_t addr_type;
    uint16_t home_id;
    uint8_t type_id;
    uint16_t pos1;       // tenths of percent
    uint16_t pos2;       // tenths of percent
    uint8_t pos3;
    uint8_t tilt;
    uint8_t battery;     // percent (0/20/50/100)
    uint8_t flags;
    int8_t rssi;
} lux_shade_t;
static lux_shade_t lux_tbl[LUX_MAX];
static int lux_count;
static volatile uint32_t lux_gen;
static portMUX_TYPE lux_mux = portMUX_INITIALIZER_UNLOCKED;
void ble_store_config_init(void);

static void lux_handle_disc(const struct ble_gap_disc_desc *d)
{
    const uint8_t *p = d->data;
    int len = d->length_data;
    char name[32] = "";
    uint8_t mfg[9];
    bool have_mfg = false;
    for (int o = 0; o + 1 < len; ) {
        int l = p[o];
        if (l == 0 || o + 1 + l > len) break;
        uint8_t type = p[o + 1];
        const uint8_t *v = p + o + 2;
        int vl = l - 1;
        if ((type == 0x08 || type == 0x09) && vl > 0) {
            int n = vl < (int)sizeof(name) - 1 ? vl : (int)sizeof(name) - 1;
            memcpy(name, v, n); name[n] = 0;
        } else if (type == 0xFF && vl >= 11 && v[0] == 0x19 && v[1] == 0x08 && vl - 2 == 9) {
            memcpy(mfg, v + 2, 9); have_mfg = true;
        }
        o += 1 + l;
    }
    if (!have_mfg) return;
    uint8_t addr[6];
    memcpy(addr, d->addr.val, 6);
    // V2 record fields
    uint16_t home = (uint16_t)mfg[0] | ((uint16_t)mfg[1] << 8);
    uint8_t type_id = mfg[2];
    uint8_t flags = mfg[3] & 3;
    uint16_t pos1 = (uint16_t)(((mfg[4] & 0x0f) << 6) | ((mfg[3] >> 2) & 0x3f));
    uint16_t pos2 = (uint16_t)((((uint16_t)mfg[5] << 4) | (mfg[4] >> 4)) >> 2);
    uint8_t pos3 = mfg[6], tilt = mfg[7];
    static const uint8_t bat_map[4] = {0, 20, 50, 100};
    uint8_t bat = bat_map[(mfg[8] >> 6) & 3];

    taskENTER_CRITICAL(&lux_mux);
    int idx = -1;
    for (int i = 0; i < lux_count; i++) {
        if (!memcmp(lux_tbl[i].addr, addr, 6) || (name[0] && !strcmp(lux_tbl[i].name, name))) {
            idx = i; break;
        }
    }
    if (idx < 0) {
        if (lux_count < LUX_MAX) idx = lux_count++;
        else idx = LUX_MAX - 1; // overwrite last if full
        memset(&lux_tbl[idx], 0, sizeof(lux_tbl[idx]));
        if (name[0]) snprintf(lux_tbl[idx].name, sizeof(lux_tbl[idx].name), "%s", name);
        else snprintf(lux_tbl[idx].name, sizeof(lux_tbl[idx].name), "%02x%02x%02x%02x%02x%02x",
                      addr[0], addr[1], addr[2], addr[3], addr[4], addr[5]);
        memcpy(lux_tbl[idx].addr, addr, 6);
        lux_tbl[idx].type_id = type_id;
        lux_tbl[idx].home_id = home;
        lux_gen++;
    } else {
        if (name[0] && strcmp(lux_tbl[idx].name, name)) {
            snprintf(lux_tbl[idx].name, sizeof(lux_tbl[idx].name), "%s", name);
            lux_gen++;
        }
        if (lux_tbl[idx].pos1 != pos1 || lux_tbl[idx].pos2 != pos2 ||
            lux_tbl[idx].pos3 != pos3 || lux_tbl[idx].tilt != tilt ||
            lux_tbl[idx].battery != bat || lux_tbl[idx].flags != flags) lux_gen++;
    }
    lux_tbl[idx].home_id = home;
    lux_tbl[idx].type_id = type_id;
    lux_tbl[idx].pos1 = pos1; lux_tbl[idx].pos2 = pos2;
    lux_tbl[idx].pos3 = pos3; lux_tbl[idx].tilt = tilt;
    lux_tbl[idx].battery = bat; lux_tbl[idx].flags = flags;
    lux_tbl[idx].addr_type = d->addr.type;
    lux_tbl[idx].rssi = d->rssi;
    taskEXIT_CRITICAL(&lux_mux);
}

static int lux_gap_event(struct ble_gap_event *event, void *arg)
{
    (void)arg;
    if (event->type == BLE_GAP_EVENT_DISC) lux_handle_disc(&event->disc);
    else if (event->type == BLE_GAP_EVENT_DISC_COMPLETE) lux_scan_active = false;
    return 0;
}

static void lux_on_reset(int reason)
{
    ESP_LOGW(TAG, "lux BLE reset reason=%d", reason);
    lux_synced = false;
    lux_scan_active = false;
}

static void lux_on_sync(void)
{
    if (ble_hs_util_ensure_addr(0) != 0) return;
    if (ble_hs_id_infer_auto(0, &lux_own_addr_type) != 0) return;
    lux_synced = true;
    ESP_LOGW(TAG, "lux BLE host synced");
}

static void lux_host_task(void *arg)
{
    (void)arg;
    nimble_port_run();
    nimble_port_freertos_deinit();
}

static void lux_start_scan(void)
{
    struct ble_gap_disc_params dp = {0};
    dp.passive = 1;
    dp.filter_duplicates = 0;
    dp.itvl = 0x00A0;    // 100 ms scan interval
    dp.window = 0x0030;  // 30 ms scan window (~30% duty)
    int rc = ble_gap_disc(lux_own_addr_type, BLE_HS_FOREVER, &dp, lux_gap_event, NULL);
    if (rc == 0) lux_scan_active = true;
    else ESP_LOGW(TAG, "lux BLE scan start failed rc=%d", rc);
}

// ---- PowerView shade emulator (key extraction) -------------------------------
// Activated with "pv_emu on" on the UDP control port; emulates a Hunter Douglas
// shade named myPVcover so the PowerView app can adopt it and hand over the home
// key.  The key is logged as HUB pvkey <hex> and stored in NVS; "pv_emu off"
// stops the emulator so the temporary shade can be deleted from the app.
#define PV_SW_VERSION 391
#define PV_TYP_ID 42
#define PV_MODEL_ID 224
#define PV_FW_REV 27
#define PV_HW_REV 171103
#define PV_BATTERY_LEVEL 42
#define PV_EMU_TIMEOUT_US (15LL * 60 * 1000000)

enum {
    PV_CHR_COVER = 1, PV_CHR_UNKNOWN, PV_CHR_FW, PV_CHR_BAT,
    PV_CHR_SW, PV_CHR_SER, PV_CHR_MAN, PV_CHR_MOD, PV_CHR_FWR, PV_CHR_HWR,
};

static volatile bool pv_emu_active, pv_emu_running, pv_adv_running;
static int64_t pv_emu_start_us;
static int64_t pv_adv_retry_us;
static uint8_t pv_home_key[16];
static uint16_t pv_conn_handle = BLE_HS_CONN_HANDLE_NONE;
static uint16_t pv_chr_cover_handle, pv_chr_unknown_handle, pv_chr_fw_handle;
static uint8_t pv_fw_val[64];
static uint16_t pv_fw_len;

static ble_uuid_any_t pv_uuid_cov_svc, pv_uuid_cov_chr, pv_uuid_xxx_chr;
static ble_uuid_any_t pv_uuid_fw_svc, pv_uuid_fw_chr;
static const ble_uuid128_t pv_uuid_cov_svc_128 = BLE_UUID128_INIT(
    0xfb, 0x34, 0x9b, 0x5f, 0x80, 0x00, 0x00, 0x80,
    0x00, 0x10, 0x00, 0x00, 0xc1, 0xfd, 0x00, 0x00);
static const ble_uuid16_t pv_uuid_bat_svc = BLE_UUID16_INIT(0x180F);
static const ble_uuid16_t pv_uuid_bat_chr = BLE_UUID16_INIT(0x2A19);
static const ble_uuid16_t pv_uuid_dev_svc = BLE_UUID16_INIT(0x180A);
static const ble_uuid16_t pv_uuid_swr_chr = BLE_UUID16_INIT(0x2A28);
static const ble_uuid16_t pv_uuid_ser_chr = BLE_UUID16_INIT(0x2A25);
static const ble_uuid16_t pv_uuid_man_chr = BLE_UUID16_INIT(0x2A29);
static const ble_uuid16_t pv_uuid_mod_chr = BLE_UUID16_INIT(0x2A24);
static const ble_uuid16_t pv_uuid_fwr_chr = BLE_UUID16_INIT(0x2A26);
static const ble_uuid16_t pv_uuid_hwr_chr = BLE_UUID16_INIT(0x2A27);

static const uint8_t pv_ret_f1dd[] = {
    0x00, 0x04, 0x01, 0x00, 0x00, 0x00,
    PV_SW_VERSION & 0xff, (PV_SW_VERSION >> 8) & 0xff,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
};
static const uint8_t pv_ret_ffdd[] = {
    0x00, 0x05, 0xd1, 0xa2, 0x9a, 0x42, 0x59, 0x5d, 0x5c, 0x52, 0x1b, 0x00, 0x00, 0x00,
    PV_SW_VERSION & 0xff, (PV_SW_VERSION >> 8) & 0xff, 0x00, 0x00,
    0x5f, 0x9c, 0x02, 0x00, 0x5f, 0x9c, 0x02, 0x00,
    PV_TYP_ID & 0xff, PV_MODEL_ID & 0xff, 0x08,
};
static const uint8_t pv_ret_ff12[] = {
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x12, 0x34, 0x56, 0xab, 0xcd, 0xef,
};
static const uint8_t pv_ret_ffde[] = {
    0x08, 0x00, 0x02, 0x26, 0x72, 0x01, 0x59, 0x01, 0x00,
};
static const uint8_t pv_ret_fa5b[] = {
    0x00, 0x0a, 0xa2, 0x88, 0x13, 0x00, 0x80, 0x00, 0x80,
    0x00, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
};
static const uint8_t pv_ret_fa5a[] = { 0x00, 0x02, 0xb0 };

static int pv_gatt_access(uint16_t conn_handle, uint16_t attr_handle,
                          struct ble_gatt_access_ctxt *ctxt, void *arg);
static void pv_adv_start(void);

static const struct ble_gatt_svc_def pv_svcs[] = {
    {
        .type = BLE_GATT_SVC_TYPE_PRIMARY,
        .uuid = &pv_uuid_cov_svc.u,
        .characteristics = (struct ble_gatt_chr_def[]) {
            {
                .uuid = &pv_uuid_cov_chr.u,
                .access_cb = pv_gatt_access,
                .arg = (void *)(uintptr_t)PV_CHR_COVER,
                .flags = BLE_GATT_CHR_F_NOTIFY | BLE_GATT_CHR_F_WRITE | BLE_GATT_CHR_F_WRITE_NO_RSP,
                .val_handle = &pv_chr_cover_handle,
            }, {
                .uuid = &pv_uuid_xxx_chr.u,
                .access_cb = pv_gatt_access,
                .arg = (void *)(uintptr_t)PV_CHR_UNKNOWN,
                .flags = BLE_GATT_CHR_F_NOTIFY | BLE_GATT_CHR_F_WRITE | BLE_GATT_CHR_F_WRITE_NO_RSP,
                .val_handle = &pv_chr_unknown_handle,
            }, { 0 },
        },
    },
    {
        .type = BLE_GATT_SVC_TYPE_PRIMARY,
        .uuid = &pv_uuid_fw_svc.u,
        .characteristics = (struct ble_gatt_chr_def[]) {
            {
                .uuid = &pv_uuid_fw_chr.u,
                .access_cb = pv_gatt_access,
                .arg = (void *)(uintptr_t)PV_CHR_FW,
                .flags = BLE_GATT_CHR_F_READ | BLE_GATT_CHR_F_WRITE | BLE_GATT_CHR_F_WRITE_NO_RSP,
                .val_handle = &pv_chr_fw_handle,
            }, { 0 },
        },
    },
    {
        .type = BLE_GATT_SVC_TYPE_PRIMARY,
        .uuid = &pv_uuid_bat_svc.u,
        .characteristics = (struct ble_gatt_chr_def[]) {
            {
                .uuid = &pv_uuid_bat_chr.u,
                .access_cb = pv_gatt_access,
                .arg = (void *)(uintptr_t)PV_CHR_BAT,
                .flags = BLE_GATT_CHR_F_READ,
            }, { 0 },
        },
    },
    {
        .type = BLE_GATT_SVC_TYPE_PRIMARY,
        .uuid = &pv_uuid_dev_svc.u,
        .characteristics = (struct ble_gatt_chr_def[]) {
            { .uuid = &pv_uuid_swr_chr.u, .access_cb = pv_gatt_access, .arg = (void *)(uintptr_t)PV_CHR_SW, .flags = BLE_GATT_CHR_F_READ },
            { .uuid = &pv_uuid_ser_chr.u, .access_cb = pv_gatt_access, .arg = (void *)(uintptr_t)PV_CHR_SER, .flags = BLE_GATT_CHR_F_READ },
            { .uuid = &pv_uuid_man_chr.u, .access_cb = pv_gatt_access, .arg = (void *)(uintptr_t)PV_CHR_MAN, .flags = BLE_GATT_CHR_F_READ },
            { .uuid = &pv_uuid_mod_chr.u, .access_cb = pv_gatt_access, .arg = (void *)(uintptr_t)PV_CHR_MOD, .flags = BLE_GATT_CHR_F_READ },
            { .uuid = &pv_uuid_fwr_chr.u, .access_cb = pv_gatt_access, .arg = (void *)(uintptr_t)PV_CHR_FWR, .flags = BLE_GATT_CHR_F_READ },
            { .uuid = &pv_uuid_hwr_chr.u, .access_cb = pv_gatt_access, .arg = (void *)(uintptr_t)PV_CHR_HWR, .flags = BLE_GATT_CHR_F_READ },
            { 0 },
        },
    },
    { 0 },
};

static void pv_aes_ctr(const uint8_t key[16], const uint8_t *in, uint8_t *out, size_t len)
{
    mbedtls_aes_context ctx;
    mbedtls_aes_init(&ctx);
    if (mbedtls_aes_setkey_enc(&ctx, key, 128) == 0) {
        size_t nc_off = 0;
        uint8_t nonce[16] = {0}, stream[16] = {0};
        mbedtls_aes_crypt_ctr(&ctx, len, &nc_off, nonce, stream, in, out);
    }
    mbedtls_aes_free(&ctx);
}

static bool pv_key_present(void)
{
    for (int i = 0; i < 16; i++) if (pv_home_key[i]) return true;
    return false;
}

static int pv_set_response(const uint8_t *req, const uint8_t *data, int data_len, uint8_t *out)
{
    int plen = data ? data_len : 1;
    out[0] = req[0] & 0xEF;
    out[1] = req[1];
    out[2] = req[2];
    out[3] = (uint8_t)plen;
    if (data) memcpy(out + 4, data, plen);
    else out[4] = 0;
    int len = 4 + plen;
    if (pv_key_present()) {
        uint8_t enc[260];
        pv_aes_ctr(pv_home_key, out, enc, len);
        memcpy(out, enc, len);
    }
    return len;
}

static void pv_nvs_save_key(const uint8_t key[16])
{
    nvs_handle_t h;
    if (nvs_open(NVS_NS, NVS_READWRITE, &h) == ESP_OK) {
        nvs_set_blob(h, "pvkey", key, 16);
        nvs_commit(h);
        nvs_close(h);
    }
}

static void pv_notify(uint16_t conn_handle, const uint8_t *data, int len)
{
    if (conn_handle == BLE_HS_CONN_HANDLE_NONE || len <= 0) return;
    struct os_mbuf *om = ble_hs_mbuf_from_flat(data, (uint16_t)len);
    if (!om) return;
    int rc = ble_gatts_notify_custom(conn_handle, pv_chr_cover_handle, om);
    if (rc != 0) ESP_LOGW(TAG, "pv notify failed rc=%d", rc);
}

static void pv_handle_cover_write(uint16_t conn_handle, const uint8_t *raw, int raw_len)
{
    if (raw_len < 4 || raw_len > 250) return;
    uint8_t dec[260];
    if (pv_key_present()) pv_aes_ctr(pv_home_key, raw, dec, raw_len);
    else memcpy(dec, raw, raw_len);
    const uint8_t *body = dec + 4;
    uint16_t cmd = ((uint16_t)dec[0] << 8) | dec[1];
    uint8_t dl = dec[3];
    {
        char t[64];
        snprintf(t, sizeof t, "cmd=%04x len=%d", cmd, raw_len);
        hub_log_str("pv_cmd ", t);
    }
    uint8_t r1[260], r2[260];
    int n1 = 0, n2 = 0;

    switch (cmd) {
    case 0xF1DD: n1 = pv_set_response(dec, pv_ret_f1dd, sizeof(pv_ret_f1dd), r1); break;
    case 0xF701: n1 = pv_set_response(dec, NULL, 0, r1); break;
    case 0xF711: n1 = pv_set_response(dec, NULL, 0, r1); break;
    case 0xF7B8: n1 = pv_set_response(dec, NULL, 0, r1); break;
    case 0xF7BA: n1 = pv_set_response(dec, NULL, 0, r1); break;
    case 0xFA5A: n1 = pv_set_response(dec, pv_ret_fa5a, sizeof(pv_ret_fa5a), r1); break;
    case 0xFA5B: n1 = pv_set_response(dec, pv_ret_fa5b, sizeof(pv_ret_fa5b), r1); break;
    case 0xFAEA: n1 = pv_set_response(dec, NULL, 0, r1); break;
    case 0xFB02:
        n1 = pv_set_response(dec, NULL, 0, r1);
        if (dl == 16 && raw_len >= 20) {
            memcpy(pv_home_key, raw + 4, 16);
            char hex[33];
            for (int i = 0; i < 16; i++) snprintf(hex + i * 2, 3, "%02x", pv_home_key[i]);
            hub_log_str("pvkey ", hex);
            pv_nvs_save_key(pv_home_key);
        }
        break;
    case 0xFF12:
        n1 = pv_set_response(dec, NULL, 0, r1);
        n2 = pv_set_response(dec, pv_ret_ff12, sizeof(pv_ret_ff12), r2);
        break;
    case 0xFF77: n1 = pv_set_response(dec, NULL, 0, r1); break;
    case 0xFF87: n1 = pv_set_response(dec, NULL, 0, r1); break;
    case 0xFFD7: n1 = pv_set_response(dec, NULL, 0, r1); break;
    case 0xFFDD:
        if (dl == 1 && body[0] == 0x04)
            n1 = pv_set_response(dec, pv_ret_f1dd, sizeof(pv_ret_f1dd), r1);
        else
            n1 = pv_set_response(dec, pv_ret_ffdd, sizeof(pv_ret_ffdd), r1);
        break;
    case 0xFFDE: n1 = pv_set_response(dec, pv_ret_ffde, sizeof(pv_ret_ffde), r1); break;
    case 0xFFDF: n1 = pv_set_response(dec, NULL, 0, r1); break;
    case 0xFFEE: n1 = pv_set_response(dec, NULL, 0, r1); break;
    default:
        ESP_LOGW(TAG, "pv unknown cmd %04x", cmd);
        n1 = pv_set_response(dec, NULL, 0, r1);
        break;
    }
    if (n1) pv_notify(conn_handle, r1, n1);
    if (n2) pv_notify(conn_handle, r2, n2);
}

static int pv_gatt_access(uint16_t conn_handle, uint16_t attr_handle,
                          struct ble_gatt_access_ctxt *ctxt, void *arg)
{
    (void)attr_handle;
    int id = (int)(uintptr_t)arg;
    int rc;
    if (ctxt->op == BLE_GATT_ACCESS_OP_READ_CHR) {
        static const char sw[] = "391", ser[] = "525C5D59429AA2D1", man[] = "Hunter Douglas",
                          mod[] = "42", fwr[] = "27", hwr[] = "171103";
        static const uint8_t bat[] = { PV_BATTERY_LEVEL };
        const void *p = NULL;
        size_t n = 0;
        switch (id) {
        case PV_CHR_BAT: p = bat; n = sizeof(bat); break;
        case PV_CHR_SW: p = sw; n = sizeof(sw) - 1; break;
        case PV_CHR_SER: p = ser; n = sizeof(ser) - 1; break;
        case PV_CHR_MAN: p = man; n = sizeof(man) - 1; break;
        case PV_CHR_MOD: p = mod; n = sizeof(mod) - 1; break;
        case PV_CHR_FWR: p = fwr; n = sizeof(fwr) - 1; break;
        case PV_CHR_HWR: p = hwr; n = sizeof(hwr) - 1; break;
        case PV_CHR_FW: p = pv_fw_val; n = pv_fw_len; break;
        default: p = ""; n = 0; break;
        }
        rc = os_mbuf_append(ctxt->om, p, n);
        return rc == 0 ? 0 : BLE_ATT_ERR_INSUFFICIENT_RES;
    }
    if (ctxt->op == BLE_GATT_ACCESS_OP_WRITE_CHR) {
        uint8_t buf[260];
        uint16_t len = 0;
        if (OS_MBUF_PKTLEN(ctxt->om) > sizeof(buf)) return BLE_ATT_ERR_INVALID_ATTR_VALUE_LEN;
        rc = ble_hs_mbuf_to_flat(ctxt->om, buf, sizeof(buf), &len);
        if (rc != 0) return BLE_ATT_ERR_UNLIKELY;
        if (id == PV_CHR_COVER) pv_handle_cover_write(conn_handle, buf, len);
        else if (id == PV_CHR_FW) {
            if (len > sizeof(pv_fw_val)) len = sizeof(pv_fw_val);
            memcpy(pv_fw_val, buf, len); pv_fw_len = len;
        }
        return 0;
    }
    return BLE_ATT_ERR_UNLIKELY;
}

static void pv_gatt_init(void)
{
    ble_uuid_from_str(&pv_uuid_cov_svc, "0000fdc1-0000-1000-8000-00805f9b34fb");
    ble_uuid_from_str(&pv_uuid_cov_chr, "cafe1001-c0ff-ee01-8000-a110ca7ab1e0");
    ble_uuid_from_str(&pv_uuid_xxx_chr, "cafe1002-c0ff-ee01-8000-a110ca7ab1e0");
    ble_uuid_from_str(&pv_uuid_fw_svc, "cafe8000-c0ff-ee01-8000-a110ca7ab1e0");
    ble_uuid_from_str(&pv_uuid_fw_chr, "cafe8003-c0ff-ee01-8000-a110ca7ab1e0");
#if CONFIG_BT_NIMBLE_GAP_SERVICE
    ble_svc_gap_init();
    ble_svc_gap_device_name_set("myPVcover");
#endif
    ble_svc_gatt_init();
    int rc = ble_gatts_count_cfg(pv_svcs);
    if (rc == 0) rc = ble_gatts_add_svcs(pv_svcs);
    if (rc != 0) ESP_LOGE(TAG, "pv gatt init failed rc=%d", rc);
    char t[64];
    snprintf(t, sizeof t, "rc=%d cover_handle=%u", rc, pv_chr_cover_handle);
    hub_log_str("pv_gatt ", t);
}

static int pv_gap_event(struct ble_gap_event *event, void *arg)
{
    (void)arg;
    char t[64];
    switch (event->type) {
    case BLE_GAP_EVENT_CONNECT:
        if (event->connect.status == 0) {
            pv_conn_handle = event->connect.conn_handle;
            pv_adv_running = false;
            hub_log_str("pv_emu ", "connected");
        } else {
            snprintf(t, sizeof t, "connect failed status=%d", event->connect.status);
            hub_log_str("pv_emu ", t);
            pv_adv_running = false;
            if (pv_emu_running) pv_adv_start();
        }
        break;
    case BLE_GAP_EVENT_DISCONNECT:
        snprintf(t, sizeof t, "disconnected reason=%d", event->disconnect.reason);
        hub_log_str("pv_emu ", t);
        pv_conn_handle = BLE_HS_CONN_HANDLE_NONE;
        pv_adv_running = false;
        if (pv_emu_running) pv_adv_start();
        break;
    case BLE_GAP_EVENT_ADV_COMPLETE:
        pv_adv_running = false;
        if (pv_emu_running) pv_adv_start();
        break;
    case BLE_GAP_EVENT_MTU:
        snprintf(t, sizeof t, "mtu=%d", event->mtu.value);
        hub_log_str("pv_emu ", t);
        break;
    case BLE_GAP_EVENT_SUBSCRIBE:
        snprintf(t, sizeof t, "subscribe attr=%u notify=%d", event->subscribe.attr_handle, event->subscribe.cur_notify);
        hub_log_str("pv_emu ", t);
        break;
    default:
        break;
    }
    return 0;
}

static void pv_adv_start(void)
{
    if (!lux_synced || pv_adv_running || pv_conn_handle != BLE_HS_CONN_HANDLE_NONE) return;
    if (pv_adv_retry_us && esp_timer_get_time() < pv_adv_retry_us) return;
    static const ble_uuid16_t adv_uuid16 = BLE_UUID16_INIT(0xFDC1);
    static const uint8_t mfg[] = { 0x19, 0x08, 0x00, 0x00, PV_TYP_ID, 0x00, 0x00, 0x00, 0x00, 0x00, 0xA2 };
    static const char name[] = "myPVcover";
    struct ble_hs_adv_fields f = {0};
    f.flags = BLE_HS_ADV_F_DISC_GEN | BLE_HS_ADV_F_BREDR_UNSUP;
    f.uuids16 = &adv_uuid16;
    f.num_uuids16 = 1;
    f.uuids16_is_complete = 1;
    f.mfg_data = mfg;
    f.mfg_data_len = sizeof(mfg);
    int rc = ble_gap_adv_set_fields(&f);
    if (rc != 0) {
        ESP_LOGW(TAG, "pv adv fields rc=%d", rc);
        hub_log_str("pv_emu ", "adv fields failed");
        pv_adv_retry_us = esp_timer_get_time() + 2000000;
        return;
    }
    struct ble_hs_adv_fields rsp = {0};
    rsp.name = (const uint8_t *)name;
    rsp.name_len = sizeof(name) - 1;
    rsp.name_is_complete = 1;
    rsp.uuids128 = &pv_uuid_cov_svc_128;
    rsp.num_uuids128 = 1;
    rsp.uuids128_is_complete = 1;
    rc = ble_gap_adv_rsp_set_fields(&rsp);
    if (rc != 0) {
        ESP_LOGW(TAG, "pv scan rsp fields rc=%d", rc);
        hub_log_str("pv_emu ", "scan rsp failed");
        pv_adv_retry_us = esp_timer_get_time() + 2000000;
        return;
    }
    struct ble_gap_adv_params ap = {0};
    ap.conn_mode = BLE_GAP_CONN_MODE_UND;
    ap.disc_mode = BLE_GAP_DISC_MODE_GEN;
    rc = ble_gap_adv_start(lux_own_addr_type, NULL, BLE_HS_FOREVER, &ap, pv_gap_event, NULL);
    if (rc == 0) {
        pv_adv_running = true;
        pv_adv_retry_us = 0;
        hub_log_str("pv_emu ", "advertising myPVcover");
    } else {
        ESP_LOGW(TAG, "pv adv start failed rc=%d", rc);
        char t[48];
        snprintf(t, sizeof t, "adv start failed rc=%d", rc);
        hub_log_str("pv_emu ", t);
        pv_adv_retry_us = esp_timer_get_time() + 2000000;
    }
}

static void pv_emu_start(void)
{
    memset(pv_home_key, 0, sizeof(pv_home_key));
    pv_conn_handle = BLE_HS_CONN_HANDLE_NONE;
    pv_adv_running = false;
    pv_emu_running = true;
    pv_adv_start();
    hub_log_str("pv_emu ", "started (adopt myPVcover in the PowerView app)");
}

static void pv_emu_stop(void)
{
    pv_emu_running = false;
    if (pv_adv_running) {
        ble_gap_adv_stop();
        pv_adv_running = false;
    }
    if (pv_conn_handle != BLE_HS_CONN_HANDLE_NONE) {
        ble_gap_terminate(pv_conn_handle, BLE_ERR_REM_USER_CONN_TERM);
        pv_conn_handle = BLE_HS_CONN_HANDLE_NONE;
    }
    hub_log_str("pv_emu ", "stopped");
}

// ---- PowerView blind control (BLE central) -----------------------------------
static volatile bool pv_ctrl_busy;
static volatile int pv_ctrl_req_cmd;   // 0 none, 1 set position, 2 stop
static volatile int pv_ctrl_p1, pv_ctrl_p2;
static volatile int pv_ctrl_next_cmd, pv_ctrl_next_p1, pv_ctrl_next_p2;
static volatile int64_t pv_last_cmd_us;

static void pv_ctrl_finish(void)
{
    if (pv_ctrl_next_cmd) {
        pv_ctrl_req_cmd = pv_ctrl_next_cmd;
        pv_ctrl_p1 = pv_ctrl_next_p1;
        pv_ctrl_p2 = pv_ctrl_next_p2;
        pv_ctrl_next_cmd = 0;
        pv_ctrl_busy = true;
    } else {
        pv_ctrl_busy = false;
    }
}
static volatile int pv_c_conn_status;
static volatile uint16_t pv_c_conn = BLE_HS_CONN_HANDLE_NONE;
static volatile uint16_t pv_c_chr_handle;
static volatile bool pv_c_disc_done;
static volatile int pv_c_disc_status;
static uint8_t pv_ctrl_seq = 1;

static bool pv_nvs_load_key(uint8_t out[16])
{
    nvs_handle_t h;
    size_t l = 16;
    bool ok = false;
    if (nvs_open(NVS_NS, NVS_READONLY, &h) == ESP_OK) {
        ok = nvs_get_blob(h, "pvkey", out, &l) == ESP_OK && l == 16;
        nvs_close(h);
    }
    return ok;
}

static int pv_ctrl_gap_event(struct ble_gap_event *event, void *arg)
{
    (void)arg;
    if (event->type == BLE_GAP_EVENT_CONNECT) {
        pv_c_conn_status = event->connect.status;
        if (event->connect.status == 0) pv_c_conn = event->connect.conn_handle;
    } else if (event->type == BLE_GAP_EVENT_DISCONNECT) {
        pv_c_conn = BLE_HS_CONN_HANDLE_NONE;
    }
    return 0;
}

static int pv_ctrl_chr_cb(uint16_t conn_handle, const struct ble_gatt_error *error,
                          const struct ble_gatt_chr *chr, void *arg)
{
    (void)conn_handle; (void)arg;
    if (error->status == 0 && chr) {
        if (ble_uuid_cmp(&chr->uuid.u, &pv_uuid_cov_chr.u) == 0 || pv_c_chr_handle == 0)
            pv_c_chr_handle = chr->val_handle;
    } else {
        pv_c_disc_status = error->status;
        pv_c_disc_done = true;
    }
    return 0;
}

static void pv_ctrl_task(void *a)
{
    while (!wifi_up) vTaskDelay(pdMS_TO_TICKS(500));
    for (;;) {
        vTaskDelay(pdMS_TO_TICKS(100));
        int cmd = pv_ctrl_req_cmd;
        if (!cmd || !lux_synced) continue;
        pv_ctrl_req_cmd = 0;
        int p1 = pv_ctrl_p1, p2 = pv_ctrl_p2;
        if (pv_emu_active || pv_emu_running) {
            hub_log_str("pv_ctrl ", "error: stop pv_emu first");
            pv_ctrl_finish();
            continue;
        }
        uint8_t key[16];
        if (!pv_nvs_load_key(key)) {
            hub_log_str("pv_ctrl ", "error: no home key (run pv_emu first)");
            pv_ctrl_finish();
            continue;
        }
        lux_ctrl_active = true;
        vTaskDelay(pdMS_TO_TICKS(80));
        lux_shade_t sh;
        bool got = false;
        taskENTER_CRITICAL(&lux_mux);
        if (lux_count > 0) { sh = lux_tbl[0]; got = true; }
        taskEXIT_CRITICAL(&lux_mux);
        if (!got) {
            hub_log_str("pv_ctrl ", "error: no Luxaflex shade seen yet");
            lux_ctrl_active = false; pv_ctrl_finish(); continue;
        }
        ble_addr_t peer = {0};
        peer.type = sh.addr_type;
        memcpy(peer.val, sh.addr, 6);
        pv_c_conn_status = -1;
        pv_c_conn = BLE_HS_CONN_HANDLE_NONE;
        pv_c_chr_handle = 0;
        pv_c_disc_done = false;
        pv_c_disc_status = -1;
        int rc = ble_gap_connect(lux_own_addr_type, &peer, 6000, NULL, pv_ctrl_gap_event, NULL);
        if (rc != 0) {
            char t[64]; snprintf(t, sizeof t, "connect start rc=%d", rc);
            hub_log_str("pv_ctrl ", t);
            lux_ctrl_active = false; pv_ctrl_finish(); continue;
        }
        for (int i = 0; i < 70 && pv_c_conn_status < 0; i++) vTaskDelay(pdMS_TO_TICKS(100));
        if (pv_c_conn_status != 0 || pv_c_conn == BLE_HS_CONN_HANDLE_NONE) {
            char t[64]; snprintf(t, sizeof t, "connect failed status=%d", pv_c_conn_status);
            hub_log_str("pv_ctrl ", t);
            lux_ctrl_active = false; pv_ctrl_finish(); continue;
        }
        vTaskDelay(pdMS_TO_TICKS(150));
        rc = ble_gattc_disc_chrs_by_uuid(pv_c_conn, 1, 0xffff, &pv_uuid_cov_chr.u, pv_ctrl_chr_cb, NULL);
        if (rc != 0) {
            char t[64]; snprintf(t, sizeof t, "disc start rc=%d", rc);
            hub_log_str("pv_ctrl ", t);
        }
        for (int i = 0; i < 40 && !pv_c_disc_done; i++) vTaskDelay(pdMS_TO_TICKS(100));
        if (!pv_c_chr_handle) {
            char t[64]; snprintf(t, sizeof t, "no cover characteristic (status=%d)", pv_c_disc_status);
            hub_log_str("pv_ctrl ", t);
            ble_gap_terminate(pv_c_conn, BLE_ERR_REM_USER_CONN_TERM);
        } else {
            uint8_t raw[32];
            int n = 0;
            if (cmd == 1) {
                // p1/p2 are tenths of a percent; wire format is percent * 100
                uint16_t w1 = (uint16_t)(p1 * 10), w2 = (uint16_t)(p2 * 10);
                raw[n++] = 0xF7; raw[n++] = 0x01;           // SET_POSITION = 0x01F7 LE
                raw[n++] = pv_ctrl_seq;
                raw[n++] = 9;
                raw[n++] = w1 & 0xff; raw[n++] = w1 >> 8;
                raw[n++] = w2 & 0xff; raw[n++] = w2 >> 8;
                raw[n++] = 0x00; raw[n++] = 0x80;           // pos3 KEEP_POSITION
                raw[n++] = 0x00; raw[n++] = 0x80;           // tilt KEEP_POSITION
                raw[n++] = 0x00;                            // velocity
            } else {
                raw[n++] = 0xF7; raw[n++] = 0xB8;           // STOP = 0xB8F7 LE
                raw[n++] = pv_ctrl_seq;
                raw[n++] = 0;
            }
            pv_ctrl_seq = (pv_ctrl_seq % 0xFF) + 1;
            uint8_t enc[32];
            pv_aes_ctr(key, raw, enc, n);
            rc = ble_gattc_write_no_rsp_flat(pv_c_conn, pv_c_chr_handle, enc, n);
            if (rc == 0) pv_last_cmd_us = esp_timer_get_time();
            char t[80];
            snprintf(t, sizeof t, "%s p1=%d.%d p2=%d.%d write rc=%d", cmd == 1 ? "set" : "stop",
                     p1 / 10, p1 % 10, p2 / 10, p2 % 10, rc);
            hub_log_str("pv_ctrl ", t);
            vTaskDelay(pdMS_TO_TICKS(400));
            if (pv_c_conn != BLE_HS_CONN_HANDLE_NONE) ble_gap_terminate(pv_c_conn, BLE_ERR_REM_USER_CONN_TERM);
        }
        vTaskDelay(pdMS_TO_TICKS(100));
        lux_ctrl_active = false;
        pv_ctrl_finish();
    }
}

static void lux_scan_task(void *a)
{
    while (!wifi_up) vTaskDelay(pdMS_TO_TICKS(1000));
    if (nimble_port_init() == ESP_OK) {
        ble_hs_cfg.reset_cb = lux_on_reset;
        ble_hs_cfg.sync_cb = lux_on_sync;
        pv_gatt_init();
        ble_store_config_init();
        nimble_port_freertos_init(lux_host_task);
    } else {
        ESP_LOGE(TAG, "lux nimble init failed");
        vTaskDelete(NULL);
        return;
    }
    for (;;) {
        vTaskDelay(pdMS_TO_TICKS(20));
        if (!lux_synced) continue;
        if (lux_ctrl_active) {
            if (lux_scan_active) {
                ble_gap_disc_cancel();
                lux_scan_active = false;
            }
            continue;
        }
        if (pv_emu_active) {
            if (lux_scan_active) {
                ble_gap_disc_cancel();
                lux_scan_active = false;
            }
            if (!pv_emu_running) pv_emu_start();
            else if (!pv_adv_running && pv_conn_handle == BLE_HS_CONN_HANDLE_NONE) pv_adv_start();
            /* retry gate lives inside pv_adv_start (2 s) */
            if (pv_emu_start_us && esp_timer_get_time() - pv_emu_start_us > PV_EMU_TIMEOUT_US) {
                pv_emu_active = false;
                hub_log_str("pv_emu ", "timeout");
            }
            continue;
        }
        if (pv_emu_running) pv_emu_stop();
        if (lux_scan_pause) {
            if (lux_scan_active) {
                ble_gap_disc_cancel();
                lux_scan_active = false;
            }
        } else if (!lux_scan_active) {
            lux_start_scan();
        }
    }
}

static httpd_handle_t pv_httpd;

static esp_err_t pv_http_set(httpd_req_t *req)
{
    char q[160] = "", v[24] = "";
    if (httpd_req_get_url_query_str(req, q, sizeof q) != ESP_OK) {
        httpd_resp_send_err(req, HTTPD_400_BAD_REQUEST, "missing query");
        return ESP_OK;
    }
    double top = -1, bottom = -1;
    if (httpd_query_key_value(q, "top", v, sizeof v) == ESP_OK) top = atof(v);
    if (httpd_query_key_value(q, "bottom", v, sizeof v) == ESP_OK) bottom = atof(v);
    if (top < 0 || top > 100 || bottom < 0 || bottom > 100) {
        httpd_resp_send_err(req, HTTPD_400_BAD_REQUEST, "top/bottom 0-100");
        return ESP_OK;
    }
    int p1 = (int)(top * 10 + 0.5), p2 = (int)(bottom * 10 + 0.5);
    if (pv_ctrl_busy) {
        pv_ctrl_next_cmd = 1;
        pv_ctrl_next_p1 = p1;
        pv_ctrl_next_p2 = p2;
        httpd_resp_sendstr(req, "queued");
        return ESP_OK;
    }
    pv_ctrl_p1 = p1;
    pv_ctrl_p2 = p2;
    pv_ctrl_req_cmd = 1;
    pv_ctrl_busy = true;
    httpd_resp_sendstr(req, "ok");
    return ESP_OK;
}

static esp_err_t pv_http_stop(httpd_req_t *req)
{
    if (pv_ctrl_busy) {
        pv_ctrl_next_cmd = 2;
        httpd_resp_sendstr(req, "queued");
        return ESP_OK;
    }
    pv_ctrl_req_cmd = 2;
    pv_ctrl_busy = true;
    httpd_resp_sendstr(req, "ok");
    return ESP_OK;
}

static esp_err_t pv_http_emu(httpd_req_t *req)
{
    char q[120] = "", v[16] = "";
    if (httpd_req_get_url_query_str(req, q, sizeof q) != ESP_OK ||
        httpd_query_key_value(q, "state", v, sizeof v) != ESP_OK) {
        httpd_resp_send_err(req, HTTPD_400_BAD_REQUEST, "state=on|off");
        return ESP_OK;
    }
    if (!strcmp(v, "on")) {
        pv_emu_active = true;
        pv_emu_start_us = esp_timer_get_time();
    } else if (!strcmp(v, "off")) {
        pv_emu_active = false;
    } else {
        httpd_resp_send_err(req, HTTPD_400_BAD_REQUEST, "state=on|off");
        return ESP_OK;
    }
    httpd_resp_sendstr(req, "ok");
    return ESP_OK;
}

static void pv_http_start(void)
{
    httpd_config_t cfg = HTTPD_DEFAULT_CONFIG();
    cfg.server_port = 8080;
    cfg.lru_purge_enable = true;
    if (httpd_start(&pv_httpd, &cfg) != ESP_OK) {
        ESP_LOGW(TAG, "httpd start failed");
        return;
    }
    static const httpd_uri_t u_set = { .uri = "/pv/set", .method = HTTP_GET, .handler = pv_http_set };
    static const httpd_uri_t u_stop = { .uri = "/pv/stop", .method = HTTP_GET, .handler = pv_http_stop };
    static const httpd_uri_t u_emu = { .uri = "/pv/emu", .method = HTTP_GET, .handler = pv_http_emu };
    httpd_register_uri_handler(pv_httpd, &u_set);
    httpd_register_uri_handler(pv_httpd, &u_stop);
    httpd_register_uri_handler(pv_httpd, &u_emu);
}

static void lux_task(void *a)
{
    while (!wifi_up) vTaskDelay(pdMS_TO_TICKS(1000));
    uint32_t posted_gen = 0;
    for (;;) {
        vTaskDelay(pdMS_TO_TICKS(500));
        taskENTER_CRITICAL(&lux_mux);
        uint32_t gen = lux_gen;
        int count = lux_count;
        lux_shade_t snap[LUX_MAX];
        memcpy(snap, lux_tbl, sizeof(lux_shade_t) * count);
        taskEXIT_CRITICAL(&lux_mux);
        if (!wifi_up || gen == posted_gen || count == 0) continue;
        char *json = malloc(2048);
        if (!json) continue;
        int k = snprintf(json, 2048, "{\"luxaflex\":[");
        for (int i = 0; i < count; i++) {
            k += snprintf(json + k, 2048 - k,
                          "%s{\"name\":\"%s\",\"addr\":\"%02x%02x%02x%02x%02x%02x\","
                          "\"home\":%u,\"type\":%u,\"pos1\":%u.%u,\"pos2\":%u.%u,"
                          "\"pos3\":%u,\"tilt\":%u,\"bat\":%u,\"flags\":%u,\"rssi\":%d}",
                          i ? "," : "", snap[i].name,
                          snap[i].addr[0], snap[i].addr[1], snap[i].addr[2],
                          snap[i].addr[3], snap[i].addr[4], snap[i].addr[5],
                          snap[i].home_id, snap[i].type_id,
                          snap[i].pos1 / 10, snap[i].pos1 % 10,
                          snap[i].pos2 / 10, snap[i].pos2 % 10,
                          snap[i].pos3, snap[i].tilt, snap[i].battery, snap[i].flags, snap[i].rssi);
        }
        int cmd_age = pv_last_cmd_us ? (int)((esp_timer_get_time() - pv_last_cmd_us) / 1000) : -1;
        snprintf(json + k, 2048 - k, "],\"cmd_age_ms\":%d}", cmd_age);
        if (ha_http_post("luxaflex", json)) posted_gen = gen;
        free(json);
    }
}
#endif

static void send_task(void *a)
{
    int s = socket(AF_INET, SOCK_DGRAM, 0);
    update_sink_addrs();
    stat_sock = s;

    rxf_t f;
    uint8_t pkt[32 + 127];
    for (;;) {
        crumb[0] = 1;
        if (xQueueReceive(q, &f, portMAX_DELAY) != pdTRUE) continue;
        crumb[0] = 2;
        led_rx = true;
        if (f.ch == cur_ch) hub_handle(&f);
#ifdef HA_ENABLED
        if (f.ch == cur_ch) { ha_last_flap_us = esp_timer_get_time(); ha_last_rssi = f.rssi; ha_seen++; }
#endif
        crumb[0] = 3;
        if (link_uart_ok) {
            char z[2 * 127 + 1];
            int k = 0;
            for (int i = 0; i < f.len && i < 127; i++) k += snprintf(z + k, sizeof z - k, "%02x", f.d[i]);
            link_out("Z ", z, k, false);
        }
        if (!wifi_up) continue;

        memcpy(pkt, "EX", 2);
        pkt[2] = 2;
        pkt[3] = 1;
        pkt[4] = f.ch;
        pkt[5] = 0;
        pkt[6] = 1;
        pkt[7] = 1;
        pkt[8] = 0xff;
        uint64_t us = f.ts;
        uint32_t sec = us / 1000000 + 0x83AA7E80u;
        uint32_t frac = (uint32_t)(((us % 1000000) << 32) / 1000000);
        pkt[9] = sec >> 24; pkt[10] = sec >> 16; pkt[11] = sec >> 8; pkt[12] = sec;
        pkt[13] = frac >> 24; pkt[14] = frac >> 16; pkt[15] = frac >> 8; pkt[16] = frac;
        zseq++;
        pkt[17] = zseq >> 24; pkt[18] = zseq >> 16; pkt[19] = zseq >> 8; pkt[20] = zseq;
        memset(pkt + 21, 0, 10);
        pkt[28] = (uint8_t)f.rssi;
        pkt[31] = f.len;
        memcpy(pkt + 32, f.d, f.len);
        crumb[0] = 4;
        sendto(s, pkt, 32 + f.len, MSG_DONTWAIT, (struct sockaddr *)&zep_to, sizeof(zep_to));
        crumb[0] = 5;
    }
}

static void stat_msg(int s, struct sockaddr_in *to)
{
    char b[400];
    int n = snprintf(b, sizeof b, "STAT up=%d hop=%d dwell=%u cur=%u total=%u dropped=%u |",
                     wifi_up, hopping, (unsigned)dwell_ms, cur_ch, (unsigned)total, (unsigned)dropped);
    for (int c = 11; c <= 26; c++) n += snprintf(b + n, sizeof b - n, " %d:%u", c, (unsigned)per_ch[c]);
    if (n > (int)sizeof b - 1) n = (int)sizeof b - 1;
    link_out("S ", b, n, false);
    if (wifi_up) sendto(s, b, n, 0, (struct sockaddr *)to, sizeof *to);
}

static volatile uint32_t hb;

static int http_get(const char *host, int port, const char *path, int (*body_cb)(const char *, int, void *), void *ctx)
{
    int s = socket(AF_INET, SOCK_STREAM, 0), got = -1;
    struct sockaddr_in to = { .sin_family = AF_INET, .sin_port = htons(port) };
    inet_pton(AF_INET, host, &to.sin_addr);
    struct timeval tv = { .tv_sec = 15 };
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    if (connect(s, (struct sockaddr *)&to, sizeof to) == 0) {
        char req[160];
        int n = snprintf(req, sizeof req, "GET %s HTTP/1.0\r\nHost: %s\r\n\r\n", path, host);
        send(s, req, n, 0);
        static char buf[1460];
        int st = 0, ok2 = 0, pos = 0;
        got = 0;
        char sig[10];
        while ((n = recv(s, buf, sizeof buf, 0)) > 0) {
            int i = 0;
            for (; st < 4 && i < n; i++) {
                if (pos < 10) sig[pos] = buf[i];
                pos++;
                char want = (st & 1) ? '\n' : '\r';
                st = (buf[i] == want) ? st + 1 : (buf[i] == '\r' ? 1 : 0);
            }
            if (st < 4) continue;
            if (!ok2) {
                if (pos < 10 || strncmp(sig, "HTTP/1.", 7) || sig[9] != '2') { got = -1; break; }
                ok2 = 1;
            }
            if (n - i > 0 && body_cb(buf + i, n - i, ctx) != 0) { got = -1; break; }
            got += n - i;
        }
    }
    close(s);
    return got;
}

static int ota_write_cb(const char *p, int n, void *ctx)
{
    return esp_ota_write(*(esp_ota_handle_t *)ctx, p, n) == ESP_OK ? 0 : -1;
}

static int ver_cb(const char *p, int n, void *ctx)
{
    char *v = ctx;
    int l = strlen(v);
    if (l + n > 31) n = 31 - l;
    memcpy(v + l, p, n);
    v[l + n] = 0;
    return 0;
}

static void ota_pull(const char *host, int port, const char *path, bool skip_if_same_ver)
{
    const esp_partition_t *part = esp_ota_get_next_update_partition(NULL);
    esp_ota_handle_t h = 0;
    if (!part || esp_ota_begin(part, OTA_SIZE_UNKNOWN, &h) != ESP_OK) return;
    int got = http_get(host, port, path, ota_write_cb, &h);
    ESP_LOGW(TAG, "OTA got %d bytes", got);
    if (got > 100000 && esp_ota_end(h) == ESP_OK) {
        esp_app_desc_t new_desc;
        if (skip_if_same_ver && esp_ota_get_partition_description(part, &new_desc) == ESP_OK &&
            strcmp(new_desc.version, esp_app_get_description()->version) == 0) {
            ESP_LOGW(TAG, "OTA image version '%s' matches running app — skipping reboot to prevent loop", new_desc.version);
            return;
        }
        if (esp_ota_set_boot_partition(part) == ESP_OK) {
            ESP_LOGW(TAG, "OTA ok, restarting");
            esp_restart();
        }
        return;
    }
    esp_ota_abort(h);
}

static void ota_task(void *a)
{
    char *url = a, host[16], path[64];
    int port = 0;
    if (sscanf(url, "http://%15[^:]:%d%63s", host, &port, path) == 3) ota_pull(host, port, path, false);
    free(url);
    vTaskDelete(NULL);
}

static void boot_ota_check(void)
{
    char v[32] = "";
    int n = http_get(g_cfg.sink_ip, g_cfg.ota_port, "/ver.txt", ver_cb, v);
    while (n > 0 && strlen(v) > 0 && (v[strlen(v) - 1] == '\n' || v[strlen(v) - 1] == '\r' || v[strlen(v) - 1] == ' ')) {
        v[strlen(v) - 1] = 0;
    }
    const char *mine = esp_app_get_description()->version;
    hub_log_str(n > 0 ? (strcmp(v, mine) ? "ota-newer " : "ota-current ") : "ota-nocontact ", mine);
    if (n > 0 && strcmp(v, mine)) ota_pull(g_cfg.sink_ip, g_cfg.ota_port, "/sureflap_hub.bin", true);
}

static const char *parse_token(const char *p, char *out, size_t max_len)
{
    while (*p == ' ' || *p == '\t') p++;
    if (!*p) { out[0] = '\0'; return NULL; }
    size_t i = 0;
    if (*p == '"') {
        p++;
        while (*p && *p != '"') {
            if (*p == '\\' && p[1]) p++;
            if (i + 1 < max_len) out[i++] = *p;
            p++;
        }
        if (*p == '"') p++;
    } else {
        while (*p && *p != ' ' && *p != '\t') {
            if (i + 1 < max_len) out[i++] = *p;
            p++;
        }
    }
    out[i] = '\0';
    return p;
}

static SemaphoreHandle_t cmd_lock;

// One command line, from UDP, the wired link or the USB console.
static void handle_cmd(char *b)
{
    int n = strlen(b);
    while (n > 0 && (b[n - 1] == '\n' || b[n - 1] == '\r' || b[n - 1] == ' ')) b[--n] = 0;
    if (n == 0) return;
    xSemaphoreTake(cmd_lock, portMAX_DELAY);
    unsigned v;
    if (sscanf(b, "lock %u", &v) == 1 && v >= 11 && v <= 26) {
        hopping = false;
        set_ch(v);
    } else if (sscanf(b, "hop %u", &v) == 1) {
        dwell_ms = v < 200 ? 200 : v;
        hopping = true;
    } else if (!strncmp(b, "kb ", 3)) {
        int i = 0, x = 0;
        if (sscanf(b + 3, "%d %d", &i, &x) == 2 && i >= 0 && i < 12) {
            kb[i] = x;
            char t[72];
            snprintf(t, sizeof t, "%d,%d,%d,%d,%d,%d,%d,%d,%d,%d,%d,%d",
                     kb[0], kb[1], kb[2], kb[3], kb[4], kb[5], kb[6], kb[7], kb[8], kb[9], kb[10], kb[11]);
            hub_log_str("knobs ", t);
        }
    } else if (!strncmp(b, "setlock ", 8)) {
        char arg[32] = "";
        unsigned op = 0x02;
        int retries = 3;
        if (sscanf(b + 8, "%31s %x %d", arg, &op, &retries) >= 1) {
            int mode = -1;
            if (isdigit((unsigned char)arg[0])) mode = atoi(arg);
            else if (!strcasecmp(arg, "unlocked") || !strcasecmp(arg, "open")) mode = 0;
            else if (!strcasecmp(arg, "keepin") || !strcasecmp(arg, "keep_in") || !strcasecmp(arg, "in")) mode = 1;
            else if (!strcasecmp(arg, "keepout") || !strcasecmp(arg, "keep_out") || !strcasecmp(arg, "out")) mode = 2;
            else if (!strcasecmp(arg, "locked") || !strcasecmp(arg, "both")) mode = 3;
            else if (!strcasecmp(arg, "curfew")) mode = 4;
            if (mode >= 0 && mode <= 4) queue_writereg1(36, (uint8_t)mode, (uint8_t)op, retries);
            else hub_log_str("cmd-err ", "bad setlock mode");
        }
    } else if (!strncmp(b, "writereg ", 9)) {
        unsigned reg = 0, val = 0, op = 0x02;
        int retries = 3;
        if (sscanf(b + 9, "%u %i %x %d", &reg, (int *)&val, &op, &retries) >= 2 && reg <= 0xffff && val <= 0xff) {
            queue_writereg1((uint16_t)reg, (uint8_t)val, (uint8_t)op, retries);
        } else {
            hub_log_str("cmd-err ", "usage: writereg <reg> <val> [op_hex] [retries]");
        }
    } else if (!strncmp(b, "txraw ", 6)) {
        char hex[140] = "";
        int retries = 2;
        if (sscanf(b + 6, "%139s %d", hex, &retries) >= 1) {
            uint8_t raw[64];
            int rlen = parse_hex_bytes(hex, raw, sizeof raw);
            if (rlen >= 2) {
                taskENTER_CRITICAL(&cmd_mux);
                memcpy(cmd_buf, raw, rlen);
                cmd_len = rlen;
                cmd_retries = retries > 0 ? retries : 1;
                cmd_auto_seq = (raw[0] == 0x01 && raw[1] == 0x00);
                cmd_waiting_ack = false;
                taskEXIT_CRITICAL(&cmd_mux);
                hub_log("cmd-queued ", raw, rlen);
            } else {
                hub_log_str("cmd-err ", "bad txraw hex");
            }
        }
    } else if (!strncmp(b, "setkey ", 7)) {
        char h1[16] = "", h2[32] = "", h3[8] = "";
        if (sscanf(b + 7, "%15s %31s %7s", h1, h2, h3) == 3) {
            uint8_t th[2], tk[8], tc[1];
            if (parse_hex_bytes(h1, th, 2) == 2 && parse_hex_bytes(h2, tk, 8) == 8 && parse_hex_bytes(h3, tc, 1) == 1) {
                taskENTER_CRITICAL(&cmd_mux);
                sess_hdr[0] = th[0]; sess_hdr[1] = th[1];
                memcpy(sess_k + 4, tk, 8);
                sess_chk12 = tc[0];
                sess_valid = true;
                taskEXIT_CRITICAL(&cmd_mux);
                log_key_state();
            }
        }
    } else if (!strncmp(b, "getkey", 6)) {
        log_key_state();
    } else if (!strncmp(b, "cancel", 6)) {
        taskENTER_CRITICAL(&cmd_mux);
        cmd_retries = 0;
        cmd_waiting_ack = false;
        taskEXIT_CRITICAL(&cmd_mux);
        hub_log_str("cmd ", "cancelled");
    } else if (!strncmp(b, "sink ", 5)) {
        char ip[20] = "";
        struct in_addr tmp;
        if (sscanf(b + 5, "%19s", ip) == 1 && inet_pton(AF_INET, ip, &tmp) == 1) {
            strncpy(g_cfg.sink_ip, ip, sizeof(g_cfg.sink_ip) - 1);
            cfg_save();
            update_sink_addrs();
            hub_log_str("sink ", g_cfg.sink_ip);
        }
    } else if (!strncmp(b, "wifi ", 5)) {
        char ssid[33] = "", pass[65] = "";
        const char *rest = parse_token(b + 5, ssid, sizeof ssid);
        if (rest && ssid[0]) {
            parse_token(rest, pass, sizeof pass);
            strncpy(g_cfg.wifi5_ssid, ssid, sizeof(g_cfg.wifi5_ssid) - 1);
            strncpy(g_cfg.wifi5_pass, pass, sizeof(g_cfg.wifi5_pass) - 1);
            strncpy(g_cfg.wifi2_ssid, ssid, sizeof(g_cfg.wifi2_ssid) - 1);
            strncpy(g_cfg.wifi2_pass, pass, sizeof(g_cfg.wifi2_pass) - 1);
            cfg_save();
            hub_log_str("wifi-saved ", g_cfg.wifi5_ssid);
            vTaskDelay(pdMS_TO_TICKS(500));
            esp_restart();
        }
    } else if (!strcmp(b, "factoryreset")) {
        nvs_handle_t nh;
        if (nvs_open(NVS_NS, NVS_READWRITE, &nh) == ESP_OK) {
            nvs_erase_all(nh);
            nvs_commit(nh);
            nvs_close(nh);
        }
        hub_log_str("cfg ", "erased-rebooting");
        vTaskDelay(pdMS_TO_TICKS(500));
        esp_restart();
    } else if (!strncmp(b, "ota http://", 11)) {
        char expected[48];
        snprintf(expected, sizeof expected, "ota http://%s:", g_cfg.sink_ip);
        if (!strncmp(b, expected, strlen(expected))) {
            xTaskCreate(ota_task, "ota", 8192, strdup(b + 4), 5, NULL);
        }
#ifdef HA_ENABLED
    } else if (!strncmp(b, "pv_emu", 6)) {
        const char *a = b + 6;
        while (*a == ' ') a++;
        if (!strcmp(a, "on") || !strcmp(a, "start")) {
            pv_emu_active = true;
            pv_emu_start_us = esp_timer_get_time();
            hub_log_str("pv_emu ", "enable requested (adopt myPVcover in PowerView app)");
        } else if (!strcmp(a, "off") || !strcmp(a, "stop")) {
            pv_emu_active = false;
            hub_log_str("pv_emu ", "disable requested (delete myPVcover from app)");
        } else if (!strcmp(a, "status") || !*a) {
            char t[64];
            snprintf(t, sizeof t, "active=%d running=%d", pv_emu_active, pv_emu_running);
            hub_log_str("pv_emu ", t);
        } else {
            hub_log_str("cmd-err ", "pv_emu on|off|status");
        }
    } else if (!strncmp(b, "pv_set ", 7)) {
        double v1 = -1, v2 = -1;
        if (sscanf(b + 7, "%lf %lf", &v1, &v2) == 2 && v1 >= 0 && v1 <= 100 && v2 >= 0 && v2 <= 100) {
            int p1 = (int)(v1 * 10 + 0.5), p2 = (int)(v2 * 10 + 0.5);
            if (pv_ctrl_busy) {
                pv_ctrl_next_cmd = 1; pv_ctrl_next_p1 = p1; pv_ctrl_next_p2 = p2;
                hub_log_str("pv_ctrl ", "queued next");
            } else {
                pv_ctrl_p1 = p1; pv_ctrl_p2 = p2;
                pv_ctrl_req_cmd = 1; pv_ctrl_busy = true;
                hub_log_str("pv_ctrl ", "queued set");
            }
        } else hub_log_str("cmd-err ", "pv_set <pos1 0-100> <pos2 0-100>");
    } else if (!strcmp(b, "pv_stop")) {
        if (pv_ctrl_busy) {
            pv_ctrl_next_cmd = 2; hub_log_str("pv_ctrl ", "queued stop");
        } else { pv_ctrl_req_cmd = 2; pv_ctrl_busy = true; hub_log_str("pv_ctrl ", "queued stop"); }
    } else if (!strcmp(b, "getpvkey")) {
        uint8_t k[16]; size_t l = sizeof(k); nvs_handle_t h;
        if (nvs_open(NVS_NS, NVS_READONLY, &h) == ESP_OK) {
            if (nvs_get_blob(h, "pvkey", k, &l) == ESP_OK && l == 16) {
                char hex[33];
                for (int i = 0; i < 16; i++) snprintf(hex + i * 2, 3, "%02x", k[i]);
                hub_log_str("pvkey ", hex);
            } else {
                hub_log_str("pvkey ", "none");
            }
            nvs_close(h);
        } else {
            hub_log_str("pvkey ", "none");
        }
#endif
    } else if (!strncmp(b, "link ", 5)) {
        int want = !strcmp(b + 5, "uart") ? 1 : !strcmp(b + 5, "wifi") ? 0 : -1;
        if (want < 0) {
            hub_log_str("cmd-err ", "usage: link uart|wifi");
        } else {
            nvs_handle_t nh;
            if (nvs_open(NVS_NS, NVS_READWRITE, &nh) == ESP_OK) {
                nvs_set_u8(nh, "link", (uint8_t)want);
                nvs_commit(nh);
                nvs_close(nh);
            }
            hub_log_str("link-saved ", want ? "uart, rebooting with Wi-Fi off" : "wifi, rebooting");
            vTaskDelay(pdMS_TO_TICKS(500));
            esp_restart();
        }
    } else {
        hub_log_str("cmd-err ", "unknown command");
    }
    xSemaphoreGive(cmd_lock);
}

static void ctrl_task(void *a)
{
    int s = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in me = { .sin_family = AF_INET, .sin_port = htons(CTRL_PORT), .sin_addr.s_addr = htonl(INADDR_ANY) };
    bind(s, (struct sockaddr *)&me, sizeof me);
    struct timeval tv = { .tv_sec = 10 };
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);

    char b[200];
    for (;;) {
        crumb[1] = 1;
        int n = s >= 0 ? recvfrom(s, b, sizeof b - 1, 0, NULL, NULL) : -1;
        crumb[1] = 2;
        if (n > 0) {
            b[n] = 0;
            handle_cmd(b);
        } else if (s < 0) {
            vTaskDelay(pdMS_TO_TICKS(10000));   // no socket: keep the 10 s heartbeat
        }
        hb++;
        crumb[1] = 3;
        stat_msg(s, &stat_to);
        crumb[1] = 4;
    }
}

// Collect bytes into lines and run each line as a command.
static void feed_line(char *line, int *len, int cap, char c)
{
    if (c == '\n' || c == '\r') {
        if (*len > 0) { line[*len] = 0; handle_cmd(line); }
        *len = 0;
    } else if (*len < cap - 1) {
        line[(*len)++] = c;
    }
}

static void link_uart_rx_task(void *a)
{
    char line[200];
    int len = 0;
    uint8_t buf[64];
    for (;;) {
        int n = uart_read_bytes(LINK_UART, buf, sizeof buf, pdMS_TO_TICKS(1000));
        for (int i = 0; i < n; i++) feed_line(line, &len, sizeof line, (char)buf[i]);
    }
}

// Native USB console input. Non-blocking: the IDF VFS read then returns at once.
static void usb_rx_task(void *a)
{
    char line[200];
    int len = 0;
    char buf[64];
    int fd = fileno(stdin);
    fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) | O_NONBLOCK);
    for (;;) {
        int n = read(fd, buf, sizeof buf);
        for (int i = 0; i < n; i++) feed_line(line, &len, sizeof line, buf[i]);
        vTaskDelay(pdMS_TO_TICKS(50));
    }
}

static void link_start(void)
{
    const uart_config_t uc = {
        .baud_rate = LINK_BAUD,
        .data_bits = UART_DATA_8_BITS,
        .parity = UART_PARITY_DISABLE,
        .stop_bits = UART_STOP_BITS_1,
        .flow_ctrl = UART_HW_FLOWCTRL_DISABLE,
        .source_clk = UART_SCLK_DEFAULT,
    };
    if (uart_driver_install(LINK_UART, 1024, 8192, 0, NULL, 0) == ESP_OK &&
        uart_param_config(LINK_UART, &uc) == ESP_OK &&
        uart_set_pin(LINK_UART, LINK_UART_TX, LINK_UART_RX, UART_PIN_NO_CHANGE, UART_PIN_NO_CHANGE) == ESP_OK) {
        link_uart_ok = true;
        xTaskCreate(link_uart_rx_task, "link_rx", 4096, NULL, 4, NULL);
    } else {
        ESP_LOGE(TAG, "wired link: UART0 setup failed");
    }
    xTaskCreate(usb_rx_task, "usb_rx", 4096, NULL, 1, NULL);
}

static void wd_task(void *a)
{
    int down = 0, told = 0;
    esp_task_wdt_add(NULL);
    for (;;) {
        esp_task_wdt_reset();
        crumb[2] = 1;
        vTaskDelay(pdMS_TO_TICKS(5000));
        if (link_uart) {
            // Wired link mode: no Wi-Fi to wait for.
            static int run;
            run += 5;
            start_154();
            if (run == 20) { esp_ota_mark_app_valid_cancel_rollback(); fail5 = 0; }
        }
        if ((wifi_up || link_uart) && !told) {
            told = 1;
            hub_log_str("link ", link_uart ? "uart (Wi-Fi off)" : "wifi");
            uint8_t r = (uint8_t)esp_reset_reason();
            hub_log("boot-reset-reason ", &r, 1);
            hub_log("boot-crumbs ", prev_crumb, 4);
            hub_log("prev-wifi-disc ", prev_disc, 2);
            hub_log_str("band ", use5g ? "5GHz" : "2.4GHz");
            hub_log_str("ver ", esp_app_get_description()->version);
            log_key_state();
        }
        static uint32_t last_hb;
        static int stuck;
        if (hb != last_hb) { last_hb = hb; stuck = 0; }
        else if ((stuck += 5) >= 90) { crumb[3] = 2; esp_restart(); }

        down = wifi_up ? 0 : down + 5;
        static int up, checked;
        up = wifi_up ? up + 5 : 0;
        if (up >= 10 && !checked) {
            checked = 1;
            esp_task_wdt_delete(NULL);
            boot_ota_check();
            esp_task_wdt_add(NULL);
        }
        if (up > 60 && up % 120 == 0) {
            if (!use5g) { radio_cmd = 1; vTaskDelay(pdMS_TO_TICKS(700)); }
            esp_task_wdt_delete(NULL);
            boot_ota_check();
            esp_task_wdt_add(NULL);
            if (!use5g) radio_cmd = 2;
        }
        if (up >= 10 && radio_paused) radio_cmd = 2;
        if (up >= 10) start_154();
        if (up == 20) { esp_ota_mark_app_valid_cancel_rollback(); fail5 = 0; }
        if (!link_uart && down >= (use5g ? 90 : 180)) {
            crumb[3] = 1;
            if (fail5 < 250) fail5++;
            esp_restart();
        }
    }
}

void app_main(void)
{
    if (fail5_magic != 0xA5 || esp_reset_reason() != ESP_RST_SW) {
        fail5 = 0;
        fail5_magic = 0xA5;
    }
    use5g = false;  // ESP32-C6 has no 5 GHz radio
    memcpy(prev_disc, (const void *)&disc_last, 1);
    prev_disc[1] = disc_cnt;
    disc_last = 0;
    disc_cnt = 0;
    memcpy(prev_crumb, (const void *)crumb, 4);
    memset((void *)crumb, 0, 4);
    if (esp_reset_reason() != ESP_RST_SW) memset(prev_crumb, 0, 4);

    esp_err_t ret = nvs_flash_init();
    if (ret == ESP_ERR_NVS_NO_FREE_PAGES || ret == ESP_ERR_NVS_NEW_VERSION_FOUND) {
        ESP_ERROR_CHECK(nvs_flash_erase());
        ret = nvs_flash_init();
    }
    ESP_ERROR_CHECK(ret);

    nvs_handle_t lh;
    uint8_t lv = 0;
    if (nvs_open(NVS_NS, NVS_READONLY, &lh) == ESP_OK) {
        nvs_get_u8(lh, "link", &lv);
        nvs_close(lh);
    }
    link_uart = (lv == 1);
#ifdef HA_ENABLED
    link_uart = false;   // standalone build runs Wi-Fi
#endif
    cmd_lock = xSemaphoreCreateMutex();
    link_start();

    status_led_start();
    cfg_load();
    memcpy(hub_mac, g_cfg.hub_mac, 8);
    if (!link_uart && !cfg_is_ready()) {
        run_setup_portal(0);
    }
    // Recovery guard: after 2x 5 GHz + 1x 2.4 GHz failed boot cycles, open setup portal for 5 min
    // so mistyped Wi-Fi credentials can be fixed without USB, while still auto-retrying after outages.
    if (!link_uart && fail5 >= 3) {
        fail5 = 0;
        run_setup_portal(300);
    }

    q = xQueueCreate(64, sizeof(rxf_t));
    if (link_uart) {
        // No Wi-Fi: the 802.15.4 radio has the antenna to itself and listens full-time.
        // lwIP still runs (no interface) so the UDP control task idles harmlessly.
        ESP_ERROR_CHECK(esp_netif_init());
        ESP_ERROR_CHECK(esp_event_loop_create_default());
        kb[6] = 0;
        led_wifi = true;   // green heartbeat: the wired link is the "network"
        ESP_LOGW(TAG, "link uart: Wi-Fi off, wired link on UART0 %d baud", LINK_BAUD);
    } else {
        wifi_start();
    }
    xTaskCreate(send_task, "send", 8192, NULL, 6, NULL);
#ifdef HA_ENABLED
    ha_http_lock = xSemaphoreCreateMutex();
    ha_q = xQueueCreate(16, sizeof(ha_ev_t));
    ha_rawq = xQueueCreate(16, sizeof(ha_raw_t));
    xTaskCreate(ha_task, "ha_push", 8192, NULL, 4, NULL);
    xTaskCreate(lux_scan_task, "lux_scan", 4096, NULL, 3, NULL);
    xTaskCreate(lux_task, "lux_ble", 8192, NULL, 3, NULL);
    xTaskCreate(pv_ctrl_task, "pv_ctrl", 6144, NULL, 4, NULL);
    pv_http_start();
#endif
    xTaskCreate(ctrl_task, "ctrl", 6144, NULL, 4, NULL);
    xTaskCreate(wd_task, "wd", 4096, NULL, 3, NULL);
    xTaskCreate(radio_task, "radio", 3072, NULL, 4, NULL);
}
