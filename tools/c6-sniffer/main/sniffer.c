// Minimal IEEE 802.15.4 sniffer for ESP32-C6.
// Listens promiscuously on one channel and prints every frame as:
//   F <ms since boot> ch=<ch> rssi=<dBm> len=<n> <hex bytes incl. FCS>
// Change the channel at runtime by typing a number 11..26 + Enter.
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "freertos/queue.h"
#include "esp_ieee802154.h"
#include "esp_timer.h"
#include "nvs_flash.h"

#define DEFAULT_CHANNEL 15

typedef struct {
    int64_t us;
    uint8_t ch;
    int8_t rssi;
    uint8_t len;
    uint8_t d[127];
} frame_t;

static QueueHandle_t q;
static volatile uint32_t dropped;
static volatile uint8_t channel = DEFAULT_CHANNEL;

void IRAM_ATTR esp_ieee802154_receive_done(uint8_t *frame, esp_ieee802154_frame_info_t *info)
{
    frame_t f;
    f.us = esp_timer_get_time();
    f.ch = info->channel;
    f.rssi = info->rssi;
    f.len = frame[0] > 127 ? 127 : frame[0];
    memcpy(f.d, frame + 1, f.len);
    esp_ieee802154_receive_handle_done(frame);
    BaseType_t hp = pdFALSE;
    if (xQueueSendFromISR(q, &f, &hp) != pdTRUE) dropped++;
    if (hp) portYIELD_FROM_ISR();
}

static void print_task(void *a)
{
    frame_t f;
    char line[16 + 3 * 127 + 64];
    for (;;) {
        if (xQueueReceive(q, &f, portMAX_DELAY) != pdTRUE) continue;
        int k = snprintf(line, sizeof line, "F %lld ch=%u rssi=%d len=%u ",
                         (long long)(f.us / 1000), f.ch, f.rssi, f.len);
        for (int i = 0; i < f.len && k < (int)sizeof line - 3; i++)
            k += snprintf(line + k, sizeof line - k, "%02x", f.d[i]);
        puts(line);
        if (dropped) { printf("D dropped=%lu\n", (unsigned long)dropped); dropped = 0; }
    }
}

static void input_task(void *a)
{
    char buf[16];
    int n = 0;
    for (;;) {
        int c = getchar();
        if (c == EOF) { vTaskDelay(pdMS_TO_TICKS(50)); continue; }
        if (c == '\n' || c == '\r') {
            buf[n] = 0;
            int ch = atoi(buf);
            if (ch >= 11 && ch <= 26) {
                channel = ch;
                esp_ieee802154_set_channel(ch);
                esp_ieee802154_receive();
                printf("I channel %d\n", ch);
            }
            n = 0;
        } else if (n < (int)sizeof buf - 1) {
            buf[n++] = (char)c;
        }
    }
}

void app_main(void)
{
    esp_err_t r = nvs_flash_init();
    if (r == ESP_ERR_NVS_NO_FREE_PAGES || r == ESP_ERR_NVS_NEW_VERSION_FOUND) {
        nvs_flash_erase();
        nvs_flash_init();
    }
    q = xQueueCreate(64, sizeof(frame_t));
    ESP_ERROR_CHECK(esp_ieee802154_enable());
    ESP_ERROR_CHECK(esp_ieee802154_set_promiscuous(true));
    ESP_ERROR_CHECK(esp_ieee802154_set_rx_when_idle(true));
    ESP_ERROR_CHECK(esp_ieee802154_set_channel(channel));
    ESP_ERROR_CHECK(esp_ieee802154_receive());
    xTaskCreate(print_task, "print", 4096, NULL, 5, NULL);
    xTaskCreate(input_task, "input", 2048, NULL, 3, NULL);
    printf("I sniffer ready on channel %u (promiscuous)\n", channel);
}
