idf_component_register(
    SRCS "main.c"
    INCLUDE_DIRS "."
    REQUIRES nvs_flash esp_wifi esp_netif esp_event ieee802154 lwip app_update esp_coex esp_timer esp_hw_support
             esp_driver_uart vfs espressif__led_strip esp_http_client esp-tls bt mbedtls esp_http_server
)
