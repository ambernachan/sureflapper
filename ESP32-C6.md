# sureflapper: ESP32-C6 port of Unsure Hub

Based on https://github.com/simondo/unsure-hub (MIT), commit eaff496.

**Status: not compiled and not tested on an ESP32-C6.**

## Changes
- Firmware uses 2.4 GHz Wi-Fi only (the C6 has no 5 GHz radio).
- Wi-Fi/802.15.4 software coexistence is enabled explicitly.
- `OTA_ENABLED=false`: the supplied firmware images are for the ESP32-C5.

## Build (ESP-IDF 5.5.x)
    cd firmware
    idf.py set-target esp32c6
    idf.py build flash monitor

Then from `bridge/`: `TZ=Europe/Amsterdam docker compose up -d`.
Enter a 2.4 GHz network in the setup portal. Do not use the web flasher.

## Warnings
- UDP control port 17755 does not authenticate senders.
- Do not rely on this as the only safeguard for a pet.
