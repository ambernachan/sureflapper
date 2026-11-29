# ESP32-C6 802.15.4 sniffer

A diagnostic tool, not part of the hub. Flash it to a second ESP32-C6 to
watch channel 15 (SureFlap uses 802.15.4 channel 15, PAN 0x3421) and see
both the flap and the hub on the air. It was used to find the pairing and
command timing documented in ../../ESP32-C6.md.

## Build and flash (ESP-IDF 5.5.x), on its own COM port
    idf.py -C tools/c6-sniffer set-target esp32c6 build
    idf.py -C tools/c6-sniffer -p COMx flash

## Read it
    python tools/c6-sniffer/read_sniffer.py COMx sniff.log

Each line: timestamp, channel, RSSI, length, raw frame hex, and a short
decode (frame type, addresses, payload). Type a channel number (11-26) +
Enter in the monitor to switch channel at runtime.
