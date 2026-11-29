# sureflapper: ESP32-C6 port of Unsure Hub

Based on https://github.com/simondo/unsure-hub (MIT), commit eaff496.

**Status (2026-11-29):** builds with ESP-IDF v5.5.6 and runs on an
ESP32-C6-DevKitC-1 (chip rev v0.0). A new SureFlap Microchip Cat Flap Connect
(iDSCF) pairs with it and checks in every ~5.6 s. Session key verification,
lock commands and long-term stability are **not tested yet**.

## Changes from upstream
- Firmware uses 2.4 GHz Wi-Fi only (the C6 has no 5 GHz radio).
- `OTA_ENABLED=false`: the supplied firmware images are for the ESP32-C5.
- **Reply delay (the pairing fix):** every 802.15.4 reply is sent 4 ms after
  the frame it answers (`HUB_REPLY_DELAY_HALF_MS`, runtime knob `kb 11 <n>`
  in 0.5 ms units). The flap only listens again a few ms after it transmits.
  The C6 answers in about 0.1 ms, so without the delay the flap ignores the
  beacon and later the association response. Hubs built on an MRF24J40 radio
  are naturally slower and do not need this.
- Always-on 802.15.4 receive by default (`kb[6] = 0`); upstream's timed
  receive windows were not used during testing.
- The 802.15.4 radio is woken again after a Wi-Fi reconnect.
- Status LED on the DevKitC-1 RGB LED (GPIO8): 3 white flashes at boot, blue
  blink in the setup portal, fast orange without Wi-Fi, short green blink
  every 3 s when connected, short cyan flash per received 802.15.4 frame.
- Pairing steps are logged on the USB console.

## How the cause was found
A second ESP32-C6 running a promiscuous 802.15.4 sniffer on channel 15
showed the flap's beacon requests (`07 2f`) and the hub's beacon about 1.5 ms
later, byte-identical to pethublocal's MRF24J40 hub. The flap ignored it.
With a 4 ms delay it sent an association request, then ignored the immediate
association response. With the delay on every reply it paired.
Ruled out: Wi-Fi sharing the radio (pairing also failed with Wi-Fi off),
association-permit bit, hub address byte order, beacon payload byte 01/02,
and transmit power (pairs at both 0 and +20 dBm).

## Build (ESP-IDF 5.5.x)
    cd firmware
    idf.py set-target esp32c6
    idf.py build flash monitor

Plug the board in through its **USB** port (the console is USB Serial/JTAG).
On this board, Wi-Fi often finds no networks after a reset over USB
(flashing, opening the monitor). Unplug and replug the board after flashing.

Then run the bridge from `bridge/`, for example with plain Python:
`python sureflap_bridge.py -c data/config.json`.
Enter a 2.4 GHz network in the setup portal (primary SSID; leave the fallback
empty). Do not use the web flasher.

## Pairing
1. Wait until the LED blinks green and the bridge shows status lines.
2. Press the flap's pairing button. A flap that already has a session keeps it
   (also across hub reboots) and does not re-pair on a button press; take its
   batteries out for ~10 s first. That resets the flap's clock and curfew.
3. The bridge log shows `beaconreq` → `assoc` → `start` → `online` every ~5.6 s.

## Known issues
- Commands from the bridge to the hub (UDP 17755) arrive unreliably on this
  setup even when ping works; sometimes only after many retries. The bridge
  uses the same path for `setkey` and lock commands. Not yet investigated.
- Weak Wi-Fi makes everything worse; a nearby 2.4 GHz access point helped.

## Warnings
- UDP control port 17755 does not authenticate senders.
- Do not rely on this as the only safeguard for a pet.
