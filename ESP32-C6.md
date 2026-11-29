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

## Wired link (UART, Wi-Fi off)
The C6 has one 2.4 GHz radio for Wi-Fi and 802.15.4. With Wi-Fi on, the hub
listens to the flap only in short timed windows and misses most check-ins, and
UDP commands get lost. The wired link avoids both:

1. Connect the board's **UART** port (CP2102N) to the bridge machine as well.
   On Windows, install the Silicon Labs CP210x driver if the port shows up as
   "CP2102N USB to UART Bridge Controller" with an error (code 28).
2. Install pyserial for the bridge: `pip install pyserial`.
3. Switch the hub: `python flapctl.py -c data/config.json link uart` (it reboots
   with Wi-Fi off; `link wifi` switches back, `factoryreset` also resets it).
4. Run the bridge on the port:
   `python sureflap_bridge.py -c data/config.json --serial COM11`
   (or set `"serial_port"` in the config). `flapctl` then sends its commands to
   the bridge on 127.0.0.1, which forwards them.

The link runs at 460800 baud, 8N1, on UART0 (GPIO16 TX, GPIO17 RX). The hub
sends `S <status line>` and `Z <frame hex>` lines and reads one command per line.
Status lines and commands also work on the native USB console, so the bridge
can use that port instead (`--serial COM9`) if there is no second cable.
Opening the port keeps DTR/RTS released, so it does not reset the hub.

## Pairing
1. Wait until the LED blinks green and the bridge shows status lines.
2. Press the flap's pairing button. A flap that already has a session keeps it
   (also across hub reboots) and does not re-pair on a button press; take its
   batteries out for ~10 s first. That resets the flap's clock and curfew.
3. The bridge log shows `beaconreq` → `assoc` → `start` → `online` every ~5.6 s.

## Known issues
- Over Wi-Fi, commands from the bridge to the hub (UDP 17755) arrive
  unreliably and the hub misses about 2 of 3 flap check-ins (timed RX windows
  for Wi-Fi coexistence). Use the wired link above.
- Weak Wi-Fi makes everything worse; a nearby 2.4 GHz access point helped.

## Warnings
- UDP control port 17755 does not authenticate senders. With the wired link
  the hub has no network, and the bridge's forwarder listens on 127.0.0.1 only.
- Do not rely on this as the only safeguard for a pet.
