# sureflapper — local ESP32-C6 hub for the SureFlap Cat Flap Connect

A self-hosted, cloud-free replacement for the SureFlap / Sure Petcare **Connect Hub**, built on an
**ESP32-C6** (2.4 GHz Wi-Fi + IEEE 802.15.4 on a single radio) with a lightweight Python bridge.
It talks directly to a **SureFlap Microchip Cat Flap Connect** over 802.15.4 / MiWi — no cloud
account, no Sure Petcare hub, and no subscription.

> ### This is not "Unsure Hub"
> sureflapper began as a port of [**simondo/unsure-hub**](https://github.com/simondo/unsure-hub) —
> an ESP32-**C5** hub built and tested against *register-based* Cat Flaps — and has since diverged.
> It targets the **ESP32-C6** and the **newer, message-protocol firmware** (the pethublocal "`0x11`"
> layout) found in current Cat Flap Connect units, which **does not accept the register commands
> Unsure Hub relies on**. The original design and a large part of the protocol groundwork are the
> work of that project and of [**PetHubLocal**](https://github.com/plambrechtsen/pethublocal); this
> repository is an independent fork, not their project. See [Credits](#credits--license).

---

## Project status (honest)

This hub is a work in progress. What it can and cannot do **on the newer, message-protocol flap**:

| Capability | Status |
|---|---|
| Pair with the flap (no Sure Petcare hub needed) | ✅ Works — needs a 4 ms reply delay on the C6 |
| Read pet movements (which pet, chip, direction, in/out) | ✅ Works — decoded live |
| Reliable command delivery to the flap | ✅ Works over the wired UART link (Wi-Fi off) |
| Battery / lock-state readback | ⚠️ Partial / not decoded |
| **Lock modes, set-time, curfew** | ❌ **Not yet — see below** |

### Why lock control doesn't work yet (on this firmware generation)

The newer Cat Flap Connect only acts on **`0x11` message-protocol** commands — it *receives* the
register writes that Unsure Hub uses (they're MAC-acked) but **ignores** them. We confirmed this
directly: a register `SetTime` is delivered and the flap's clock never changes, while an `0x11`
"Get" command is acknowledged every time.

Building a valid `0x11` **lock** command needs four bytes of the flap's **per-session XOR keystream**
(frame positions 19–22, where the lock-state byte sits). The flap never transmits a predictable
value at those positions, so they **cannot be learned** from captured traffic — they can only be
**generated** from the hub's pairing secret, which lives in SureFlap's proprietary (Microchip PIC)
hub firmware. Extracting that derivation is an open reverse-engineering problem shared with the wider
community. Everything up to it — pairing, reading movements, and delivering commands the flap
acknowledges — works today.

> On **older, register-based** Cat Flap / Pet Door firmware (what Unsure Hub was built for), the
> inherited register lock / curfew / clock features still apply. This fork is focused on the newer
> flap, where that path is a dead end.

---

## Hardware

* An **ESP32-C6** dev board with 4 MB+ flash (e.g. ESP32-C6-DevKitC-1). The C6 has a single 2.4 GHz
  radio shared between Wi-Fi and 802.15.4 — see [Wired link](#the-wired-link-recommended) below.
* A **SureFlap Microchip Cat Flap Connect** (iDSCF). Pet Door Connect, feeders and Felaqua are
  untested and would likely need protocol work.
* A host on the same LAN, or just a USB cable, to run `bridge/sureflap_bridge.py` (Python 3.9+,
  stdlib only; `pyserial` for the wired link).

> [!WARNING]
> **Pet safety & disclaimer:** this is an independent, reverse-engineered, incomplete open-source
> project, **not affiliated with, endorsed by, or connected to Sure Petcare / SureFlap** (all
> product names and trademarks belong to their owners). Bugs, RF interference or power loss could
> cause a flap to lock a pet in or out unexpectedly. Never rely on this project as the sole
> safeguard for a pet, and keep the flap's own onboard controls as the real fallback.

---

## The wired link (recommended)

Because the C6 shares one antenna between Wi-Fi and 802.15.4, running both at once makes the hub miss
roughly two of every three check-ins and drop commands. The firmware therefore supports an
always-on **wired UART link**:

* `flapctl.py link uart` switches the hub to wired mode (it reboots with **Wi-Fi off**, so the
  802.15.4 radio has the antenna to itself and catches every check-in). `link wifi` switches back.
* Run the bridge against the serial port: `python sureflap_bridge.py -c data/config.json --serial COM11`
  (or set `"serial_port"` in the config). The hub emits `S <status>` / `Z <frame hex>` lines and
  reads one command per line; the same also works over the native USB console.

With the wired link, every flap check-in is received and commands reach the flap on the first try.
Full details — including the CP2102N driver setup — are in [`ESP32-C6.md`](ESP32-C6.md).

---

## Quick start

### 1. Build and flash the firmware

```bash
cd firmware
idf.py set-target esp32c6
idf.py -p <PORT> build flash monitor      # ESP-IDF v5.5+
```

On first boot the hub opens a `SureFlap-Hub-Setup` Wi-Fi AP at `http://192.168.4.1/` to enter your
2.4 GHz SSID/password and the bridge host IP (saved in NVS, kept across OTA). If you plan to use the
wired link you can skip the Wi-Fi setup and switch to `link uart` once the bridge is running.

### 2. Run the bridge

```bash
cd bridge
python sureflap_bridge.py -c data/config.json          # over Wi-Fi (UDP)
python sureflap_bridge.py -c data/config.json --serial COM11   # over the wired link
```

See [`bridge/config.example.json`](bridge/config.example.json). A Docker setup and an HTTP OTA/web
flasher are also included (`bridge/docker-compose.yml`), inherited from upstream.

### 3. Pair the flap

1. Wait until the status LED blinks green and the bridge logs check-ins.
2. Press the flap's pairing button. A flap that already has a session keeps it across hub reboots
   and reflashes; to force a fresh pair, pull its batteries for ~10 s first (this also resets the
   flap's clock and curfew).
3. The bridge shows `beaconreq` → `assoc` → `start` → periodic `online` check-ins.

### 4. Read movements

Movements are decoded live by [`bridge/flapframes.py`](bridge/flapframes.py) (pethublocal-layout
decoder) and shown as `EVENT: <pet> <direction>`; `flapctl.py status` prints a summary. Map chips
to pet names locally in `config.json` (`pets_by_chip`) — chip numbers are kept out of the repo.

---

## CLI (`bridge/flapctl.py`)

```bash
./flapctl.py status                 # flap, pets and decoder status
./flapctl.py link uart|wifi         # switch the hub link (it reboots)
./flapctl.py wifi "<ssid>" "<pw>"   # change the hub's 2.4 GHz network
```

> The `lock`, `curfew`, `synctime` and `writereg` subcommands use the **register protocol** inherited
> from Unsure Hub. On the newer message-protocol flap these are **delivered but ignored** (see
> [status](#project-status-honest)); they are only effective on older register-based firmware.

---

## Tools

* [`tools/c6-sniffer/`](tools/c6-sniffer) — a second ESP32-C6 as a passive channel-15 sniffer, for
  capturing both sides of the link to a pcap.

---

## Protocol documentation

* [`ESP32-C6.md`](ESP32-C6.md) — the C6 port: the pairing fix, the wired link, the message-protocol
  decoder, the command channel, and the known issues / open problems.
* [`docs/PROTOCOL.md`](docs/PROTOCOL.md) — the upstream register-protocol handshake, keystream
  auto-learning math, and register map (applies to register-based firmware).

---

## Credits & License

sureflapper is an independent fork of [**simondo/unsure-hub**](https://github.com/simondo/unsure-hub)
(the original ESP32-C5 hub and much of the firmware and bridge design) and builds on the protocol
reverse-engineering of [**PetHubLocal**](https://github.com/plambrechtsen/pethublocal). All SureFlap /
Sure Petcare product names and trademarks belong to their respective owners; this project is not
affiliated with or endorsed by them. Released under the [MIT License](LICENSE).
