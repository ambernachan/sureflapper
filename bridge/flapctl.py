#!/usr/bin/env python3
"""CLI utility for controlling a SureFlap Pet Door Connect via the ESP32-C5 local hub.

Examples:
  ./flapctl.py lock keepin
  ./flapctl.py lock curfew
  ./flapctl.py curfew 18:30 06:00 --enable
  ./flapctl.py synctime
  ./flapctl.py writereg 520 18
"""

import argparse
import datetime
import json
import os
import socket
import sys
import time


def send_udp(ip: str, port: int, cmd: str) -> None:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.sendto(cmd.encode(), (ip, port))
    print(f"-> {ip}:{port}  {cmd}")


def parse_hhmm(s: str):
    parts = s.strip().split(":")
    if len(parts) != 2:
        raise ValueError(f"Expected HH:MM, got {s!r}")
    h, m = int(parts[0]), int(parts[1])
    if not (0 <= h <= 23 and 0 <= m <= 59):
        raise ValueError(f"Invalid time {s!r}")
    return h, m


def _ago(ts: float) -> str:
    s = int(time.time() - ts)
    if s < 120:
        return f"{s} s ago"
    if s < 7200:
        return f"{s // 60} min ago"
    return f"{s // 3600} h ago"


def print_status(state: dict) -> None:
    """Human-readable summary of the bridge's state.json."""
    seen = state.get("flap_last_seen")
    if seen:
        ok = time.time() - seen < 90
        print(f"Flap:        {'connected' if ok else 'NOT HEARD'} (last check-in {_ago(seen)})")
    else:
        print("Flap:        no check-ins recorded yet")
    print(f"Hub IP:      {state.get('esp32_ip') or 'unknown'}  (firmware {state.get('esp_fw_ver', '?')})")
    print(f"Lock mode:   {state.get('lock_mode') or 'unknown (not decoded yet)'}")
    bat = state.get("battery")
    if bat:
        print(f"Battery:     {bat.get('volts')} V at {bat.get('time')}")
    else:
        print("Battery:     unknown (not decoded yet)")
    loc, since = state.get("location", {}), state.get("since", {})
    if loc:
        print("Pets:")
        for pet in sorted(loc):
            print(f"  {pet:<12} {loc[pet]:<8} since {since.get(pet, '?')}")
    else:
        print("Pets:        no movements recorded yet")
    ev = state.get("last_event")
    if ev:
        print(f"Last event:  {ev.get('pet')} {ev.get('direction')} at {ev.get('time')}")
    sessions = state.get("flapframes", {})
    if sessions:
        hdr = state.get("flapframes_active") or max(sessions, key=lambda h: len(sessions[h].get("k", {})))
        k = sessions[hdr].get("k", {})
        learned = [name for name, pos in (("type/counter", "7"), ("chip", "25"), ("direction", "23")) if pos in k]
        print(f"Decoder:     session {hdr}, {len(k)} key bytes ({', '.join(learned) or 'none'})")


def main():
    ap = argparse.ArgumentParser(description="Control SureFlap Pet Door via ESP32-C5 hub")
    ap.add_argument("-c", "--config", default=os.environ.get("SUREFLAP_CONFIG", "config.json"))
    ap.add_argument("--ip", help="Override ESP32 IP address")
    ap.add_argument("--port", type=int, help="Override ESP32 UDP control port (default 17755)")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_lock = sub.add_parser("lock", help="Set lock mode")
    p_lock.add_argument("mode", choices=["unlocked", "keepin", "keepout", "locked", "curfew", "0", "1", "2", "3", "4"])

    p_curf = sub.add_parser("curfew", help="Program onboard curfew schedule (HH:MM HH:MM)")
    p_curf.add_argument("lock_time", help="Time to lock pets in (HH:MM, 24h, e.g. 18:30)")
    p_curf.add_argument("unlock_time", help="Time pets may exit (HH:MM, 24h, e.g. 06:00)")
    p_curf.add_argument("--enable", action="store_true", help="Also switch flap into Curfew mode (reg 36 = 4)")
    p_curf.add_argument("--delay", type=float, default=7.0, help="Seconds between register writes (default 7s)")

    p_time = sub.add_parser("synctime", help="Sync flap internal clock (reg 34/35) to local host time")
    p_time.add_argument("--delay", type=float, default=7.0)

    p_wr = sub.add_parser("writereg", help="Write a single 1-byte Pet Door register")
    p_wr.add_argument("reg", type=int)
    p_wr.add_argument("val", type=lambda x: int(x, 0))

    sub.add_parser("getkey", help="Ask ESP32 to report its current session keystream")

    p_sink = sub.add_parser("sink", help="Change ESP32 bridge server IP at runtime (saved to NVS)")
    p_sink.add_argument("sink_ip", help="New bridge server IPv4 address")

    sub.add_parser("factoryreset", help="Erase ESP32 NVS config and reboot into SureFlap-Hub-Setup AP")

    sub.add_parser("status", help="Show flap, pets and decoder status from the bridge's state file")

    p_wifi = sub.add_parser("wifi", help="Switch the hub to another 2.4 GHz Wi-Fi network (it reboots)")
    p_wifi.add_argument("ssid")
    p_wifi.add_argument("password")

    p_link = sub.add_parser("link", help="Hub link: 'uart' (wired, Wi-Fi off) or 'wifi' (it reboots)")
    p_link.add_argument("mode", choices=["uart", "wifi"])

    args = ap.parse_args()
    cfg = {}
    if os.path.isfile(args.config):
        with open(args.config) as f:
            cfg = json.load(f)
    state = {}
    state_path = os.environ.get("STATE_FILE") or cfg.get("state_file", "./state.json")
    if os.path.isfile(state_path):
        with open(state_path) as f:
            state = json.load(f)
    if args.cmd == "status":
        if not state:
            sys.exit(f"No state file at {state_path}; is the bridge running with this config?")
        print_status(state)
        return
    # With the wired link the bridge forwards UDP commands from 127.0.0.1 to the serial port.
    wired = "127.0.0.1" if cfg.get("serial_port") else None
    ip = args.ip or os.environ.get("ESP32_IP") or wired or cfg.get("esp32_ip") or state.get("esp32_ip")
    port = args.port or int(cfg.get("esp32_ctrl_port", 17755))
    if not ip:
        sys.exit("Error: provide --ip, set ESP32_IP env var, or set esp32_ip in config.json")

    if args.cmd == "wifi":
        # Quote both so spaces survive the hub's tokenizer. The hub reboots on the
        # first copy that arrives; later copies are lost harmlessly.
        cmd = 'wifi "{}" "{}"'.format(args.ssid.replace('"', ''), args.password.replace('"', ''))
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        for _ in range(10):
            s.sendto(cmd.encode(), (ip, port))
            time.sleep(1.0)
        print(f"-> {ip}:{port}  wifi \"{args.ssid}\" (password hidden), sent 10x; the hub reboots onto it")
        return
    if args.cmd == "link":
        send_udp(ip, port, f"link {args.mode}")
        print("The hub saves this and reboots. For 'uart', run the bridge with serial_port set.")
        return
    if args.cmd == "lock":
        send_udp(ip, port, f"setlock {args.mode}")
    elif args.cmd == "getkey":
        send_udp(ip, port, "getkey")
    elif args.cmd == "sink":
        send_udp(ip, port, f"sink {args.sink_ip}")
    elif args.cmd == "factoryreset":
        send_udp(ip, port, "factoryreset")
    elif args.cmd == "writereg":
        send_udp(ip, port, f"writereg {args.reg} {args.val}")
    elif args.cmd == "synctime":
        now = datetime.datetime.now()
        send_udp(ip, port, f"writereg 34 {now.hour}")
        time.sleep(args.delay)
        send_udp(ip, port, f"writereg 35 {now.minute}")
        print(f"Synced flap clock to {now.strftime('%H:%M')}.")
    elif args.cmd == "curfew":
        lh, lm = parse_hhmm(args.lock_time)
        uh, um = parse_hhmm(args.unlock_time)
        steps = [
            (f"writereg 520 {lh}", f"From-Hour = {lh:02d}"),
            (f"writereg 521 {lm}", f"From-Min  = {lm:02d}"),
            (f"writereg 522 {uh}", f"To-Hour   = {uh:02d}"),
            (f"writereg 523 {um}", f"To-Min    = {um:02d}"),
        ]
        if args.enable:
            steps.append(("writereg 519 2", "CurfewState = ON (2)"))
            steps.append(("setlock curfew", "LockMode = Curfew (4)"))
        for i, (c, desc) in enumerate(steps):
            print(f"[{i+1}/{len(steps)}] {desc}")
            send_udp(ip, port, c)
            if i < len(steps) - 1:
                time.sleep(args.delay)
        print(f"Done. Curfew programmed to {lh:02d}:{lm:02d} -> {uh:02d}:{um:02d}.")


if __name__ == "__main__":
    main()
