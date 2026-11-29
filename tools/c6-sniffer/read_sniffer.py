"""Read the C6 sniffer over serial, show frames live and append them to a log file.

Usage: python read_sniffer.py COM10 [logfile]
Each frame line from the sniffer starts with "F"; this adds the PC time and a
short decode (frame type, addresses, first payload bytes).
"""
import sys
import time

import serial  # pyserial, included in the ESP-IDF Python environment

TYPES = {0: "BEACON", 1: "DATA", 2: "ACK", 3: "CMD"}


def decode(h):
    try:
        b = bytes.fromhex(h)
    except ValueError:
        return ""
    if len(b) < 3:
        return ""
    fcf = b[0] | (b[1] << 8)
    t = TYPES.get(fcf & 7, str(fcf & 7))
    panc, dam, sam = (fcf >> 6) & 1, (fcf >> 10) & 3, (fcf >> 14) & 3
    o = 3
    dst = src = ""
    if dam:
        o += 2
        n = 2 if dam == 2 else 8
        dst = b[o:o + n][::-1].hex(); o += n
    if sam:
        if not panc:
            o += 2
        n = 2 if sam == 2 else 8
        src = b[o:o + n][::-1].hex(); o += n
    pl = b[o:-2]
    return f"{t:6} src={src or '-':16} dst={dst or '-':16} pl={pl.hex()}"


def main():
    port = sys.argv[1]
    path = sys.argv[2] if len(sys.argv) > 2 else "sniff.log"
    s = serial.Serial(port, 115200, timeout=1)
    print(f"reading {port}, saving to {path}")
    with open(path, "a", buffering=1) as out:
        while True:
            line = s.readline().decode("utf-8", errors="replace").strip()
            if not line:
                continue
            ts = time.strftime("%H:%M:%S") + f".{int(time.time() * 1000) % 1000:03d}"
            if line.startswith("F "):
                parts = line.split()
                extra = decode(parts[-1]) if len(parts) >= 6 else ""
                msg = f"{ts} {line}  | {extra}"
            else:
                msg = f"{ts} {line}"
            print(msg)
            out.write(msg + "\n")


if __name__ == "__main__":
    main()
