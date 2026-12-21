#!/usr/bin/env python3
"""Tail the bridge log and push cat crossings to the Cloudflare /ingest endpoint,
so the web page shows live data WITHOUT modifying or restarting the bridge.

- Reads bridge/data/bridge.log, matches "EVENT: <pet> <direction> * HH:MM" lines.
- Pushes only real crossings (in / out) for named pets.
- Uses curl for the POST: this box's Python has a stale CA bundle that rejects the
  workers.dev cert, while curl uses the Windows cert store and works.
- Safe to stop/restart; backfills the most recent crossings on start, then follows.
"""
import json
import os
import re
import subprocess
import time
from datetime import datetime

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))  # repo root
SEC = os.path.join(ROOT, "cloud", ".secrets")
LOG = os.path.join(ROOT, "bridge", "data", "bridge.log")
URL = open(os.path.join(SEC, "worker-url.txt")).read().strip() + "/ingest"
SECRET = open(os.path.join(SEC, "ingest-token.txt")).read().strip()

EVENT_RE = re.compile(r"EVENT:\s+(.*?)\s+·\s+(\d\d):(\d\d)")
DIRS = ["tried to go out", "looked out", "looked in", "out", "in"]  # longest first


def parse(line):
    m = EVENT_RE.search(line)
    if not m:
        return None
    body = m.group(1).strip()
    for d in DIRS:
        if body == d or body.endswith(" " + d):
            pet = body[: len(body) - len(d)].strip() or "unknown"
            return pet, d, int(m.group(2)), int(m.group(3))
    return None


def wanted(pet, direction):
    return direction in ("in", "out") and pet != "unknown" and not pet.startswith("chip ")


def push(pet, direction, ts):
    body = json.dumps({"events": [{"pet": pet, "direction": direction, "inout": direction, "ts": ts}]})
    try:
        subprocess.run(
            ["curl", "-s", "-X", "POST", "-H", f"Authorization: Bearer {SECRET}",
             "-H", "content-type: application/json", "--data", body, URL],
            timeout=12, capture_output=True)
        print(f"pushed: {pet} {direction}", flush=True)
    except Exception as e:
        print("push failed:", e, flush=True)


def ts_today(hh, mm):
    now = datetime.now()
    return int(now.replace(hour=hh, minute=mm, second=0, microsecond=0).timestamp())


def main():
    print(f"log_push -> {URL}", flush=True)
    try:
        lines = open(LOG, encoding="utf-8", errors="replace").read().splitlines()
    except FileNotFoundError:
        lines = []
    recent = [p for p in (parse(ln) for ln in lines) if p and wanted(p[0], p[1])]
    for pet, d, hh, mm in recent[-40:]:
        push(pet, d, ts_today(hh, mm))
    print(f"backfilled {min(len(recent), 40)} crossings; following for new ones...", flush=True)

    pos = os.path.getsize(LOG) if os.path.exists(LOG) else 0
    while True:
        try:
            size = os.path.getsize(LOG) if os.path.exists(LOG) else 0
            if size < pos:
                pos = 0
            if size > pos:
                with open(LOG, encoding="utf-8", errors="replace") as f:
                    f.seek(pos)
                    chunk = f.read()
                    pos = f.tell()
                for ln in chunk.splitlines():
                    p = parse(ln)
                    if p and wanted(p[0], p[1]):
                        push(p[0], p[1], int(time.time()))
        except Exception as e:
            print("tail error:", e, flush=True)
        time.sleep(3)


if __name__ == "__main__":
    main()
