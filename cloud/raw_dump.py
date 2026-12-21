#!/usr/bin/env python3
"""Print the raw SureFlap data frames the C6 uploaded (debug log, kept ~8 days).

    python cloud/raw_dump.py [hours=24]

Reads D1 directly with the API token in cloud/.secrets/ (gitignored). Each line:
local time the C6 heard it, RSSI, session header (bytes 2-3), length, payload hex.
"""
import datetime
import json
import os
import sys
import urllib.request

SEC = os.path.join(os.path.dirname(os.path.abspath(__file__)), ".secrets")
rd = lambda f: open(os.path.join(SEC, f)).read().strip()
hours = float(sys.argv[1]) if len(sys.argv) > 1 else 24
since = int(datetime.datetime.now().timestamp() - hours * 3600)
req = urllib.request.Request(
    f"https://api.cloudflare.com/client/v4/accounts/{rd('account-id.txt')}/d1/database/{rd('d1-id.txt')}/query",
    method="POST",
    headers={"Authorization": f"Bearer {rd('cf-token.txt')}", "Content-Type": "application/json"},
    data=json.dumps({"sql": "SELECT received_at, age_ms, rssi, len, hex FROM raw_frames "
                            "WHERE received_at >= ? ORDER BY id", "params": [since]}).encode())
rows = json.load(urllib.request.urlopen(req))["result"][0]["results"]
print(f"{len(rows)} raw data frames in the last {hours:g} h")
for r in rows:
    heard = datetime.datetime.fromtimestamp(r["received_at"] - (r["age_ms"] or 0) / 1000)
    h = r["hex"]
    print(f"{heard:%m-%d %H:%M:%S}  rssi={r['rssi']:>4}  hdr={h[4:8]}  len={r['len']:>3}  {h}")
