-- Cat-flap data store (Cloudflare D1 / SQLite).
-- events: one row per crossing the C6 pushes up (the durable history).
-- status: latest in/out per pet (fast "current status" read).

CREATE TABLE IF NOT EXISTS events (
  id          INTEGER PRIMARY KEY AUTOINCREMENT,
  ts          INTEGER NOT NULL,   -- event time, unix seconds (device-stamped or server-received)
  flap_ts     TEXT,               -- raw flap-clock string if the C6 sends one
  pet         TEXT NOT NULL,      -- pet name (resolved on the C6 from the chip)
  direction   TEXT NOT NULL,      -- In / Out / LookedIn / LookedOut / ...
  inout       TEXT,               -- 'in' | 'out' | NULL (NULL for look-only events)
  received_at INTEGER NOT NULL    -- server receive time, unix seconds
);
CREATE INDEX IF NOT EXISTS idx_events_id ON events(id DESC);

CREATE TABLE IF NOT EXISTS status (
  pet            TEXT PRIMARY KEY,
  inout          TEXT,            -- 'in' | 'out'
  since          INTEGER,         -- unix seconds the pet entered this state
  last_direction TEXT,
  updated_at     INTEGER
);

-- device: single-row hub heartbeat so the page shows connection health with no traffic.
CREATE TABLE IF NOT EXISTS device (
  id          INTEGER PRIMARY KEY,   -- always 1
  last_flap_s INTEGER,               -- seconds since the C6 last heard the flap
  rssi        INTEGER,               -- last flap signal, dBm
  fw          TEXT,
  ssid        TEXT,                  -- Wi-Fi network the C6 is on
  wifi_rssi   INTEGER,               -- Wi-Fi signal, dBm
  diag        TEXT,                  -- diagnostics: session header + decode count
  updated_at  INTEGER                -- unix seconds of this heartbeat
);
-- add columns for already-deployed device tables (duplicate-column errors are ignored by the deploy script)
ALTER TABLE device ADD COLUMN ssid TEXT;
ALTER TABLE device ADD COLUMN wifi_rssi INTEGER;
ALTER TABLE device ADD COLUMN diag TEXT;

-- raw_frames: every SureFlap data frame the C6 heard (debugging). Rows older than
-- 8 days are deleted by the Worker on each upload, so this stays a rolling week.
CREATE TABLE IF NOT EXISTS raw_frames (
  id          INTEGER PRIMARY KEY AUTOINCREMENT,
  received_at INTEGER NOT NULL,   -- server time of the upload, unix seconds
  age_ms      INTEGER,            -- how long before the upload the C6 heard it
  rssi        INTEGER,
  len         INTEGER,
  hex         TEXT NOT NULL       -- payload: 01 seq H0 H1 len2 op ... chk
);
CREATE INDEX IF NOT EXISTS idx_raw_received ON raw_frames(received_at)
