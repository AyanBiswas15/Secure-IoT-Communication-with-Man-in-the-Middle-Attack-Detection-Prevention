-- Full schema for the whole project. Stage 1 only uses `telemetry`;
-- the other tables are created now so later stages need no migrations.

CREATE TABLE IF NOT EXISTS devices (
    device_id        TEXT PRIMARY KEY,
    mac              TEXT,
    expected_ip      TEXT,
    expected_gateway TEXT,
    state            TEXT DEFAULT 'ACTIVE'
    -- HMAC keys are NOT stored here; they live in a protected file (Stage 3).
);

CREATE TABLE IF NOT EXISTS telemetry (
    id        INTEGER PRIMARY KEY AUTOINCREMENT,
    device_id TEXT    NOT NULL,
    seq       INTEGER NOT NULL,
    ts        INTEGER NOT NULL,   -- timestamp set by the device
    recv_ts   REAL    NOT NULL,   -- time the gateway received it
    temp_c    REAL    NOT NULL,
    humidity  REAL    NOT NULL,
    verified  INTEGER NOT NULL DEFAULT 0   -- 0 until Stage 3 (HMAC check) exists
);
CREATE INDEX IF NOT EXISTS idx_telemetry_device ON telemetry(device_id, id);

CREATE TABLE IF NOT EXISTS rejected (
    id        INTEGER PRIMARY KEY AUTOINCREMENT,
    recv_ts   REAL NOT NULL,
    topic     TEXT,
    reason    TEXT NOT NULL,
    payload   TEXT
);

CREATE TABLE IF NOT EXISTS packets (
    id       INTEGER PRIMARY KEY AUTOINCREMENT,
    ts       REAL, src_mac TEXT, dst_mac TEXT,
    src_ip   TEXT, dst_ip TEXT, protocol TEXT, size INTEGER
);

CREATE TABLE IF NOT EXISTS evidence (
    id        INTEGER PRIMARY KEY AUTOINCREMENT,
    ts        REAL, device_id TEXT, detector TEXT,
    severity  REAL, details TEXT
);

CREATE TABLE IF NOT EXISTS incidents (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    ts_detected  REAL, device_id TEXT, risk_score REAL,
    action_taken TEXT, ts_contained REAL
);

CREATE TABLE IF NOT EXISTS experiments (
    run_id   INTEGER PRIMARY KEY AUTOINCREMENT,
    config   TEXT, scenario TEXT, start_ts REAL, end_ts REAL
);
