-- Perimeter gateway state. Before this migration the gateway kept everything in
-- memory: a restart handed a copier a fresh budget, forgot which address was
-- pinned, and dropped the level a client had reached. These tables are that
-- state, persisted so a restart never forgives a copier.
--
-- perimeter_sessions mirrors a live session's ladder state; perimeter_clients is
-- the grouped row (/clients) with its outcome counters; perimeter_addresses is
-- the rolling-day record count and pin for a keyed address hash. The raw address
-- is never stored: the hash is what recognition needs, and retention keeps
-- working exactly as before.
--
-- The events table gains the outcome kinds and the grouped client id. Its CHECK
-- is part of the table, so it is rebuilt rather than altered.

CREATE TABLE perimeter_sessions (
    session       TEXT PRIMARY KEY,
    client        TEXT NOT NULL DEFAULT '',
    ip_hash       TEXT NOT NULL DEFAULT '',
    ua            TEXT NOT NULL DEFAULT '',
    level         INTEGER NOT NULL DEFAULT 0,
    hard          INTEGER NOT NULL DEFAULT 0,
    records       INTEGER NOT NULL DEFAULT 0,
    pin_until     TEXT NOT NULL DEFAULT '',
    allowed_until TEXT NOT NULL DEFAULT '',
    first_seen    TEXT NOT NULL,
    last_seen     TEXT NOT NULL
) STRICT;

CREATE INDEX perimeter_sessions_last_seen ON perimeter_sessions (last_seen);
CREATE INDEX perimeter_sessions_client ON perimeter_sessions (client);

CREATE TABLE perimeter_clients (
    client        TEXT PRIMARY KEY,
    ip_hash       TEXT NOT NULL DEFAULT '',
    ua            TEXT NOT NULL DEFAULT '',
    level         INTEGER NOT NULL DEFAULT 0,
    hard          INTEGER NOT NULL DEFAULT 0,
    records       INTEGER NOT NULL DEFAULT 0,
    marks         INTEGER NOT NULL DEFAULT 0,
    attacks       INTEGER NOT NULL DEFAULT 0,
    sessions      INTEGER NOT NULL DEFAULT 0,
    stopped       INTEGER NOT NULL DEFAULT 0,
    signals       TEXT NOT NULL DEFAULT '',
    allowed_until TEXT NOT NULL DEFAULT '',
    first_seen    TEXT NOT NULL DEFAULT '',
    last_seen     TEXT NOT NULL DEFAULT ''
) STRICT;

CREATE INDEX perimeter_clients_last_seen ON perimeter_clients (last_seen);

CREATE TABLE perimeter_addresses (
    ip_hash       TEXT PRIMARY KEY,
    records       INTEGER NOT NULL DEFAULT 0,
    records_since TEXT NOT NULL DEFAULT '',
    pin_until     TEXT NOT NULL DEFAULT '',
    allowed_until TEXT NOT NULL DEFAULT '',
    last_seen     TEXT NOT NULL DEFAULT ''
) STRICT;

CREATE TABLE events_v2 (
    id      INTEGER PRIMARY KEY,
    ts      TEXT NOT NULL,
    session TEXT NOT NULL,
    client  TEXT NOT NULL DEFAULT '',
    kind    TEXT NOT NULL CHECK (kind IN ('request', 'score', 'ladder', 'decoy_hit', 'canary_served', 'tarpit', 'attack', 'stopped', 'allowed', 'forgotten', 'upstream_down', 'upstream_up')),
    path    TEXT,
    risk    REAL NOT NULL DEFAULT 0,
    level   INTEGER NOT NULL DEFAULT 0,
    reason  TEXT
) STRICT;

INSERT INTO events_v2 (id, ts, session, client, kind, path, risk, level, reason)
    SELECT id, ts, session, '', kind, path, risk, level, reason FROM events;

DROP TABLE events;
ALTER TABLE events_v2 RENAME TO events;
CREATE INDEX events_session_ts ON events (session, ts);
