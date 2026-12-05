-- 0001_init: Sentinel schema. Timestamps are TEXT RFC3339 UTC.

CREATE TABLE apps (
	id      INTEGER PRIMARY KEY,
	name    TEXT NOT NULL UNIQUE,
	kind    TEXT NOT NULL CHECK (kind IN ('web', 'desktop')),
	root    TEXT,
	url     TEXT,
	created TEXT NOT NULL
) STRICT;

CREATE TABLE findings (
	id       TEXT PRIMARY KEY, -- "F-012"
	app_id   INTEGER NOT NULL REFERENCES apps(id) ON DELETE CASCADE,
	severity TEXT NOT NULL CHECK (severity IN ('critical', 'high', 'medium', 'low')),
	category TEXT NOT NULL CHECK (category IN ('secret', 'logic_in_client', 'sourcemap', 'endpoint_map', 'prompt_leak', 'debug_artifact')),
	url      TEXT,
	file     TEXT,
	line     INTEGER,
	evidence TEXT NOT NULL,
	why      TEXT NOT NULL,
	fix      TEXT NOT NULL,
	autofix  INTEGER NOT NULL DEFAULT 0,
	created  TEXT NOT NULL
) STRICT;

CREATE TABLE sessions (
	id         TEXT PRIMARY KEY, -- "s_ab12"
	app_id     INTEGER REFERENCES apps(id) ON DELETE CASCADE,
	first_seen TEXT NOT NULL,
	last_seen  TEXT NOT NULL,
	risk       REAL NOT NULL DEFAULT 0,
	level      INTEGER NOT NULL DEFAULT 0,
	ua         TEXT,
	ip         TEXT
) STRICT;

CREATE TABLE events (
	id      INTEGER PRIMARY KEY,
	ts      TEXT NOT NULL,
	session TEXT NOT NULL,
	kind    TEXT NOT NULL CHECK (kind IN ('request', 'score', 'ladder', 'decoy_hit', 'canary_served', 'tarpit')),
	path    TEXT,
	risk    REAL NOT NULL DEFAULT 0,
	level   INTEGER NOT NULL DEFAULT 0,
	reason  TEXT
) STRICT;

CREATE INDEX events_session_ts ON events (session, ts);

CREATE TABLE canaries (
	id      INTEGER PRIMARY KEY,
	app_id  INTEGER NOT NULL REFERENCES apps(id) ON DELETE CASCADE,
	value   TEXT NOT NULL UNIQUE,
	kind    TEXT NOT NULL,
	created TEXT NOT NULL
) STRICT;

CREATE TABLE witness (
	id      INTEGER PRIMARY KEY,
	app_id  INTEGER NOT NULL REFERENCES apps(id) ON DELETE CASCADE,
	digest  TEXT NOT NULL,
	bundle  TEXT NOT NULL, -- JSON
	created TEXT NOT NULL
) STRICT;

CREATE TABLE licenses (
	key     TEXT PRIMARY KEY,
	tier    TEXT NOT NULL,
	email   TEXT,
	issued  TEXT NOT NULL,
	expires TEXT,
	revoked INTEGER NOT NULL DEFAULT 0
) STRICT;
