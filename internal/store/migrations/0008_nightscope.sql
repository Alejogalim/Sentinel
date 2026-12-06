-- 0008_nightscope: what the radar found, what each scheduled search did, and
-- how the radar is configured.
--
-- Hits are deduplicated on (app, source, url, canary) so a repo that keeps a
-- mark is one row that gets its last_seen bumped, not a new alert every six
-- hours. canary is NOT NULL DEFAULT '' rather than nullable: SQLite's UNIQUE
-- treats NULLs as distinct, so a nullable column would let every lookalike
-- insert a fresh row instead of updating the one it already has.
--
-- A lookalike (an app-store listing that merely resembles the app) has no
-- canary, which is exactly what the empty string says.

CREATE TABLE nightscope_hits (
	id         INTEGER PRIMARY KEY AUTOINCREMENT,
	app_id     INTEGER NOT NULL REFERENCES apps(id) ON DELETE CASCADE,
	source     TEXT NOT NULL,                    -- github | itunes | web
	kind       TEXT NOT NULL CHECK (kind IN ('canary', 'lookalike')),
	canary     TEXT NOT NULL DEFAULT '',         -- the mark; empty for a lookalike
	url        TEXT NOT NULL,
	title      TEXT,
	repo       TEXT,                             -- owner/name, GitHub hits only
	path       TEXT,                             -- file inside the repo
	snippet    TEXT,
	score      REAL NOT NULL DEFAULT 0,          -- lookalike similarity, 0 for canary hits
	first_seen TEXT NOT NULL,
	last_seen  TEXT NOT NULL,
	UNIQUE (app_id, source, url, canary)
) STRICT;

CREATE INDEX nightscope_hits_app ON nightscope_hits (app_id, kind, last_seen DESC);

-- One row per run. sources is a JSON array of per-source outcomes (enabled,
-- reason, hits, error) kept verbatim: the UI shows it as a chip row, and its
-- shape belongs to internal/nightscope rather than to the schema.
CREATE TABLE nightscope_runs (
	id         INTEGER PRIMARY KEY AUTOINCREMENT,
	app_id     INTEGER NOT NULL REFERENCES apps(id) ON DELETE CASCADE,
	started    TEXT NOT NULL,
	finished   TEXT NOT NULL,
	status     TEXT NOT NULL,                    -- ok | partial | error
	error      TEXT,
	new_hits   INTEGER NOT NULL DEFAULT 0,
	total_hits INTEGER NOT NULL DEFAULT 0,
	sources    TEXT NOT NULL
) STRICT;

CREATE INDEX nightscope_runs_app ON nightscope_runs (app_id, started DESC);

-- The install's radar configuration, one row like settings (0004). It is its
-- own table because settings.provider is NOT NULL with a CHECK: a radar-only
-- install would have to invent an AI provider to store a webhook URL.
--
-- webhook_url is a secret (a Discord/Slack webhook is a write credential), so
-- it lives here and the API only ever answers hasWebhook and the host.
CREATE TABLE nightscope_settings (
	id             INTEGER PRIMARY KEY CHECK (id = 1),
	webhook_url    TEXT,
	ignore_repos   TEXT,                         -- comma-separated owner/name
	sources        TEXT,                         -- comma-separated enabled source names
	interval_hours INTEGER NOT NULL DEFAULT 6,
	updated        TEXT
) STRICT;
