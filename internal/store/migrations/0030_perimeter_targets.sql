-- 0030_perimeter_targets: where Perimeter runs, how to reach it, and what the
-- desktop has already read from it.
--
-- A target is one gateway the desktop talks to over its admin API. kind is
-- 'remote' for a gateway packaged for a server (pinned TLS + bearer token) and
-- is never stored for the implicit local gateway on 127.0.0.1:7701, which is
-- resolved from the environment and belongs to no row. Tokens live here and
-- nowhere else: the routes that list targets never serialise the column.
--
-- ledger_offset is how far the remote watermark ledger has been synced into
-- <data dir>/perimeter/<id>/ledger.jsonl; last_ok_at/last_error are the last
-- background probe's answer, so a list route never waits on a dead host.
CREATE TABLE perimeter_targets (
	id            INTEGER PRIMARY KEY,
	app_id        INTEGER NOT NULL REFERENCES apps(id) ON DELETE CASCADE,
	kind          TEXT NOT NULL CHECK (kind IN ('local', 'remote')),
	admin_url     TEXT NOT NULL DEFAULT '',
	public_url    TEXT NOT NULL DEFAULT '',
	token         TEXT NOT NULL DEFAULT '',
	cert_sha256   TEXT NOT NULL DEFAULT '',
	created_at    TEXT NOT NULL,
	last_ok_at    TEXT NOT NULL DEFAULT '',
	last_error    TEXT NOT NULL DEFAULT '',
	ledger_offset INTEGER NOT NULL DEFAULT 0
) STRICT;

CREATE INDEX perimeter_targets_app ON perimeter_targets (app_id, id);

-- One row of alert preferences: desktop notifications on or off, which outcome
-- types may notify, and the quiet window. types is a JSON object of type -> bool
-- so a new outcome type can ship without a migration.
CREATE TABLE perimeter_alert_settings (
	id          INTEGER PRIMARY KEY CHECK (id = 1),
	desktop     INTEGER NOT NULL DEFAULT 1,
	types       TEXT NOT NULL DEFAULT '{"stopped":true,"mark":true,"attack":true,"gateway_down":true}',
	quiet_start TEXT NOT NULL DEFAULT '',
	quiet_end   TEXT NOT NULL DEFAULT ''
) STRICT;

INSERT INTO perimeter_alert_settings (id) VALUES (1);

-- The last self-test answer per app, stored so overview can say "traffic
-- bypasses Perimeter" without running a test on page load. result is the route's
-- own JSON, verbatim.
CREATE TABLE perimeter_selftests (
	app_id INTEGER PRIMARY KEY REFERENCES apps(id) ON DELETE CASCADE,
	result TEXT NOT NULL,
	at     TEXT NOT NULL
) STRICT;
