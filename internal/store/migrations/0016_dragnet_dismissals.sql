-- 0016_dragnet_dismissals: findings the user marked "Not an issue".
--
-- A dismissal is keyed by the finding's fingerprint, the same 12 hex characters
-- the MCP item id D-<fingerprint> is built from, and is scoped to one app. Every
-- scan drops a dismissed fingerprint before it stores the report, so the finding
-- stays gone until the user restores it. Category, location and evidence are
-- copied from the finding so the list reads without the report it came from.
--
-- file and url are the same mutually exclusive pair a finding carries; line is
-- NULL when unknown; reason is NULL when none was given. Deleting an app removes
-- its dismissals with it.
CREATE TABLE dragnet_dismissals (
	app_id      INTEGER NOT NULL REFERENCES apps(id) ON DELETE CASCADE,
	fingerprint TEXT NOT NULL,
	category    TEXT NOT NULL,
	file        TEXT,
	url         TEXT,
	line        INTEGER,
	evidence    TEXT NOT NULL,
	reason      TEXT,
	created     TEXT NOT NULL,
	PRIMARY KEY (app_id, fingerprint)
) STRICT;
