-- 0028_carbon_v2: what Carbon v2 knows about an app.
--
-- Three facts, each stored as the JSON the API returns so a reader does not
-- have to reconstruct it from columns that would drift from the types:
--   carbon_plans          the hardening plan Scan wrote (one per app, replaced).
--   carbon_measurements   every before/after measurement, oldest first, so the
--                         screen can draw exposure over time. commit_sha is
--                         copied out of the body because it is what a verify
--                         compares against, and body keeps the rest verbatim.
--   carbon_verifications  one row per Verify run; the latest is what the UI and
--                         the MCP tool answer with, the older ones stay as the
--                         record of what was checked.
--
-- Deleting an app removes its plan, measurements and verifications with it.
CREATE TABLE carbon_plans (
	app_id  INTEGER PRIMARY KEY REFERENCES apps(id) ON DELETE CASCADE,
	plan    TEXT NOT NULL,
	created TEXT NOT NULL
) STRICT;

CREATE TABLE carbon_measurements (
	id         INTEGER PRIMARY KEY,
	app_id     INTEGER NOT NULL REFERENCES apps(id) ON DELETE CASCADE,
	commit_sha TEXT NOT NULL DEFAULT '',
	body       TEXT NOT NULL,
	created    TEXT NOT NULL
) STRICT;

CREATE INDEX carbon_measurements_app ON carbon_measurements (app_id, id);

CREATE TABLE carbon_verifications (
	id      INTEGER PRIMARY KEY,
	app_id  INTEGER NOT NULL REFERENCES apps(id) ON DELETE CASCADE,
	body    TEXT NOT NULL,
	created TEXT NOT NULL
) STRICT;

CREATE INDEX carbon_verifications_app ON carbon_verifications (app_id, id);
