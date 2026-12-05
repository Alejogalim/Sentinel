-- 0002_findings_pk: one finding id per app, not per database.
--
-- Every scan numbers its findings from F-001, so with a single-column primary
-- key the second app's F-001 collided and its report could not be saved.
--
-- SQLite cannot change a primary key in place, so this is the documented table
-- rebuild: create the new shape, copy every row, drop, rename. Nothing
-- references findings, so the rename cannot leave a dangling reference.

CREATE TABLE findings_new (
	id       TEXT NOT NULL, -- "F-012", unique per app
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
	created  TEXT NOT NULL,
	PRIMARY KEY (app_id, id)
) STRICT;

INSERT INTO findings_new (id, app_id, severity, category, url, file, line, evidence, why, fix, autofix, created)
	SELECT id, app_id, severity, category, url, file, line, evidence, why, fix, autofix, created
	FROM findings;

DROP TABLE findings;

ALTER TABLE findings_new RENAME TO findings;
