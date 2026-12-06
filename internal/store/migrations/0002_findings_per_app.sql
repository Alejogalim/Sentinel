-- 0002_findings_per_app: findings are numbered per app, so F-001 exists once per
-- app rather than once in the database. The old key made the second app's first
-- finding collide with the first app's, which is why Dragnet held reports in
-- memory instead of the store.

ALTER TABLE findings RENAME TO findings_v1;

CREATE TABLE findings (
	id       TEXT NOT NULL,          -- "F-012", unique within an app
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

INSERT INTO findings (id, app_id, severity, category, url, file, line, evidence, why, fix, autofix, created)
SELECT id, app_id, severity, category, url, file, line, evidence, why, fix, autofix, created FROM findings_v1;

DROP TABLE findings_v1;
