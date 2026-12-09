-- 0031_lineup_cases: a Lineup case, the thing a user acts on. A report is one
-- comparison; a case is one suspect followed over time, with the notices
-- drafted for it and the notes the user or their agent wrote.
--
-- The case is created before migration-time reports are attached: every
-- existing report grouped by (app, suspect url, suspect root) becomes one case,
-- so the screen has history to show on first launch.

CREATE TABLE lineup_cases (
	id           INTEGER PRIMARY KEY AUTOINCREMENT,
	app_id       INTEGER NOT NULL REFERENCES apps(id) ON DELETE CASCADE,
	title        TEXT NOT NULL DEFAULT '',
	suspect_url  TEXT,
	suspect_root TEXT,
	repo_url     TEXT,
	-- The exact revision and path a Nightscope hit named, carried on the case
	-- so every later comparison uses the same evidence the hit pointed at.
	suspect_commit TEXT,
	suspect_path   TEXT,
	source       TEXT NOT NULL DEFAULT 'manual', -- manual|nightscope|perimeter|agent
	source_ref   TEXT,
	status       TEXT NOT NULL DEFAULT 'open',   -- open|notice_ready|notice_sent|resolved|dismissed
	strength     TEXT NOT NULL DEFAULT '',
	host         TEXT NOT NULL DEFAULT '',
	created      TEXT NOT NULL,
	updated      TEXT NOT NULL
) STRICT;

CREATE INDEX lineup_cases_app ON lineup_cases (app_id, updated DESC);

-- A report belongs to a case. ON DELETE SET NULL, not CASCADE: the delete route
-- removes the reports explicitly so it can also remove their screenshots, and a
-- cascade would leave the caller with no ids to clean up.
ALTER TABLE lineup_reports ADD COLUMN case_id INTEGER REFERENCES lineup_cases(id) ON DELETE SET NULL;
ALTER TABLE lineup_reports ADD COLUMN strength TEXT NOT NULL DEFAULT '';

INSERT INTO lineup_cases (app_id, title, suspect_url, suspect_root, source, status, created, updated)
SELECT app_id,
       CASE
         WHEN COALESCE(suspect_url, '') <> '' THEN suspect_url
         WHEN COALESCE(suspect_root, '') <> '' THEN suspect_root
         ELSE 'Copy of app ' || app_id
       END,
       suspect_url, suspect_root, 'manual', 'open', MIN(created), MAX(created)
FROM lineup_reports
GROUP BY app_id, COALESCE(suspect_url, ''), COALESCE(suspect_root, '');

UPDATE lineup_reports SET case_id = (
	SELECT c.id FROM lineup_cases c
	WHERE c.app_id = lineup_reports.app_id
	  AND COALESCE(c.suspect_url, '') = COALESCE(lineup_reports.suspect_url, '')
	  AND COALESCE(c.suspect_root, '') = COALESCE(lineup_reports.suspect_root, '')
);

CREATE TABLE lineup_notices (
	id        INTEGER PRIMARY KEY AUTOINCREMENT,
	case_id   INTEGER REFERENCES lineup_cases(id) ON DELETE CASCADE,
	report_id INTEGER REFERENCES lineup_reports(id) ON DELETE SET NULL,
	channel   TEXT NOT NULL,
	recipient TEXT NOT NULL DEFAULT '',
	subject   TEXT NOT NULL DEFAULT '',
	body      TEXT NOT NULL DEFAULT '',
	created   TEXT NOT NULL,
	sent_at   TEXT
) STRICT;

CREATE INDEX lineup_notices_case ON lineup_notices (case_id, created DESC);

-- One profile for the install: the name and contact a notice is signed with.
CREATE TABLE lineup_profile (
	id        INTEGER PRIMARY KEY CHECK (id = 1),
	name      TEXT NOT NULL DEFAULT '',
	email     TEXT NOT NULL DEFAULT '',
	address   TEXT NOT NULL DEFAULT '',
	phone     TEXT NOT NULL DEFAULT '',
	company   TEXT NOT NULL DEFAULT '',
	signature TEXT NOT NULL DEFAULT ''
) STRICT;

CREATE TABLE lineup_case_notes (
	id      INTEGER PRIMARY KEY AUTOINCREMENT,
	case_id INTEGER NOT NULL REFERENCES lineup_cases(id) ON DELETE CASCADE,
	at      TEXT NOT NULL,
	author  TEXT NOT NULL DEFAULT 'you', -- you|agent|sentinel
	text    TEXT NOT NULL
) STRICT;

CREATE INDEX lineup_case_notes_case ON lineup_case_notes (case_id, at);
