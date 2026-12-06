-- 0007_lineup: one row per clone comparison. The report is stored whole as
-- JSON because the UI reads it back exactly as it was produced, and its shape
-- (steps, claims, verdict) is Lineup's to change without a migration. The
-- summary columns are what the report list needs without parsing every report:
-- immediate SQLite cannot index into JSON, and a list of 50 reports should not
-- decode 50 reports to show five numbers.
--
-- Screenshots live beside the database (see internal/lineup, reportDir), one directory per
-- report id; the row keeps only their file names inside the JSON.

-- AUTOINCREMENT, not a bare INTEGER PRIMARY KEY: SQLite reuses a deleted row's
-- id, and a directory of screenshots is named after the id. A failed run that
-- removed its row would otherwise hand its folder to the next report.
CREATE TABLE lineup_reports (
	id           INTEGER PRIMARY KEY AUTOINCREMENT,
	app_id       INTEGER NOT NULL REFERENCES apps(id) ON DELETE CASCADE,
	suspect_url  TEXT,
	suspect_root TEXT,
	created      TEXT NOT NULL,
	similarity   REAL NOT NULL DEFAULT 0,
	hits         INTEGER NOT NULL DEFAULT 0,
	report       TEXT NOT NULL
) STRICT;

CREATE INDEX lineup_reports_app ON lineup_reports (app_id, created DESC);
