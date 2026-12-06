-- 0011_vantage: one row per authorized attack simulation. The report is stored
-- whole as JSON, so the screen reads back exactly what the run produced and a
-- change to the report shape needs no migration. score and findings are copied
-- out because the run list shows them without decoding every report.
CREATE TABLE vantage_runs (
	id       INTEGER PRIMARY KEY AUTOINCREMENT,
	app_id   INTEGER NOT NULL REFERENCES apps(id) ON DELETE CASCADE,
	target   TEXT NOT NULL,
	kind     TEXT NOT NULL,
	created  TEXT NOT NULL,
	score    INTEGER NOT NULL DEFAULT 0,
	findings INTEGER NOT NULL DEFAULT 0,
	report   TEXT NOT NULL
) STRICT;

CREATE INDEX vantage_runs_app ON vantage_runs (app_id, created DESC);
