-- 0017_dragnet_scans: the score over time, one row per stored Dragnet report.
--
-- reports keeps only the latest scan per app, so the trend the screen draws
-- (was 40, now 12) needs its own table. A row is written inside the transaction
-- that stores the report, so a history point exists exactly when a report does.
-- score and the per-severity counts are copied from the findings at that time;
-- nothing here is recomputed later.
--
-- Rows are capped per app by the store, and deleting an app removes its history.
CREATE TABLE dragnet_scans (
	id         INTEGER PRIMARY KEY,
	app_id     INTEGER NOT NULL REFERENCES apps(id) ON DELETE CASCADE,
	scanned_at TEXT NOT NULL,
	score      INTEGER NOT NULL,
	findings   INTEGER NOT NULL,
	critical   INTEGER NOT NULL,
	high       INTEGER NOT NULL,
	medium     INTEGER NOT NULL,
	low        INTEGER NOT NULL
) STRICT;

CREATE INDEX dragnet_scans_app ON dragnet_scans (app_id, id);
