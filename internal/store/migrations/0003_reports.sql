-- 0003_reports: the report-level half of a Dragnet scan.
--
-- The findings table holds one row per leak; score, target, file count, timing
-- and notes belong to the scan as a whole, and no amount of reading findings
-- gets them back. Keeping them here is what makes a saved report identical to
-- the one the scan returned, and it also tells "scanned, nothing found" apart
-- from "never scanned": a clean scan still has a reports row.

CREATE TABLE reports (
	app_id      INTEGER PRIMARY KEY REFERENCES apps(id) ON DELETE CASCADE,
	target      TEXT NOT NULL,
	kind        TEXT NOT NULL CHECK (kind IN ('url', 'folder')),
	scanned_at  TEXT NOT NULL,
	files       INTEGER NOT NULL,
	bytes       INTEGER NOT NULL,
	duration_ns INTEGER NOT NULL,
	notes       TEXT NOT NULL DEFAULT '[]' -- JSON array of strings
) STRICT;
