-- 0010_reports_repair: recreate reports on installs that never got it.
--
-- Why a repair migration instead of a renumber:
-- the runner tracks progress in PRAGMA user_version as the *number* of applied
-- files and skips any file whose index is below that number. reports was added
-- as 0003 by inserting it before the old 0003_settings (which became 0004), so
-- every database that had already applied the old numbering reports
-- user_version = 3 while holding no reports table. The runner sees the new
-- 0003_reports at index 2, calls it applied, and skips it forever: SaveReport,
-- LoadReport and UpdateApp then fail with "no such table: reports".
--
-- Renumbering cannot fix an existing install: the files it already ran would
-- run again, and rewriting user_version on every database would be a guess
-- about what it actually contains. Appending a migration is the one move that
-- works for both sides, so this file repeats the 0003 DDL exactly. It is a
-- no-op on a fresh install, where 0003_reports has already created the table.
--
-- The durable fix is a name-keyed migration table, so a file's identity is its
-- name rather than its position; until then, migrations are append-only.

CREATE TABLE IF NOT EXISTS reports (
	app_id      INTEGER PRIMARY KEY REFERENCES apps(id) ON DELETE CASCADE,
	target      TEXT NOT NULL,
	kind        TEXT NOT NULL CHECK (kind IN ('url', 'folder')),
	scanned_at  TEXT NOT NULL,
	files       INTEGER NOT NULL,
	bytes       INTEGER NOT NULL,
	duration_ns INTEGER NOT NULL,
	notes       TEXT NOT NULL DEFAULT '[]' -- JSON array of strings
) STRICT;
