-- 0015_mcp_ledger: what an agent applied through MCP, and whether it worked.
--
-- apply_fix writes a reviewed patch and records it here, keyed by the app, the
-- plan item and the hash of the diff that was applied. verify_fix records the
-- verdict on the newest row for the item. The rows are the memory that lets the
-- server refuse a second apply of the same diff and send an item that failed
-- verification twice to a person.
--
-- diff_hash is '' for a verdict recorded with no apply behind it. The UNIQUE
-- constraint is what makes "the same diff, applied twice" impossible even if
-- two calls race: the second insert fails in SQL, not in Go.
--
-- branch is the git branch the fix was committed to, '' when it was written in
-- place. Deleting an app removes its ledger with it.
CREATE TABLE mcp_fix_ledger (
	id           INTEGER PRIMARY KEY AUTOINCREMENT,
	app_id       INTEGER NOT NULL REFERENCES apps(id) ON DELETE CASCADE,
	item_id      TEXT NOT NULL,
	diff_hash    TEXT NOT NULL DEFAULT '',
	branch       TEXT NOT NULL DEFAULT '',
	applied_at   TEXT NOT NULL,
	verdict      TEXT NOT NULL DEFAULT '',
	verify_count INTEGER NOT NULL DEFAULT 0,
	UNIQUE (app_id, item_id, diff_hash)
) STRICT;
