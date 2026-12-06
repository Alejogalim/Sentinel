-- 0004_settings: one row of AI settings per install. The id CHECK is what makes
-- it single-row: a second INSERT is a constraint error instead of a second
-- opinion about which provider a scan should use.
--
-- api_key lives here because the key is never sent back to the UI (GET
-- /api/settings reports hasKey). The repo is public; the database is not.

CREATE TABLE IF NOT EXISTS settings (
	id              INTEGER PRIMARY KEY CHECK (id = 1),
	provider        TEXT NOT NULL CHECK (provider IN ('cloud', 'byo', 'ollama')),
	base_url        TEXT,
	api_key         TEXT,
	model           TEXT,
	vision_model    TEXT,
	consent_preview INTEGER NOT NULL DEFAULT 1,
	updated         TEXT
) STRICT;
