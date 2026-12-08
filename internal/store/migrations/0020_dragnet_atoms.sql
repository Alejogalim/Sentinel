-- 0020_dragnet_atoms: what a scan recorded so a later build can be searched for it.
--
-- findings.atom is the value hash of a secret finding (hex, first 32 characters of
-- sha256 over the value). A secret's fingerprint is built from it, so the finding
-- must carry it back when the report is loaded. '' for every other category, and
-- for every finding stored before this migration.
--
-- dragnet_atoms holds one row per atom a scan emitted, keyed by the fingerprint of
-- the finding it belongs to. Hashes only, never values. A scan replaces the app's
-- rows, so verify_fix reads them before it rescans.
--
-- dragnet_atom_baseline is the Coverage.Suppressed count (inline comments plus
-- .sentinelignore hits) at the last scan. A verdict that finds a finding gone while
-- this count grew reports still_open: silenced, not fixed.
--
-- dragnet_secrets remembers every secret fingerprint a scan has seen, and never
-- loses one: a fixed secret leaves the report, so the rotation attestation has to
-- outlive the scan that found it. attested is the time a person or agent confirmed
-- the credential was rotated (NULL until then).
--
-- Deleting an app removes its atoms, baseline and secrets with it.
ALTER TABLE findings ADD COLUMN atom TEXT NOT NULL DEFAULT '';

CREATE TABLE dragnet_atoms (
	app_id      INTEGER NOT NULL REFERENCES apps(id) ON DELETE CASCADE,
	fingerprint TEXT NOT NULL,
	kind        TEXT NOT NULL CHECK (kind IN ('secret', 'prompt', 'logic', 'sourcemap', 'route')),
	hash        TEXT NOT NULL,
	created     TEXT NOT NULL,
	PRIMARY KEY (app_id, fingerprint, kind, hash)
) STRICT;

CREATE TABLE dragnet_atom_baseline (
	app_id     INTEGER PRIMARY KEY REFERENCES apps(id) ON DELETE CASCADE,
	suppressed INTEGER NOT NULL DEFAULT 0,
	created    TEXT NOT NULL
) STRICT;

CREATE TABLE dragnet_secrets (
	app_id      INTEGER NOT NULL REFERENCES apps(id) ON DELETE CASCADE,
	fingerprint TEXT NOT NULL,
	created     TEXT NOT NULL,
	attested    TEXT,
	note        TEXT NOT NULL DEFAULT '',
	PRIMARY KEY (app_id, fingerprint)
) STRICT;
