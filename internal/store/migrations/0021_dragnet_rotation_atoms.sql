-- 0021_dragnet_rotation_atoms: keeps what a verification needs after the scan that
-- found a secret has moved on, and lists the secrets still waiting for a rotation.
--
-- dragnet_atom_baseline_fp is the Coverage.Suppressed count at the last scan that
-- found each fingerprint. A verdict compares the count after its rescan with the
-- count the finding was last seen under, so a scan of another finding cannot
-- overwrite the baseline it is checked against. Pruned with dragnet_atoms.
--
-- dragnet_secrets gains where a secret was found (file, rule, evidence, already
-- redacted) and fixed: the time a full scan first stopped finding it, NULL while it
-- is still in the report. The rotation list shows every unattested secret, fixed or
-- not, so the file and rule are kept for a secret that is no longer in the code.
--
-- Rows written before this migration have no file, rule or evidence until the next
-- scan finds the secret again.
CREATE TABLE dragnet_atom_baseline_fp (
	app_id      INTEGER NOT NULL REFERENCES apps(id) ON DELETE CASCADE,
	fingerprint TEXT NOT NULL,
	suppressed  INTEGER NOT NULL DEFAULT 0,
	created     TEXT NOT NULL,
	PRIMARY KEY (app_id, fingerprint)
) STRICT;

ALTER TABLE dragnet_secrets ADD COLUMN file TEXT NOT NULL DEFAULT '';
ALTER TABLE dragnet_secrets ADD COLUMN rule TEXT NOT NULL DEFAULT '';
ALTER TABLE dragnet_secrets ADD COLUMN evidence TEXT NOT NULL DEFAULT '';
ALTER TABLE dragnet_secrets ADD COLUMN fixed TEXT;
