-- 0022_fortify_settings: the per-app inputs Fortify's protections need, kept
-- beside the app so a plan can be rebuilt after a restart.
--
-- trap_prefix is the one value with a life of its own: it is generated once
-- (TrapPrefixFor) and then never rotated by accident, because rotating it would
-- orphan a middleware already deployed and a robots.txt block already served.
-- A save that leaves it empty keeps the stored value, so the settings form (which
-- does not send it) cannot wipe it.
--
-- canonical_url, contact and license are what the honest files and the trap are
-- personalised with; '' means "fall back to the default", so an install that
-- never opens the form still gets a working plan. Deleting an app removes its
-- settings with it.
CREATE TABLE fortify_settings (
	app_id        INTEGER PRIMARY KEY REFERENCES apps(id) ON DELETE CASCADE,
	canonical_url TEXT NOT NULL DEFAULT '',
	contact       TEXT NOT NULL DEFAULT '',
	license       TEXT NOT NULL DEFAULT '',
	trap_prefix   TEXT NOT NULL DEFAULT '',
	updated       TEXT NOT NULL
);
