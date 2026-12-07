-- 0012_vantage_findings: one row per weakness, not per run.
--
-- A run's report is a snapshot; this table is the lifetime. A finding is
-- identified by its fingerprint (category | title | surface, normalized by the
-- adversary package), so the same weakness keeps one row across runs, whatever
-- status the operator set, and the first and last time it was seen.
--
-- Status is the answer to the row: open is "not dealt with", acknowledged is
-- "I know, not now", fixed is "handled", false_positive is "not a weakness
-- here". The scan sets only open; a person sets the other three. "Reopened" is
-- not a status of its own: it is a row that is open again while resolved is
-- still set, which is how the diff reports it.
--
-- surface records what the finding was seen on, so a later run that only
-- looked at the other side does not close it by accident: a run that probed a
-- live URL cannot retire a finding that came from reading the source folder.
--
-- depth is the shallowest mode that can see the finding: 0 standard, 1 deep
-- (authz, CSRF, SSRF, JWT, host header, GraphQL), 2 intrusive (mass assignment,
-- stored XSS, login rate limit). A standard run does not test IDOR, so it
-- cannot prove an IDOR is gone; the depth is what stops it pretending.
CREATE TABLE vantage_findings (
	id          INTEGER PRIMARY KEY AUTOINCREMENT,
	app_id      INTEGER NOT NULL REFERENCES apps(id) ON DELETE CASCADE,
	fingerprint TEXT NOT NULL,
	severity    TEXT NOT NULL CHECK (severity IN ('critical', 'high', 'medium', 'low')),
	category    TEXT NOT NULL,
	title       TEXT NOT NULL,
	evidence    TEXT NOT NULL DEFAULT '',
	location    TEXT NOT NULL DEFAULT '',
	surface     TEXT NOT NULL DEFAULT '' CHECK (surface IN ('', 'url', 'file')),
	depth       INTEGER NOT NULL DEFAULT 0 CHECK (depth IN (0, 1, 2)),
	confidence  TEXT NOT NULL DEFAULT '',
	autofix     INTEGER NOT NULL DEFAULT 0,
	status      TEXT NOT NULL CHECK (status IN ('open', 'acknowledged', 'fixed', 'false_positive')),
	first_seen  TEXT NOT NULL,
	last_seen   TEXT NOT NULL,
	first_run   INTEGER,
	last_run    INTEGER,
	resolved    TEXT,
	verdict     TEXT NOT NULL DEFAULT '' CHECK (verdict IN ('', 'closed', 'still_open', 'error')),
	verified_at TEXT,
	UNIQUE (app_id, fingerprint)
) STRICT;

CREATE INDEX vantage_findings_app_status ON vantage_findings (app_id, status, last_seen DESC);
CREATE INDEX vantage_findings_run ON vantage_findings (last_run);

-- A verdict is the answer to "did my fix work": a verification re-runs the
-- checks behind a finding and records closed / still_open / error. It is
-- separate from status on purpose - a person can mark a fix by hand and a run
-- can prove it, and the two disagreeing is information.
