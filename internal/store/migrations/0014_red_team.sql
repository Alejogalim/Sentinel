-- 0014_red_team: the queue, the coverage ledger and the evidence.
--
-- A run used to be a pipeline: seven stages, one pass each, and no way for a
-- later stage to send an earlier one back with new context. This schema replaces
-- that with a lead queue: any agent creates a lead, exactly one agent claims it,
-- and every lead ends in a terminal state or is named in the report as
-- unfinished.
--
-- Three tables, and the reason each exists:
--
--   leads     the work. dedup_key makes a lead unique per run, so forty copies
--             of "try IDOR on /api/notes" collapse into one. lease_until is how
--             an agent owns a lead without a lock in process memory, so a
--             crashed run resumes instead of losing its place.
--   evidence  what proved a finding: the baseline exchange, the payload
--             exchange, the delta, and the replay. A finding without one is
--             tentative, and tentative never reaches the fix plan.
--   coverage  what was reached and what was not. Without it "14 findings" is
--             indistinguishable from "14 findings because 300 routes were never
--             looked at", which is the failure that makes scanners useless.
CREATE TABLE leads (
	id            INTEGER PRIMARY KEY AUTOINCREMENT,
	app_id        INTEGER NOT NULL REFERENCES apps(id) ON DELETE CASCADE,
	run_id        INTEGER NOT NULL REFERENCES vantage_runs(id) ON DELETE CASCADE,
	-- class is the vocabulary every layer shares: route|form|script|endpoint|
	-- config|inject|redirect|traversal|auth|session|jwt|csrf|idor|escalation.
	class         TEXT NOT NULL,
	-- operator is the handle that owns the class; the roster in team.go decides
	-- who may claim what.
	operator      TEXT NOT NULL,
	-- dedup_key is sha256(class|method|route|param|variant|identity): the same
	-- hypothesis is one row, however many agents notice it.
	dedup_key     TEXT NOT NULL,
	title         TEXT NOT NULL,
	-- target is the request the lead is about, in one readable line.
	target        TEXT NOT NULL DEFAULT '',
	method        TEXT NOT NULL DEFAULT '',
	param         TEXT NOT NULL DEFAULT '',
	identity      TEXT NOT NULL DEFAULT '',
	status        TEXT NOT NULL CHECK (status IN
		('new','claimed','probing','reported','ruled_out','no_issue','needs_follow_up','budget_exhausted')),
	-- priority orders the queue: lower runs first. Escalation on a lead raises it.
	priority      INTEGER NOT NULL DEFAULT 50,
	attempts      INTEGER NOT NULL DEFAULT 0,
	lease_until   TEXT,
	verdict       TEXT NOT NULL DEFAULT '',
	reason        TEXT NOT NULL DEFAULT '',
	created       TEXT NOT NULL,
	updated       TEXT NOT NULL,
	UNIQUE (run_id, dedup_key)
) STRICT;

CREATE INDEX leads_next ON leads (run_id, status, priority, id);
CREATE INDEX leads_operator ON leads (run_id, operator, status);

CREATE TABLE evidence (
	id           INTEGER PRIMARY KEY AUTOINCREMENT,
	app_id       INTEGER NOT NULL REFERENCES apps(id) ON DELETE CASCADE,
	run_id       INTEGER NOT NULL REFERENCES vantage_runs(id) ON DELETE CASCADE,
	lead_id      INTEGER REFERENCES leads(id) ON DELETE SET NULL,
	-- fingerprint is the finding identity, so evidence survives a re-run.
	fingerprint  TEXT NOT NULL,
	-- baseline and payload are the two exchanges whose difference is the proof.
	baseline     TEXT NOT NULL DEFAULT '',
	payload      TEXT NOT NULL DEFAULT '',
	delta        TEXT NOT NULL DEFAULT '',
	replay       TEXT NOT NULL DEFAULT '',
	-- replayed is set by the Verifier, never by the agent that made the claim.
	replayed     INTEGER NOT NULL DEFAULT 0,
	verdict      TEXT NOT NULL DEFAULT '' CHECK (verdict IN ('', 'proven', 'firm', 'tentative')),
	verifier_note TEXT NOT NULL DEFAULT '',
	created      TEXT NOT NULL
) STRICT;

CREATE INDEX evidence_fingerprint ON evidence (app_id, fingerprint);
CREATE INDEX evidence_run ON evidence (run_id);

CREATE TABLE coverage (
	id       INTEGER PRIMARY KEY AUTOINCREMENT,
	app_id   INTEGER NOT NULL REFERENCES apps(id) ON DELETE CASCADE,
	run_id   INTEGER NOT NULL REFERENCES vantage_runs(id) ON DELETE CASCADE,
	-- kind says what was counted: route|param|identity|page|script.
	kind     TEXT NOT NULL,
	-- state is what happened to it, in the ledger's own words.
	state    TEXT NOT NULL CHECK (state IN
		('discovered','reached','exercised','skipped','denied','unreachable')),
	detail   TEXT NOT NULL DEFAULT '',
	created  TEXT NOT NULL
) STRICT;

CREATE INDEX coverage_run ON coverage (run_id, kind, state);
