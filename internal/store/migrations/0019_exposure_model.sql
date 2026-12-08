-- 0019_exposure_model: the exposure score, typed dismissals and what re-scoring needs.
--
-- Scores are derived, not stored, so a report stored before this change is
-- re-assessed on read. Re-assessing needs three things the old schema lost:
-- the rule that produced each finding (secret confidence depends on it), the
-- coverage the scan had (without it an exposure cannot be measured), and the
-- kind of each dismissal (structural and accepted_risk change the score).
--
-- dragnet_scans: model 1 rows are the old count-based score and are never
-- backfilled; exposure is NULL for them, and so is any scan that measured nothing.
-- dragnet_dismissals: kind says what the dismissal does; expires is NULL when it
-- never ends, and an accepted_risk past its expiry puts the finding back to open.
-- findings.rule is NULL for rows written before this change.
-- reports.coverage is the JSON of the scan's coverage; '{}' marks a report stored before this change.

ALTER TABLE dragnet_scans ADD COLUMN model INTEGER NOT NULL DEFAULT 1;
ALTER TABLE dragnet_scans ADD COLUMN exposure INTEGER;
ALTER TABLE dragnet_scans ADD COLUMN structural INTEGER NOT NULL DEFAULT 0;
ALTER TABLE dragnet_scans ADD COLUMN rules INTEGER NOT NULL DEFAULT 0;
ALTER TABLE dragnet_scans ADD COLUMN files INTEGER NOT NULL DEFAULT 0;

ALTER TABLE dragnet_dismissals ADD COLUMN kind TEXT NOT NULL DEFAULT 'false_positive'
	CHECK (kind IN ('false_positive', 'structural', 'accepted_risk'));
ALTER TABLE dragnet_dismissals ADD COLUMN expires TEXT;

ALTER TABLE findings ADD COLUMN rule TEXT;

ALTER TABLE reports ADD COLUMN coverage TEXT NOT NULL DEFAULT '{}';
