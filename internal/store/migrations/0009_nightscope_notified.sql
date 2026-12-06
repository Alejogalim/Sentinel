-- 0009_nightscope_notified: what an alert covered, and what a run's webhook
-- said when it failed.
--
-- notified_at is nullable on purpose: NULL means "this hit has never been in a
-- delivered alert", which is what the next run selects. Marking only the hits a
-- message actually listed keeps the rest queued for the following sweep instead
-- of losing them behind a cap.
--
-- own_listings is the app's own store listings (track ids or exact seller
-- names), so the lookalike source does not report the app to itself.

ALTER TABLE nightscope_hits ADD COLUMN notified_at TEXT;
ALTER TABLE nightscope_runs ADD COLUMN notify_error TEXT;
ALTER TABLE nightscope_settings ADD COLUMN own_listings TEXT;
