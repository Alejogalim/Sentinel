-- Nightscope's product settings: forks the operator watches, and the local
-- 14-day trial. Tokens are not stored here; they live in a 0600 file shared by
-- the core and Nucleus (see internal/nightscope/secrets.go).
ALTER TABLE nightscope_settings ADD COLUMN watch_repos TEXT;
ALTER TABLE nightscope_settings ADD COLUMN trial_started TEXT;
