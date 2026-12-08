-- The honest files (AGENTS.md, llms.txt) tell agents the terms and where to ask
-- for permission. Until now they always carried a placeholder licence and
-- owner@example.com, because the app had nowhere to store the real answer.
-- Both are optional: an app that sets neither keeps the safe placeholder.

ALTER TABLE apps ADD COLUMN license TEXT;
ALTER TABLE apps ADD COLUMN contact TEXT;
