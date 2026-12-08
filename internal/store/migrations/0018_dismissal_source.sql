-- 0018_dismissal_source: who marked a Dragnet finding "Not an issue".
--
-- 'user' is the Sentinel screen (and every row written before this column).
-- 'agent' is an MCP client that dismissed a false positive with a reason. The
-- screen shows the two apart, so the user can see what an agent decided.
ALTER TABLE dragnet_dismissals ADD COLUMN source TEXT NOT NULL DEFAULT 'user'
	CHECK (source IN ('user', 'agent'));
