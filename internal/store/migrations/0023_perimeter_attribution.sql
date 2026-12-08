-- Perimeter attribution. The sessions and events tables existed since 0001 but
-- nothing wrote to them: a session lived for ten minutes in the gateway's map
-- and then vanished. Evidence needs the opposite: a durable record of which
-- client received which marked bytes, and when.
--
-- Columns are additive so a database written by an older build keeps working;
-- signals is a JSON array because a session may raise several.

ALTER TABLE sessions ADD COLUMN requests INTEGER NOT NULL DEFAULT 0;
ALTER TABLE sessions ADD COLUMN reason TEXT;
ALTER TABLE sessions ADD COLUMN signals TEXT;

CREATE INDEX sessions_last_seen ON sessions (last_seen);
