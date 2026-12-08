-- Retention and recognition. Two additions to the durable session row:
--
-- ip_hash is a keyed hash of the address. It is what lets the gateway recognise
-- a returning client after the raw address has been removed by the retention
-- sweep, without keeping the address itself.
--
-- records is the distinct-record count the gateway's budget had reached, so a
-- restart does not hand a returning copier a fresh 300-record allowance.

ALTER TABLE sessions ADD COLUMN ip_hash TEXT;
ALTER TABLE sessions ADD COLUMN records INTEGER NOT NULL DEFAULT 0;

CREATE INDEX sessions_ip_hash ON sessions (ip_hash);
