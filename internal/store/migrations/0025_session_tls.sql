-- The handshake fingerprint of the client that opened the session. Unlike the
-- User-Agent it cannot be typed by hand: it is what the TLS stack actually said.
-- Optional: a plain-HTTP deployment leaves it empty.

ALTER TABLE sessions ADD COLUMN tls TEXT;
