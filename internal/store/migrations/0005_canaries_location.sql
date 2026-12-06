-- 0005_canaries_location: where a canary is suggested to live. Generate names
-- the file or route that fits the app's own layout; the source patch is what
-- actually plants it, and a URL-only app has no file, so the column is nullable.

ALTER TABLE canaries ADD COLUMN location TEXT;
