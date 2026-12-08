-- 0026_canaries_v2: the marks grew from four code shapes to the kinds a copying
-- agent actually carries (visible copy, a seed record, a route, a CSS name, a
-- page tag). Three of the new fields are what the screen and the check need:
--
-- placement is the sentence a person reads ("src/screens/Stats.tsx - the
-- empty-state paragraph"), while location stays the bare file the patch uses.
-- origin records whether a model wrote the mark ("ai") or the template did
-- ("template"), so the screen can say which without guessing.
-- status is the last check result ("new", "in_source", "shipped", "live",
-- "missing"), and checked is when that check ran. Both are set by Check, never
-- by generation: a mark that was never checked stays "new".

ALTER TABLE canaries ADD COLUMN placement TEXT NOT NULL DEFAULT '';
ALTER TABLE canaries ADD COLUMN origin TEXT NOT NULL DEFAULT 'template';
ALTER TABLE canaries ADD COLUMN status TEXT NOT NULL DEFAULT 'new';
ALTER TABLE canaries ADD COLUMN checked TEXT;
