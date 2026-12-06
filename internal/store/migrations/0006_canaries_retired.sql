-- 0006_canaries_retired: a regenerated set does not delete the marks it
-- replaces. Old marks stay in the table marked retired, so Decode still
-- recognises a copy that carries them, while active lists (Witness, Maze, the
-- Tripwire screen) show only the current set.

ALTER TABLE canaries ADD COLUMN retired INTEGER NOT NULL DEFAULT 0;
