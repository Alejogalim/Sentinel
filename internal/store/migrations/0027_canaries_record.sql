-- 0027_canaries_record: a mark can now be a whole catalogue record, so the row
-- it plants travels with the mark.
--
-- body holds the record as compact JSON (the object that goes into the app's
-- data file), and the mark's value stays the record's id: that id is what a
-- decoder looks for in a clone, and what the ledger and the check report. Every
-- other kind leaves body empty, which is why the column defaults to '' rather
-- than NULL: a reader never has to distinguish "no body" from "no column".

ALTER TABLE canaries ADD COLUMN body TEXT NOT NULL DEFAULT '';
