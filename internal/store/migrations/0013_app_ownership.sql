-- 0013_app_ownership: the token an app publishes to prove the operator may test
-- it. It is not a secret: it is a name the owner puts at a public location on
-- purpose (/.well-known/sentinel-vantage.txt or a TXT record), which is what
-- turns "trust me, it's mine" into a fact a run can check.
--
-- Empty means no proof has been minted yet: a loopback or private target needs
-- none, and a public one is refused until there is one.
ALTER TABLE apps ADD COLUMN ownership_token TEXT NOT NULL DEFAULT '';
