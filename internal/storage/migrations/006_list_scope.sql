-- Existing enabled feeds remain part of the gateway default policy.
ALTER TABLE blocklists ADD COLUMN profiles_only INTEGER NOT NULL DEFAULT 0
    CHECK(profiles_only IN (0,1));
