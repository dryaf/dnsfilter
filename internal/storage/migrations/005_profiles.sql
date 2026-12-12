CREATE TABLE profiles (
    id TEXT PRIMARY KEY CHECK(id <> 'default'),
    disabled INTEGER NOT NULL CHECK(disabled IN (0,1)),
    primary_role TEXT NOT NULL CHECK(primary_role IN ('inherit','family','malware','unfiltered')),
    ad_mode TEXT NOT NULL CHECK(ad_mode IN ('inherit','off','upstream','local','hybrid'))
) STRICT;

-- NULL is an explicit exception to a broader assignment, using the default.
CREATE TABLE profile_assignments (
    cidr TEXT PRIMARY KEY,
    profile TEXT REFERENCES profiles(id) ON DELETE CASCADE
) STRICT;
CREATE TABLE profile_lists (
    profile TEXT NOT NULL REFERENCES profiles(id) ON DELETE CASCADE,
    source TEXT NOT NULL REFERENCES blocklists(name) ON DELETE RESTRICT,
    PRIMARY KEY (profile,source)
) STRICT, WITHOUT ROWID;
CREATE INDEX profile_source ON profile_lists(source);
CREATE TABLE profile_rules (
    profile TEXT NOT NULL REFERENCES profiles(id) ON DELETE CASCADE,
    domain INTEGER NOT NULL REFERENCES domains(id),
    scope TEXT NOT NULL CHECK(scope IN ('exact','suffix')),
    action TEXT NOT NULL CHECK(action IN ('allow','deny')),
    expires INTEGER NOT NULL CHECK(expires >= 0),
    PRIMARY KEY (profile,domain,scope)
) STRICT, WITHOUT ROWID;
CREATE INDEX profile_domain ON profile_rules(domain);
CREATE INDEX profile_expiry ON profile_rules(expires);
