CREATE TABLE blocklists (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT UNIQUE NOT NULL,
    location TEXT NOT NULL,
    format TEXT NOT NULL CHECK(format IN ('domains','wildcard')),
    enabled INTEGER NOT NULL DEFAULT 1,
    active INTEGER REFERENCES revisions(id) ON DELETE SET NULL,
    previous INTEGER REFERENCES revisions(id) ON DELETE SET NULL,
    generation INTEGER NOT NULL DEFAULT 0,
    last_success INTEGER NOT NULL DEFAULT 0,
    next_check INTEGER NOT NULL DEFAULT 0,
    failures INTEGER NOT NULL DEFAULT 0,
    last_error TEXT NOT NULL DEFAULT ''
) STRICT;
CREATE TABLE seeded_presets (name TEXT PRIMARY KEY) STRICT;
CREATE TABLE revisions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    list_id INTEGER NOT NULL REFERENCES blocklists(id) ON DELETE CASCADE,
    checksum TEXT NOT NULL,
    entries INTEGER NOT NULL,
    etag TEXT NOT NULL,
    modified TEXT NOT NULL,
    created INTEGER NOT NULL
) STRICT;
CREATE INDEX revisions_list ON revisions(list_id);
CREATE TABLE domains (id INTEGER PRIMARY KEY, name TEXT UNIQUE NOT NULL) STRICT;
CREATE TABLE domain_sources (
    revision INTEGER NOT NULL REFERENCES revisions(id) ON DELETE CASCADE,
    domain INTEGER NOT NULL REFERENCES domains(id),
    PRIMARY KEY (revision,domain)
) STRICT, WITHOUT ROWID;
CREATE INDEX domain_membership ON domain_sources(domain);
CREATE TABLE custom_rules (
    domain INTEGER NOT NULL REFERENCES domains(id),
    scope TEXT NOT NULL CHECK(scope IN ('exact','suffix')),
    action TEXT NOT NULL CHECK(action IN ('allow','deny')),
    expires INTEGER NOT NULL,
    PRIMARY KEY(domain,scope)
) STRICT, WITHOUT ROWID;
CREATE INDEX rule_expiry ON custom_rules(expires);
CREATE TABLE update_history (
    id INTEGER PRIMARY KEY, source TEXT NOT NULL, checked INTEGER NOT NULL,
    outcome TEXT NOT NULL, checksum TEXT NOT NULL, entries INTEGER NOT NULL,
    active_revision INTEGER
) STRICT;
CREATE INDEX history_time ON update_history(checked);
