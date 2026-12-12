CREATE TABLE statistics_hourly (
    hour INTEGER NOT NULL,
    outcome TEXT NOT NULL CHECK (outcome IN ('ordinary','confirmed','inferred','failure')),
    source TEXT NOT NULL,
    count INTEGER NOT NULL CHECK (count > 0),
    PRIMARY KEY (hour, outcome, source)
) STRICT, WITHOUT ROWID;

-- Independent of policy domains. Expiring or purging these names never
-- changes a rule, and they cannot become candidates for DNS filtering.
CREATE TABLE upstream_observations (
    domain TEXT NOT NULL,
    resolver_role TEXT NOT NULL,
    ede INTEGER NOT NULL CHECK (ede BETWEEN 15 AND 18),
    query_type INTEGER NOT NULL,
    first_seen INTEGER NOT NULL,
    last_seen INTEGER NOT NULL,
    count INTEGER NOT NULL CHECK (count > 0),
    expires INTEGER NOT NULL,
    PRIMARY KEY (domain, resolver_role, ede, query_type)
) STRICT, WITHOUT ROWID;
CREATE INDEX observation_expiry ON upstream_observations(expires);
CREATE INDEX observation_seen ON upstream_observations(last_seen);
