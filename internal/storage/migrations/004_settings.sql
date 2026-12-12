CREATE TABLE settings (
    id INTEGER PRIMARY KEY CHECK(id = 1),
    revision INTEGER NOT NULL CHECK(revision > 0),
    history_rows INTEGER NOT NULL CHECK(history_rows IN (10,25,50))
) STRICT;
INSERT INTO settings VALUES (1,1,25);
