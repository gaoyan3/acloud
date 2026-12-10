PRAGMA journal_mode=WAL;
CREATE TABLE IF NOT EXISTS scoped_review_cache(id INTEGER PRIMARY KEY CHECK(id=1), version INTEGER NOT NULL, document TEXT NOT NULL);
