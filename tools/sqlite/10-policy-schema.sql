PRAGMA journal_mode=WAL;
CREATE TABLE IF NOT EXISTS meta(k TEXT PRIMARY KEY,v TEXT NOT NULL);
          CREATE TABLE IF NOT EXISTS bindings(seq INTEGER PRIMARY KEY,id TEXT NOT NULL UNIQUE,kind TEXT NOT NULL,scope TEXT NOT NULL,policy TEXT NOT NULL,statements INTEGER NOT NULL);
          CREATE INDEX IF NOT EXISTS bindings_scope ON bindings(kind,scope);
          CREATE TABLE IF NOT EXISTS scopes(kind TEXT NOT NULL,scope TEXT NOT NULL,PRIMARY KEY(kind,scope)) WITHOUT ROWID;
          CREATE TABLE IF NOT EXISTS operations(id TEXT PRIMARY KEY,revision INTEGER NOT NULL,request TEXT NOT NULL);
          CREATE TABLE IF NOT EXISTS identity_entities(
            kind TEXT NOT NULL CHECK(kind IN ('user','group','role')),
            id TEXT NOT NULL,
            deleted INTEGER NOT NULL CHECK(deleted IN (0,1)),
            payload TEXT NOT NULL,
            CHECK((deleted=1 AND payload='') OR (deleted=0 AND length(payload)>0)),
            PRIMARY KEY(kind,id)
          ) WITHOUT ROWID;
