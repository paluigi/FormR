-- API keys, for programs and AI agents that work on the forms.
-- As with sessions, only the SHA-256 of a key is stored, never the key.

CREATE TABLE api_keys (
    id            TEXT PRIMARY KEY,  -- SHA-256 of the key, in hex
    name          TEXT NOT NULL,
    prefix        TEXT NOT NULL,     -- the key's first characters, to tell keys apart
    read_only     INTEGER NOT NULL DEFAULT 0,
    created_at    DATETIME NOT NULL,
    last_seen_at  DATETIME
);
