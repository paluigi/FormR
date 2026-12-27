-- Admin sessions, so that each login can be ended on its own.
-- The cookie holds a random token; this table keeps only its SHA-256.

CREATE TABLE sessions (
    id             TEXT PRIMARY KEY,
    created_at     DATETIME NOT NULL,
    last_seen_at   DATETIME NOT NULL,
    expires_at     DATETIME NOT NULL,
    ip             TEXT,
    user_agent     TEXT,
    -- Fingerprint of the credentials the session was opened with. Changing
    -- ADMIN_PASSWORD ends every session opened before.
    credential     TEXT NOT NULL,
    -- Whether the second factor was given, for when two-factor is on.
    totp_verified  INTEGER NOT NULL DEFAULT 0
);
