-- FormR schema.
-- Timestamps are fixed-width UTC RFC 3339 strings, so they sort chronologically as text.

CREATE TABLE settings (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE forms (
    id                  TEXT PRIMARY KEY,
    name                TEXT NOT NULL,
    fields_json         TEXT NOT NULL,
    success_message     TEXT NOT NULL DEFAULT 'Thank you! Your message has been sent.',
    notify_emails       TEXT NOT NULL DEFAULT '',
    notify_telegram_ids TEXT NOT NULL DEFAULT '',
    created_at          DATETIME NOT NULL,
    updated_at          DATETIME NOT NULL
);

CREATE TABLE submissions (
    id              TEXT PRIMARY KEY,
    form_id         TEXT NOT NULL REFERENCES forms(id) ON DELETE CASCADE,
    data_json       TEXT NOT NULL,
    files_json      TEXT NOT NULL DEFAULT '[]',
    sender_ip       TEXT,
    email_status    TEXT,
    telegram_status TEXT,
    created_at      DATETIME NOT NULL
);

CREATE INDEX idx_submissions_form_created ON submissions (form_id, created_at DESC);
