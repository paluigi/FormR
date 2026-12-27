//! SQLite access for settings, forms and submissions.
//!
//! Values always travel as bind parameters; the SQL strings are literals.

use anyhow::Context;
use sqlx::sqlite::SqliteRow;
use sqlx::{Row, SqlitePool};

use crate::models::{ApiKey, Form, Session, Submission};
use crate::totp::TwoFactor;
use crate::util::split_list;

/// Key of the newline-separated list of origins allowed to embed forms.
pub const ALLOWED_ORIGINS_KEY: &str = "allowed_origins";

/// Keys of the two-factor settings: the secret in base32, whether the code for
/// it was confirmed, a hash for every backup code not used yet, and the last
/// time step whose code was accepted (to prevent replay within the skew window).
pub const TOTP_SECRET_KEY: &str = "totp_secret";
pub const TOTP_ENABLED_KEY: &str = "totp_enabled";
pub const TOTP_BACKUP_KEY: &str = "totp_backup";
pub const TOTP_LAST_STEP_KEY: &str = "totp_last_step";

/// A form together with the number of submissions it has received.
#[derive(Debug, Clone)]
pub struct FormSummary {
    pub form: Form,
    pub submissions: i64,
}

/// One page of submissions plus the total they were drawn from.
#[derive(Debug, Clone)]
pub struct SubmissionPage {
    pub items: Vec<Submission>,
    pub total: i64,
}

/// Reads a stored setting.
pub async fn get_setting(pool: &SqlitePool, key: &str) -> anyhow::Result<Option<String>> {
    sqlx::query_scalar::<_, String>("SELECT value FROM settings WHERE key = ?")
        .bind(key)
        .fetch_optional(pool)
        .await
        .context("cannot read setting")
}

/// Creates or replaces a setting.
pub async fn set_setting(pool: &SqlitePool, key: &str, value: &str) -> anyhow::Result<()> {
    sqlx::query(
        "INSERT INTO settings (key, value) VALUES (?, ?)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value",
    )
    .bind(key)
    .bind(value)
    .execute(pool)
    .await
    .context("cannot save setting")?;
    Ok(())
}

/// Removes a setting. One that is not there is no error.
pub async fn delete_setting(pool: &SqlitePool, key: &str) -> anyhow::Result<()> {
    sqlx::query("DELETE FROM settings WHERE key = ?")
        .bind(key)
        .execute(pool)
        .await
        .context("cannot remove setting")?;
    Ok(())
}

/// Two-factor authentication as it stands.
pub async fn get_two_factor(pool: &SqlitePool) -> anyhow::Result<TwoFactor> {
    let rows: Vec<(String, String)> = sqlx::query_as(
        "SELECT key, value FROM settings
         WHERE key IN ('totp_secret', 'totp_enabled', 'totp_backup')",
    )
    .fetch_all(pool)
    .await
    .context("cannot read the two-factor settings")?;
    let value = |name: &str| {
        rows.iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.as_str())
    };
    let Some(secret) = value(TOTP_SECRET_KEY) else {
        return Ok(TwoFactor::Off);
    };
    if value(TOTP_ENABLED_KEY) != Some("1") {
        return Ok(TwoFactor::Pending {
            secret: secret.to_owned(),
        });
    }
    // Backup codes that cannot be read count as used: the app's code still
    // lets the admin in, and a damaged list admits nobody.
    let backup = value(TOTP_BACKUP_KEY)
        .and_then(|saved| serde_json::from_str::<Vec<String>>(saved).ok())
        .unwrap_or_default();
    Ok(TwoFactor::On {
        secret: secret.to_owned(),
        backup,
    })
}

/// Stores a secret that waits for the code confirming it was scanned. Whatever
/// was set up before, backup codes included, no longer counts.
pub async fn set_two_factor_pending(pool: &SqlitePool, secret: &str) -> anyhow::Result<()> {
    set_setting(pool, TOTP_ENABLED_KEY, "0").await?;
    set_setting(pool, TOTP_SECRET_KEY, secret).await?;
    delete_setting(pool, TOTP_LAST_STEP_KEY).await?;
    save_two_factor_backup(pool, &[]).await
}

/// Switches two-factor authentication on. The flag is written last, so that an
/// interruption leaves it off rather than on without its backup codes.
pub async fn enable_two_factor(
    pool: &SqlitePool,
    secret: &str,
    backup: &[String],
) -> anyhow::Result<()> {
    save_two_factor_backup(pool, backup).await?;
    set_setting(pool, TOTP_SECRET_KEY, secret).await?;
    set_setting(pool, TOTP_ENABLED_KEY, "1").await
}

/// Last TOTP time step accepted, if any.
pub async fn get_totp_last_step(pool: &SqlitePool) -> anyhow::Result<Option<u64>> {
    Ok(get_setting(pool, TOTP_LAST_STEP_KEY)
        .await?
        .and_then(|value| value.parse::<u64>().ok()))
}

/// Records the most recent TOTP time step accepted so its code cannot be
/// replayed within the skew window.
pub async fn set_totp_last_step(pool: &SqlitePool, step: u64) -> anyhow::Result<()> {
    set_setting(pool, TOTP_LAST_STEP_KEY, &step.to_string()).await
}

/// Writes down which backup codes are left.
pub async fn save_two_factor_backup(pool: &SqlitePool, backup: &[String]) -> anyhow::Result<()> {
    let saved = serde_json::to_string(backup).context("cannot encode the backup codes")?;
    set_setting(pool, TOTP_BACKUP_KEY, &saved).await
}

/// Switches two-factor authentication off and forgets the secret. The secret
/// goes first: without one there is nothing to confirm, so an interruption
/// leaves it off rather than half on.
pub async fn clear_two_factor(pool: &SqlitePool) -> anyhow::Result<()> {
    delete_setting(pool, TOTP_SECRET_KEY).await?;
    delete_setting(pool, TOTP_ENABLED_KEY).await?;
    delete_setting(pool, TOTP_BACKUP_KEY).await?;
    delete_setting(pool, TOTP_LAST_STEP_KEY).await
}

/// Lists every form, most recently updated first.
pub async fn list_forms(pool: &SqlitePool) -> anyhow::Result<Vec<FormSummary>> {
    let rows = sqlx::query(
        "SELECT f.id, f.name, f.fields_json, f.success_message, f.notify_emails,
                f.notify_telegram_ids, f.created_at, f.updated_at,
                (SELECT COUNT(*) FROM submissions s WHERE s.form_id = f.id) AS submissions
         FROM forms f
         ORDER BY f.updated_at DESC, f.id",
    )
    .fetch_all(pool)
    .await
    .context("cannot list forms")?;

    rows.iter()
        .map(|row| {
            Ok(FormSummary {
                form: form_from_row(row)?,
                submissions: row.try_get("submissions")?,
            })
        })
        .collect()
}

/// Loads one form by id.
pub async fn get_form(pool: &SqlitePool, id: &str) -> anyhow::Result<Option<Form>> {
    let row = sqlx::query(
        "SELECT id, name, fields_json, success_message, notify_emails,
                notify_telegram_ids, created_at, updated_at
         FROM forms WHERE id = ?",
    )
    .bind(id)
    .fetch_optional(pool)
    .await
    .context("cannot load form")?;
    Ok(row.as_ref().map(form_from_row).transpose()?)
}

/// Inserts a form. Returns `false` when the id is already taken.
pub async fn insert_form(pool: &SqlitePool, form: &Form) -> anyhow::Result<bool> {
    let result = sqlx::query(
        "INSERT INTO forms (id, name, fields_json, success_message, notify_emails,
                            notify_telegram_ids, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(&form.id)
    .bind(&form.name)
    .bind(json_or_fallback(&form.fields, "[]"))
    .bind(&form.success_message)
    .bind(form.notify_emails.join("\n"))
    .bind(form.notify_telegram_ids.join("\n"))
    .bind(&form.created_at)
    .bind(&form.updated_at)
    .execute(pool)
    .await;

    match result {
        Ok(_) => Ok(true),
        Err(sqlx::Error::Database(ref error)) if error.is_unique_violation() => Ok(false),
        Err(error) => Err(error).context("cannot create form"),
    }
}

/// Saves an existing form. Returns `false` when it no longer exists.
pub async fn update_form(pool: &SqlitePool, form: &Form) -> anyhow::Result<bool> {
    let result = sqlx::query(
        "UPDATE forms
         SET name = ?, fields_json = ?, success_message = ?, notify_emails = ?,
             notify_telegram_ids = ?, updated_at = ?
         WHERE id = ?",
    )
    .bind(&form.name)
    .bind(json_or_fallback(&form.fields, "[]"))
    .bind(&form.success_message)
    .bind(form.notify_emails.join("\n"))
    .bind(form.notify_telegram_ids.join("\n"))
    .bind(&form.updated_at)
    .bind(&form.id)
    .execute(pool)
    .await
    .context("cannot save form")?;
    Ok(result.rows_affected() > 0)
}

/// Deletes a form. Submissions go with it through `ON DELETE CASCADE`.
pub async fn delete_form(pool: &SqlitePool, id: &str) -> anyhow::Result<bool> {
    let result = sqlx::query("DELETE FROM forms WHERE id = ?")
        .bind(id)
        .execute(pool)
        .await
        .context("cannot delete form")?;
    Ok(result.rows_affected() > 0)
}

/// Number of submissions a form has received.
pub async fn count_submissions(pool: &SqlitePool, form_id: &str) -> anyhow::Result<i64> {
    sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM submissions WHERE form_id = ?")
        .bind(form_id)
        .fetch_one(pool)
        .await
        .context("cannot count submissions")
}

/// Lists one page of a form's submissions, newest first.
pub async fn list_submissions(
    pool: &SqlitePool,
    form_id: &str,
    limit: i64,
    offset: i64,
) -> anyhow::Result<SubmissionPage> {
    search_submissions(pool, form_id, None, None, limit, offset).await
}

/// Lists one page of a form's submissions, newest first, leaving out those
/// received before `since` or from `until` on. Timestamps compare as text
/// because they are written with a fixed width, to the second, in UTC.
pub async fn search_submissions(
    pool: &SqlitePool,
    form_id: &str,
    since: Option<&str>,
    until: Option<&str>,
    limit: i64,
    offset: i64,
) -> anyhow::Result<SubmissionPage> {
    // Which statements apply depends on the span asked for; each is a literal.
    let (count_sql, list_sql): (&str, &str) = match (since, until) {
        (None, None) => (
            "SELECT COUNT(*) FROM submissions WHERE form_id = ?",
            "SELECT id, form_id, data_json, files_json, sender_ip, email_status,
                    telegram_status, created_at
             FROM submissions
             WHERE form_id = ?
             ORDER BY created_at DESC, rowid DESC
             LIMIT ? OFFSET ?",
        ),
        (Some(_), None) => (
            "SELECT COUNT(*) FROM submissions WHERE form_id = ? AND created_at >= ?",
            "SELECT id, form_id, data_json, files_json, sender_ip, email_status,
                    telegram_status, created_at
             FROM submissions
             WHERE form_id = ? AND created_at >= ?
             ORDER BY created_at DESC, rowid DESC
             LIMIT ? OFFSET ?",
        ),
        (None, Some(_)) => (
            "SELECT COUNT(*) FROM submissions WHERE form_id = ? AND created_at < ?",
            "SELECT id, form_id, data_json, files_json, sender_ip, email_status,
                    telegram_status, created_at
             FROM submissions
             WHERE form_id = ? AND created_at < ?
             ORDER BY created_at DESC, rowid DESC
             LIMIT ? OFFSET ?",
        ),
        (Some(_), Some(_)) => (
            "SELECT COUNT(*) FROM submissions
             WHERE form_id = ? AND created_at >= ? AND created_at < ?",
            "SELECT id, form_id, data_json, files_json, sender_ip, email_status,
                    telegram_status, created_at
             FROM submissions
             WHERE form_id = ? AND created_at >= ? AND created_at < ?
             ORDER BY created_at DESC, rowid DESC
             LIMIT ? OFFSET ?",
        ),
    };

    let mut count = sqlx::query_scalar::<_, i64>(count_sql).bind(form_id);
    if let Some(since) = since {
        count = count.bind(since);
    }
    if let Some(until) = until {
        count = count.bind(until);
    }
    let total = count
        .fetch_one(pool)
        .await
        .context("cannot count submissions")?;

    let mut list = sqlx::query(list_sql).bind(form_id);
    if let Some(since) = since {
        list = list.bind(since);
    }
    if let Some(until) = until {
        list = list.bind(until);
    }
    let rows = list
        .bind(limit)
        .bind(offset)
        .fetch_all(pool)
        .await
        .context("cannot list submissions")?;
    let items = rows
        .iter()
        .map(submission_from_row)
        .collect::<Result<Vec<_>, _>>()?;
    Ok(SubmissionPage { items, total })
}

/// Loads every submission of a form, newest first. Used for exports.
pub async fn all_submissions(pool: &SqlitePool, form_id: &str) -> anyhow::Result<Vec<Submission>> {
    let rows = sqlx::query(
        "SELECT id, form_id, data_json, files_json, sender_ip, email_status,
                telegram_status, created_at
         FROM submissions
         WHERE form_id = ?
         ORDER BY created_at DESC, rowid DESC",
    )
    .bind(form_id)
    .fetch_all(pool)
    .await
    .context("cannot load submissions")?;
    rows.iter()
        .map(submission_from_row)
        .collect::<Result<Vec<_>, _>>()
        .context("cannot decode submissions")
}

/// Loads one submission by id.
pub async fn get_submission(pool: &SqlitePool, id: &str) -> anyhow::Result<Option<Submission>> {
    let row = sqlx::query(
        "SELECT id, form_id, data_json, files_json, sender_ip, email_status,
                telegram_status, created_at
         FROM submissions WHERE id = ?",
    )
    .bind(id)
    .fetch_optional(pool)
    .await
    .context("cannot load submission")?;
    row.as_ref()
        .map(submission_from_row)
        .transpose()
        .context("cannot decode the submission")
}

/// Records a submission before any notification is attempted.
pub async fn insert_submission(pool: &SqlitePool, submission: &Submission) -> anyhow::Result<()> {
    sqlx::query(
        "INSERT INTO submissions (id, form_id, data_json, files_json, sender_ip,
                                  email_status, telegram_status, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(&submission.id)
    .bind(&submission.form_id)
    .bind(json_or_fallback(&submission.data, "{}"))
    .bind(json_or_fallback(&submission.files, "[]"))
    .bind(&submission.sender_ip)
    .bind(&submission.email_status)
    .bind(&submission.telegram_status)
    .bind(&submission.created_at)
    .execute(pool)
    .await
    .context("cannot save submission")?;
    Ok(())
}

/// Overwrites both delivery statuses after notifications were attempted.
pub async fn set_delivery_status(
    pool: &SqlitePool,
    submission_id: &str,
    email_status: &str,
    telegram_status: &str,
) -> anyhow::Result<()> {
    sqlx::query("UPDATE submissions SET email_status = ?, telegram_status = ? WHERE id = ?")
        .bind(email_status)
        .bind(telegram_status)
        .bind(submission_id)
        .execute(pool)
        .await
        .context("cannot update delivery statuses")?;
    Ok(())
}

/// Deletes a submission row. Uploaded files are removed by the caller.
pub async fn delete_submission(pool: &SqlitePool, id: &str) -> anyhow::Result<bool> {
    let result = sqlx::query("DELETE FROM submissions WHERE id = ?")
        .bind(id)
        .execute(pool)
        .await
        .context("cannot delete submission")?;
    Ok(result.rows_affected() > 0)
}

/// Opens a session, through its second factor or not, as the login decided.
/// A session with the same token, which only a collision of random tokens
/// could produce, is replaced.
pub async fn insert_session(
    pool: &SqlitePool,
    session: &Session,
    credential: &str,
) -> anyhow::Result<()> {
    sqlx::query(
        "INSERT INTO sessions (id, created_at, last_seen_at, expires_at, ip, user_agent,
                               credential, totp_verified)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT(id) DO UPDATE SET
            created_at = excluded.created_at,
            last_seen_at = excluded.last_seen_at,
            expires_at = excluded.expires_at,
            ip = excluded.ip,
            user_agent = excluded.user_agent,
            credential = excluded.credential,
            totp_verified = excluded.totp_verified",
    )
    .bind(&session.id)
    .bind(&session.created_at)
    .bind(&session.last_seen_at)
    .bind(&session.expires_at)
    .bind(&session.ip)
    .bind(&session.user_agent)
    .bind(credential)
    .bind(i64::from(session.totp_verified))
    .execute(pool)
    .await
    .context("cannot save the session")?;
    Ok(())
}

/// Loads a session by the hash of its token.
pub async fn get_session(
    pool: &SqlitePool,
    id: &str,
    credential: &str,
) -> anyhow::Result<Option<Session>> {
    let row = sqlx::query(
        "SELECT id, created_at, last_seen_at, expires_at, ip, user_agent, totp_verified
         FROM sessions WHERE id = ? AND credential = ?",
    )
    .bind(id)
    .bind(credential)
    .fetch_optional(pool)
    .await
    .context("cannot load the session")?;
    row.as_ref()
        .map(session_from_row)
        .transpose()
        .context("cannot decode the session")
}

/// Writes down that the session was seen at `now`.
pub async fn touch_session(pool: &SqlitePool, id: &str, now: &str) -> anyhow::Result<()> {
    sqlx::query("UPDATE sessions SET last_seen_at = ? WHERE id = ?")
        .bind(now)
        .bind(id)
        .execute(pool)
        .await
        .context("cannot record the session's use")?;
    Ok(())
}

/// Records that the second factor was given for a session. `false` when there
/// was no such session left to let in.
pub async fn verify_session(pool: &SqlitePool, id: &str) -> anyhow::Result<bool> {
    let result = sqlx::query("UPDATE sessions SET totp_verified = 1 WHERE id = ?")
        .bind(id)
        .execute(pool)
        .await
        .context("cannot record the session's second factor")?;
    Ok(result.rows_affected() > 0)
}

/// Asks every session but `keep` for its second factor the next time it is
/// used. Called when two-factor authentication is switched on, so that logins
/// opened with a password alone do not outlive the change.
pub async fn unverify_other_sessions(pool: &SqlitePool, keep: &str) -> anyhow::Result<u64> {
    let result =
        sqlx::query("UPDATE sessions SET totp_verified = 0 WHERE id <> ? AND totp_verified = 1")
            .bind(keep)
            .execute(pool)
            .await
            .context("cannot ask the other sessions for their second factor")?;
    Ok(result.rows_affected())
}

/// Records that no session owes a second factor any more. Called when
/// two-factor authentication is switched off, so that the sessions it had
/// asked for a code are not left hanging.
pub async fn verify_all_sessions(pool: &SqlitePool) -> anyhow::Result<()> {
    sqlx::query("UPDATE sessions SET totp_verified = 1")
        .execute(pool)
        .await
        .context("cannot record that no second factor is needed")?;
    Ok(())
}

/// Ends one session. `false` when there was none left to end.
pub async fn delete_session(pool: &SqlitePool, id: &str) -> anyhow::Result<bool> {
    let result = sqlx::query("DELETE FROM sessions WHERE id = ?")
        .bind(id)
        .execute(pool)
        .await
        .context("cannot end the session")?;
    Ok(result.rows_affected() > 0)
}

/// Ends every session but `keep`, and returns how many that were.
pub async fn delete_sessions_except(pool: &SqlitePool, keep: &str) -> anyhow::Result<u64> {
    let result = sqlx::query("DELETE FROM sessions WHERE id <> ?")
        .bind(keep)
        .execute(pool)
        .await
        .context("cannot end the other sessions")?;
    Ok(result.rows_affected())
}

/// Ends every session that is over: run out by `now`, not seen since
/// `idle_before`, or still without its second factor at `unverified_before`,
/// which is counted from the password and gives the code a short while.
/// Returns how many that were.
pub async fn delete_expired_sessions(
    pool: &SqlitePool,
    now: &str,
    idle_before: &str,
    unverified_before: &str,
) -> anyhow::Result<u64> {
    let result = sqlx::query(
        "DELETE FROM sessions
         WHERE expires_at <= ? OR last_seen_at <= ?
            OR (totp_verified = 0 AND created_at <= ?)",
    )
    .bind(now)
    .bind(idle_before)
    .bind(unverified_before)
    .execute(pool)
    .await
    .context("cannot remove ended sessions")?;
    Ok(result.rows_affected())
}

/// Every live session, most recently used first. `now` and `idle_before`
/// bound a live one, as for [`delete_expired_sessions`].
pub async fn list_sessions(
    pool: &SqlitePool,
    now: &str,
    idle_before: &str,
) -> anyhow::Result<Vec<Session>> {
    let rows = sqlx::query(
        "SELECT id, created_at, last_seen_at, expires_at, ip, user_agent, totp_verified
         FROM sessions
         WHERE expires_at > ? AND last_seen_at > ?
         ORDER BY last_seen_at DESC, rowid DESC",
    )
    .bind(now)
    .bind(idle_before)
    .fetch_all(pool)
    .await
    .context("cannot list the sessions")?;
    rows.iter()
        .map(session_from_row)
        .collect::<Result<Vec<_>, _>>()
        .context("cannot decode the sessions")
}

/// Stores an API key. Returns `false` when a key with the same hash is
/// already stored, which only a collision of random keys could produce.
pub async fn insert_api_key(pool: &SqlitePool, key: &ApiKey) -> anyhow::Result<bool> {
    let result = sqlx::query(
        "INSERT INTO api_keys (id, name, prefix, read_only, created_at, last_seen_at)
         VALUES (?, ?, ?, ?, ?, ?)",
    )
    .bind(&key.id)
    .bind(&key.name)
    .bind(&key.prefix)
    .bind(i64::from(key.read_only))
    .bind(&key.created_at)
    .bind(&key.last_seen_at)
    .execute(pool)
    .await;

    match result {
        Ok(_) => Ok(true),
        Err(sqlx::Error::Database(ref error)) if error.is_unique_violation() => Ok(false),
        Err(error) => Err(error).context("cannot store the API key"),
    }
}

/// Loads an API key by the hash of it, as a request presents it.
pub async fn get_api_key(pool: &SqlitePool, id: &str) -> anyhow::Result<Option<ApiKey>> {
    let row = sqlx::query(
        "SELECT id, name, prefix, read_only, created_at, last_seen_at
         FROM api_keys WHERE id = ?",
    )
    .bind(id)
    .fetch_optional(pool)
    .await
    .context("cannot load the API key")?;
    row.as_ref()
        .map(api_key_from_row)
        .transpose()
        .context("cannot decode the API key")
}

/// Every API key, newest first.
pub async fn list_api_keys(pool: &SqlitePool) -> anyhow::Result<Vec<ApiKey>> {
    let rows = sqlx::query(
        "SELECT id, name, prefix, read_only, created_at, last_seen_at
         FROM api_keys
         ORDER BY created_at DESC, rowid DESC",
    )
    .fetch_all(pool)
    .await
    .context("cannot list the API keys")?;
    rows.iter()
        .map(api_key_from_row)
        .collect::<Result<Vec<_>, _>>()
        .context("cannot decode the API keys")
}

/// Writes down that the key was used at `now`.
pub async fn touch_api_key(pool: &SqlitePool, id: &str, now: &str) -> anyhow::Result<()> {
    sqlx::query("UPDATE api_keys SET last_seen_at = ? WHERE id = ?")
        .bind(now)
        .bind(id)
        .execute(pool)
        .await
        .context("cannot record the API key's use")?;
    Ok(())
}

/// Revokes an API key. `false` when there was none left to revoke.
pub async fn delete_api_key(pool: &SqlitePool, id: &str) -> anyhow::Result<bool> {
    let result = sqlx::query("DELETE FROM api_keys WHERE id = ?")
        .bind(id)
        .execute(pool)
        .await
        .context("cannot revoke the API key")?;
    Ok(result.rows_affected() > 0)
}

fn api_key_from_row(row: &SqliteRow) -> Result<ApiKey, sqlx::Error> {
    Ok(ApiKey {
        id: row.try_get("id")?,
        name: row.try_get("name")?,
        prefix: row.try_get("prefix")?,
        read_only: row
            .try_get::<i64, _>("read_only")
            .is_ok_and(|flag| flag != 0),
        created_at: row.try_get("created_at")?,
        last_seen_at: row.try_get("last_seen_at")?,
    })
}

fn session_from_row(row: &SqliteRow) -> Result<Session, sqlx::Error> {
    Ok(Session {
        id: row.try_get("id")?,
        created_at: row.try_get("created_at")?,
        last_seen_at: row.try_get("last_seen_at")?,
        expires_at: row.try_get("expires_at")?,
        ip: row.try_get("ip")?,
        user_agent: row.try_get("user_agent")?,
        totp_verified: row
            .try_get::<i64, _>("totp_verified")
            .is_ok_and(|flag| flag != 0),
    })
}

fn form_from_row(row: &SqliteRow) -> Result<Form, sqlx::Error> {
    let fields_json: String = row.try_get("fields_json")?;
    let notify_emails: String = row.try_get("notify_emails")?;
    let notify_telegram_ids: String = row.try_get("notify_telegram_ids")?;
    Ok(Form {
        id: row.try_get("id")?,
        name: row.try_get("name")?,
        fields: serde_json::from_str(&fields_json).unwrap_or_default(),
        success_message: row.try_get("success_message")?,
        notify_emails: split_list(&notify_emails),
        notify_telegram_ids: split_list(&notify_telegram_ids),
        created_at: row.try_get("created_at")?,
        updated_at: row.try_get("updated_at")?,
    })
}

fn submission_from_row(row: &SqliteRow) -> Result<Submission, sqlx::Error> {
    let data_json: String = row.try_get("data_json")?;
    let files_json: String = row.try_get("files_json")?;
    Ok(Submission {
        id: row.try_get("id")?,
        form_id: row.try_get("form_id")?,
        data: serde_json::from_str(&data_json).unwrap_or_default(),
        files: serde_json::from_str(&files_json).unwrap_or_default(),
        sender_ip: row.try_get("sender_ip")?,
        email_status: row.try_get("email_status")?,
        telegram_status: row.try_get("telegram_status")?,
        created_at: row.try_get("created_at")?,
    })
}

/// Serialises `value`, falling back to `fallback` if it cannot be represented.
fn json_or_fallback<T: serde::Serialize>(value: &T, fallback: &str) -> String {
    serde_json::to_string(value).unwrap_or_else(|_| fallback.to_owned())
}
