//! SQLite access for settings, forms and submissions.
//!
//! Values always travel as bind parameters; the SQL strings are literals.

use anyhow::Context;
use sqlx::sqlite::SqliteRow;
use sqlx::{Row, SqlitePool};

use crate::models::{Form, Submission};
use crate::util::split_list;

/// Key of the newline-separated list of origins allowed to embed forms.
pub const ALLOWED_ORIGINS_KEY: &str = "allowed_origins";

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
    let total = count_submissions(pool, form_id).await?;
    let rows = sqlx::query(
        "SELECT id, form_id, data_json, files_json, sender_ip, email_status,
                telegram_status, created_at
         FROM submissions
         WHERE form_id = ?
         ORDER BY created_at DESC, rowid DESC
         LIMIT ? OFFSET ?",
    )
    .bind(form_id)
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

/// Deletes a submission row. Uploaded files are deliberately left in storage.
pub async fn delete_submission(pool: &SqlitePool, id: &str) -> anyhow::Result<bool> {
    let result = sqlx::query("DELETE FROM submissions WHERE id = ?")
        .bind(id)
        .execute(pool)
        .await
        .context("cannot delete submission")?;
    Ok(result.rows_affected() > 0)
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
