//! End-to-end tests of the HTTP application: real router, real SQLite file.

mod common;

use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::http::StatusCode;
use common::{
    FORM, TestApp, bytes, contact_rows, contact_rows_with_file, cookie_of, field, file, form_body,
    get, header_value, multipart_body, options, post, request, text, valid_values,
};
use formr::models::{MAX_PARTS, MAX_SUBMISSION_CHARS};
use formr::notify::test_support::RecordingChannel;
use formr::repository;
use sha2::{Digest, Sha256};

const OK: StatusCode = StatusCode::OK;
const SEE_OTHER: StatusCode = StatusCode::SEE_OTHER;

async fn submit(app: &TestApp, form_id: &str, parts: &[common::Part]) -> axum::response::Response {
    let (content_type, body) = multipart_body(parts);
    app.send(post(format!("/api/submit/{form_id}"), body, &content_type))
        .await
}

async fn stored(app: &TestApp, form_id: &str) -> Vec<formr::models::Submission> {
    repository::list_submissions(&app.state.db, form_id, 100, 0)
        .await
        .expect("submissions can be listed")
        .items
}

/// Like [`stored`], waiting briefly for background notification delivery to
/// finish recording its outcomes.
async fn stored_settled(app: &TestApp, form_id: &str) -> Vec<formr::models::Submission> {
    let mut rows = Vec::new();
    for _ in 0..200 {
        rows = stored(app, form_id).await;
        if rows.iter().all(|row| {
            row.email_status.as_deref() != Some("pending")
                && row.telegram_status.as_deref() != Some("pending")
        }) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    rows
}

#[tokio::test]
async fn admin_pages_require_a_valid_session() {
    let app = TestApp::new(&[]).await;

    let response = app.send(get("/admin/forms")).await;
    assert_eq!(response.status(), SEE_OTHER);
    assert_eq!(header_value(&response, "location"), "/login");
    assert_eq!(
        header_value(&response, "hx-redirect"),
        "",
        "not an htmx request"
    );

    // htmx is told to navigate instead of swapping the login form into place.
    let response = app
        .send(get("/admin/forms").header("hx-request", "true"))
        .await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(header_value(&response, "hx-redirect"), "/login");

    let response = app.send(get("/login")).await;
    assert_eq!(response.status(), OK);
    assert!(text(response).await.contains("Sign in"));

    // Forged, tampered and empty cookies are all refused.
    for cookie in [
        "formr_session=9999999999.nonce.deadbeef",
        "formr_session=garbage",
        "formr_session=",
    ] {
        let response = app.send(get("/admin/forms").cookie(cookie)).await;
        assert_eq!(response.status(), SEE_OTHER, "{cookie:?}");
    }

    let response = app
        .send(post("/login", "username=luigi&password=wrong", FORM))
        .await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert!(text(response).await.contains("Wrong username or password"));
}

#[tokio::test]
async fn login_issues_a_protected_cookie_and_honours_next() {
    let mut app = TestApp::new(&[("APP_URL", "http://forms.test")]).await;

    let response = app
        .send(post(
            "/login",
            "username=luigi&password=hunter2-hunter2&next=/admin/settings",
            FORM,
        ))
        .await;
    assert_eq!(response.status(), SEE_OTHER);
    assert_eq!(header_value(&response, "location"), "/admin/settings");
    let set_cookie = header_value(&response, "set-cookie");
    for attribute in ["formr_session=", "HttpOnly", "SameSite=Lax", "Max-Age="] {
        assert!(set_cookie.contains(attribute), "{set_cookie}");
    }
    assert!(
        !set_cookie.contains("Secure"),
        "a plain-http deployment must not set Secure: {set_cookie}"
    );

    let cookie = cookie_of(&response).expect("session cookie");
    let response = app.send(get("/admin/settings").cookie(&cookie)).await;
    assert_eq!(response.status(), OK);

    // An off-site `next` is never followed.
    let response = app
        .send(post(
            "/login",
            "username=luigi&password=hunter2-hunter2&next=https://evil.example.com",
            FORM,
        ))
        .await;
    assert_eq!(header_value(&response, "location"), "/admin/forms");

    // Logging out needs the session's token like any other change, and then
    // clears the cookie.
    let csrf = app.csrf(&cookie).await;
    let logout = post("/logout", "", FORM)
        .cookie(&cookie)
        .header("origin", app.origin());
    let response = app.send(logout.clone()).await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN, "no token");
    let response = app.send(logout.header("x-csrf-token", csrf)).await;
    assert_eq!(response.status(), SEE_OTHER);
    let set_cookie = header_value(&response, "set-cookie");
    assert!(set_cookie.contains("Max-Age=0") && set_cookie.contains("formr_session=;"));

    // Under https the cookie is limited to TLS.
    app = TestApp::new(&[("APP_URL", "https://forms.example.com")]).await;
    let response = app
        .send(post(
            "/login",
            "username=luigi&password=hunter2-hunter2",
            FORM,
        ))
        .await;
    let set_cookie = header_value(&response, "set-cookie");
    assert!(set_cookie.contains("; Secure"), "{set_cookie}");
}

/// The token inside a session cookie.
fn token_of(cookie: &str) -> &str {
    cookie.split_once('=').map_or("", |(_, token)| token)
}

/// Sessions live in the database: logging out or revoking one ends it for
/// good, and a password change ends them all.
#[tokio::test]
async fn sessions_can_be_ended_one_by_one_and_all_together() {
    let mut app = TestApp::new(&[("APP_URL", "https://forms.example.com")]).await;
    let login = post("/login", "username=luigi&password=hunter2-hunter2", FORM)
        .header("user-agent", "Mozilla/5.0 (X11; Linux) Firefox/128.0");

    // Over https the cookie takes the __Host- prefix, and each login is
    // another session.
    let first = cookie_of(&app.send(login.clone()).await).expect("first session");
    let second = cookie_of(&app.send(login.clone()).await).expect("second session");
    assert!(first.starts_with("__Host-formr_session="), "{first}");
    assert_ne!(first, second);
    for cookie in [&first, &second] {
        assert_eq!(
            app.send(get("/admin/forms").cookie(cookie)).await.status(),
            OK
        );
    }

    // The settings page lists every login, the one viewing it marked.
    let csrf = app.csrf(&first).await;
    let csrf_second = app.csrf(&second).await;
    assert_ne!(csrf, csrf_second, "each session has its own token");
    let page = text(app.send(get("/admin/settings").cookie(&first)).await).await;
    assert!(page.contains("<h2>Sessions</h2>"), "{page}");
    assert!(page.contains("Firefox"), "{page}");
    assert_eq!(page.matches("This session").count(), 1, "{page}");

    // Logging out ends the session for good: the old cookie is worth nothing.
    let logout = post("/logout", "", FORM)
        .cookie(&second)
        .header("origin", app.origin())
        .header("x-csrf-token", csrf_second);
    assert_eq!(app.send(logout).await.status(), SEE_OTHER);
    assert_eq!(
        app.send(get("/admin/forms").cookie(&second)).await.status(),
        SEE_OTHER,
        "an ended session leads to the login page"
    );
    assert_eq!(
        app.send(get("/admin/forms").cookie(&first)).await.status(),
        OK
    );

    // "End every other session" leaves the current one alone.
    let third = cookie_of(&app.send(login.clone()).await).expect("third session");
    let change = |path: &str| {
        post(path, "", FORM)
            .cookie(&first)
            .header("origin", app.origin())
            .header("x-csrf-token", csrf.clone())
    };
    assert_eq!(
        app.send(change("/admin/settings/sessions/revoke-all"))
            .await
            .status(),
        SEE_OTHER
    );
    assert_eq!(
        app.send(get("/admin/forms").cookie(&third)).await.status(),
        SEE_OTHER
    );
    assert_eq!(
        app.send(get("/admin/forms").cookie(&first)).await.status(),
        OK
    );
    let page = text(
        app.send(get("/admin/settings?signed-out=1").cookie(&first))
            .await,
    )
    .await;
    assert!(page.contains("Every other session was ended."), "{page}");

    // One session by its id; an id that names nothing changes nothing.
    let fourth = cookie_of(&app.send(login.clone()).await).expect("fourth session");
    let id = formr::auth::SessionManager::token_hash(token_of(&fourth));
    assert_eq!(
        app.send(change(&format!("/admin/settings/sessions/{id}/revoke")))
            .await
            .status(),
        SEE_OTHER
    );
    assert_eq!(
        app.send(get("/admin/forms").cookie(&fourth)).await.status(),
        SEE_OTHER
    );
    assert_eq!(
        app.send(change("/admin/settings/sessions/0000/revoke"))
            .await
            .status(),
        SEE_OTHER
    );
    let page = text(
        app.send(get("/admin/settings?revoked=1").cookie(&first))
            .await,
    )
    .await;
    assert!(page.contains("The session was ended."), "{page}");

    // Changing the password ends every session there was.
    let other = formr::auth::SessionManager::new(
        "luigi".into(),
        formr::config::Password::Plain("a-different-long-password".into()),
        b"0123456789abcdef0123456789abcdef".to_vec(),
    );
    app.state.sessions = Arc::new(other);
    app.rebuild();
    assert_eq!(
        app.send(get("/admin/forms").cookie(&first)).await.status(),
        SEE_OTHER,
        "a session only lives under the credentials it was opened with"
    );
}

/// A login ends after thirty days, or after fourteen days without use.
#[tokio::test]
async fn sessions_end_by_age_and_by_idleness() {
    let app = TestApp::new(&[]).await;
    let attempt = post("/login", "username=luigi&password=hunter2-hunter2", FORM);
    let login = || attempt.clone();
    let (day, hour) = (
        Duration::from_secs(24 * 60 * 60),
        Duration::from_secs(60 * 60),
    );

    async fn age(app: &TestApp, cookie: &str, column: &str, ago: Duration) {
        let id = formr::auth::SessionManager::token_hash(token_of(cookie));
        // One of two literal statements, as everywhere else.
        let sql = match column {
            "last_seen_at" => "UPDATE sessions SET last_seen_at = ? WHERE id = ?",
            _ => "UPDATE sessions SET expires_at = ? WHERE id = ?",
        };
        sqlx::query(sql)
            .bind(formr::util::now_minus(ago))
            .bind(id)
            .execute(&app.state.db)
            .await
            .expect("the session row is updated");
    }

    // Thirteen days without use is still fine, and being seen is written down.
    let idle = cookie_of(&app.send(login()).await).expect("session");
    age(&app, &idle, "last_seen_at", day * 13).await;
    assert_eq!(
        app.send(get("/admin/forms").cookie(&idle)).await.status(),
        OK
    );
    let seen: String = sqlx::query_scalar("SELECT last_seen_at FROM sessions WHERE id = ?")
        .bind(formr::auth::SessionManager::token_hash(token_of(&idle)))
        .fetch_one(&app.state.db)
        .await
        .expect("the session is stored");
    assert!(
        seen > formr::util::now_minus(hour),
        "use is recorded: {seen}"
    );

    // Fifteen days is too long.
    age(&app, &idle, "last_seen_at", day * 15).await;
    assert_eq!(
        app.send(get("/admin/forms").cookie(&idle)).await.status(),
        SEE_OTHER,
        "idle for too long"
    );

    // Thirty days after the login, however much it was used.
    let old = cookie_of(&app.send(login()).await).expect("session");
    age(&app, &old, "last_seen_at", day * 29).await;
    age(&app, &old, "expires_at", hour).await;
    assert_eq!(
        app.send(get("/admin/forms").cookie(&old)).await.status(),
        SEE_OTHER,
        "past its age"
    );

    // The next login sweeps out what ended, by age or by idleness.
    let fresh = cookie_of(&app.send(login()).await).expect("session");
    let left: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM sessions")
        .fetch_one(&app.state.db)
        .await
        .expect("counted");
    assert_eq!(left, 1, "only the fresh login remains");
    assert_eq!(
        app.send(get("/admin/forms").cookie(&fresh)).await.status(),
        OK
    );
}

/// The secret shown next to the QR code on the settings page.
fn shown_secret(page: &str) -> String {
    page.split_once(r#"id="totp-secret" value=""#)
        .map(|(_, rest)| rest.split('"').next().unwrap_or_default().to_owned())
        .expect("the page shows the secret")
}

/// The backup codes, the one time the page lists them.
fn shown_backup_codes(page: &str) -> Vec<String> {
    let list = page
        .split_once("<ul class=\"backup-codes\">")
        .map(|(_, rest)| rest.split("</ul>").next().unwrap_or_default())
        .expect("the page lists backup codes");
    list.split("<li><code>")
        .skip(1)
        .map(|item| item.split('<').next().unwrap_or_default().to_owned())
        .collect()
}

/// The code an authenticator app shows right now for `secret`.
fn current_code(secret: &str) -> String {
    let key = formr::totp::base32_decode(secret).expect("the secret reads back");
    formr::totp::code(&key, formr::totp::now())
}

/// The code for the next 30-second step, still inside the skew window and
/// strictly after `current_code` so replay protection accepts it.
fn next_code(secret: &str) -> String {
    let key = formr::totp::base32_decode(secret).expect("the secret reads back");
    formr::totp::code(&key, formr::totp::now() + formr::totp::PERIOD)
}

/// A code that differs from `right` in its first digit, so that it is neither
/// this step's code nor the one before or after.
fn other_code(right: &str) -> String {
    let mut code = right.to_owned();
    let flipped = if code.starts_with('0') { '1' } else { '0' };
    code.replace_range(..1, &flipped.to_string());
    code
}

/// Starts two-factor authentication through the settings page and confirms it,
/// the way the admin does, and returns the secret and the backup codes.
async fn switch_two_factor_on(app: &TestApp) -> (String, Vec<String>) {
    let cookie = app.login().await;
    let change = |path: &str, body: &str| post(path, body, FORM).session(app);
    let response = app
        .send(change(
            "/admin/settings/totp/setup",
            "password=hunter2-hunter2",
        ))
        .await;
    assert_eq!(response.status(), SEE_OTHER);
    let page = text(app.send(get("/admin/settings").cookie(&cookie)).await).await;
    let secret = shown_secret(&page);

    let response = app
        .send(change(
            "/admin/settings/totp/confirm",
            &form_body(&[("code", &current_code(&secret))]),
        ))
        .await;
    assert_eq!(response.status(), OK, "{}", text(response).await);
    let page = text(response).await;
    (secret, shown_backup_codes(&page))
}

/// Signs in while two-factor authentication is on: the password leads to the
/// code page, and the session cookie comes back still waiting for it.
async fn login_waiting_for_a_code(app: &TestApp) -> String {
    let response = app
        .send(post(
            "/login",
            "username=luigi&password=hunter2-hunter2",
            FORM,
        ))
        .await;
    assert_eq!(response.status(), SEE_OTHER);
    assert!(
        header_value(&response, "location").starts_with("/login/code"),
        "the password alone is not enough"
    );
    cookie_of(&response).expect("a session waiting for its code")
}

/// Signs in while two-factor authentication is off, or not confirmed yet: the
/// password alone leads in, and the session cookie comes back.
async fn login_without_a_code(app: &TestApp) -> String {
    let response = app
        .send(post(
            "/login",
            "username=luigi&password=hunter2-hunter2",
            FORM,
        ))
        .await;
    assert_eq!(header_value(&response, "location"), "/admin/forms");
    cookie_of(&response).expect("a session")
}

/// Posts a code for the session behind `cookie`, continuing to `/admin/forms`.
fn give_code(cookie: &str, code: &str) -> common::TestRequest {
    post(
        "/login/code",
        form_body(&[("code", code), ("next", "/admin/forms")]),
        FORM,
    )
    .cookie(cookie)
}

/// With two-factor authentication on, the password only gets a session as far
/// as the page that asks for a code.
#[tokio::test]
async fn two_factor_asks_for_a_code_after_the_password() {
    let app = TestApp::new(&[]).await;
    let admin = app.login().await;
    let change = |path: &str, body: &str| post(path, body, FORM).session(&app);

    // Off: the page offers to start, and shows nothing to scan.
    let page = text(app.send(get("/admin/settings").cookie(&admin)).await).await;
    assert!(
        page.contains(r#"action="/admin/settings/totp/setup""#),
        "{page}"
    );
    assert!(!page.contains("class=\"qr\""), "{page}");
    assert!(!page.contains("backup-codes"), "{page}");

    // The page for a code sends a session that owes nothing on its way.
    let response = app.send(get("/login/code").cookie(&admin)).await;
    assert_eq!(response.status(), SEE_OTHER);
    assert_eq!(header_value(&response, "location"), "/admin/forms");

    // Starting asks for the password, and a wrong one reveals nothing.
    let response = app
        .send(change(
            "/admin/settings/totp/setup",
            "password=not-the-password",
        ))
        .await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    let page = text(response).await;
    assert!(page.contains("Wrong password."), "{page}");
    assert!(!page.contains("class=\"qr\""), "{page}");

    let response = app
        .send(change(
            "/admin/settings/totp/setup",
            "password=hunter2-hunter2",
        ))
        .await;
    assert_eq!(response.status(), SEE_OTHER);

    // The page that follows shows the QR code and the secret, and asks for a
    // code to confirm.
    let page = text(app.send(get("/admin/settings").cookie(&admin)).await).await;
    assert!(
        page.contains(r#"action="/admin/settings/totp/confirm""#),
        "{page}"
    );
    let secret = shown_secret(&page);
    assert_eq!(secret.len(), 32, "160 bits in base32");
    assert_eq!(
        formr::totp::base32_decode(&secret).map(|key| key.len()),
        Some(20)
    );
    let qr = page
        .split_once("<img class=\"qr\" src=\"")
        .map(|(_, rest)| rest.split('"').next().unwrap_or_default())
        .expect("a QR code on the page");
    assert!(qr.starts_with("data:image/svg+xml;base64,"), "{qr}");
    // Drawn on the server from the address every authenticator app reads.
    assert_eq!(
        qr,
        formr::totp::qr_data_url(&formr::totp::uri("FormR", "luigi", &secret))
            .expect("the address fits a QR code")
    );

    // A set-up that is not confirmed yet asks nothing of a new login. (Not
    // `app.login()`: that would make the new session the one the requests
    // below are sent with.)
    let other = login_without_a_code(&app).await;
    assert_eq!(
        app.send(get("/admin/forms").cookie(&other)).await.status(),
        OK
    );

    // A wrong code leaves the set-up waiting, the QR code still on the page.
    let response = app
        .send(change(
            "/admin/settings/totp/confirm",
            &form_body(&[("code", &other_code(&current_code(&secret)))]),
        ))
        .await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    let page = text(response).await;
    assert!(
        page.contains("Wrong code.") && page.contains("class=\"qr\""),
        "{page}"
    );

    // The right one switches it on and shows ten backup codes, the once.
    let response = app
        .send(change(
            "/admin/settings/totp/confirm",
            &form_body(&[("code", &current_code(&secret))]),
        ))
        .await;
    assert_eq!(response.status(), OK);
    let page = text(response).await;
    assert!(page.contains("Two-factor authentication is on."), "{page}");
    assert!(
        page.contains("<span class=\"badge ok\">On</span>"),
        "{page}"
    );
    assert!(
        page.contains(r#"action="/admin/settings/totp/disable""#),
        "{page}"
    );
    assert!(!page.contains("class=\"qr\""), "{page}");
    let backup = shown_backup_codes(&page);
    assert_eq!(backup.len(), formr::totp::BACKUP_CODES);
    // They sit in the message at the top of the page, above the heading and
    // well above the card, which does not list them.
    let message = page
        .find(r#"<div class="flash ok" role="status">"#)
        .expect("the message at the top");
    let codes = page
        .find("<ul class=\"backup-codes\">")
        .expect("the codes are listed");
    let heading = page.find("<h1>Settings</h1>").expect("the heading");
    let card = page.find(r#"id="twofactor""#).expect("the card");
    assert!(
        message < codes && codes < heading && heading < card,
        "{page}"
    );
    assert!(
        page.contains("They are not shown again."),
        "the message says to keep them: {page}"
    );
    assert!(
        !page[card..].contains("backup-codes"),
        "not a second time on the card: {page}"
    );

    // Only hashes of them are stored.
    let stored = repository::get_two_factor(&app.state.db)
        .await
        .expect("the settings read back");
    assert_eq!(
        stored,
        formr::totp::TwoFactor::On {
            secret: secret.clone(),
            backup: backup
                .iter()
                .map(|code| formr::totp::backup_hash(code))
                .collect(),
        }
    );
    let again = text(app.send(get("/admin/settings").cookie(&admin)).await).await;
    assert!(
        !again.contains("backup-codes"),
        "not a second time: {again}"
    );
    for code in &backup {
        assert!(!again.contains(code.as_str()), "{code} is not on the page");
    }

    // This session is through. The one opened before is asked for a code now,
    // and the settings page says so.
    assert_eq!(
        app.send(get("/admin/forms").cookie(&admin)).await.status(),
        OK
    );
    let response = app.send(get("/admin/forms").cookie(&other)).await;
    assert_eq!(response.status(), SEE_OTHER);
    assert_eq!(header_value(&response, "location"), "/login/code");
    let response = app
        .send(
            get("/admin/forms")
                .cookie(&other)
                .header("hx-request", "true"),
        )
        .await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(header_value(&response, "hx-redirect"), "/login/code");
    let page = text(app.send(get("/admin/settings").cookie(&admin)).await).await;
    assert_eq!(page.matches("No code yet").count(), 1, "{page}");

    // The login page sends that session on to the code, rather than starting
    // over, and the code page keeps where it was going.
    let response = app.send(get("/login").cookie(&other)).await;
    assert_eq!(
        header_value(&response, "location"),
        "/login/code?next=%2Fadmin%2Fforms"
    );
    let page = text(
        app.send(get("/login/code?next=%2Fadmin%2Fsettings").cookie(&other))
            .await,
    )
    .await;
    assert!(page.contains(r#"action="/login/code""#), "{page}");
    assert!(
        page.contains(r#"name="next" value="/admin/settings""#),
        "{page}"
    );
    // It asks for the code alone: the password is done with.
    assert!(
        page.contains("Enter the code your authenticator app shows, or a backup code."),
        "{page}"
    );
    assert!(!page.contains("password was accepted"), "{page}");

    // A wrong code is refused, and the session stays where it was.
    let response = app
        .send(give_code(&other, &other_code(&current_code(&secret))))
        .await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert!(text(response).await.contains("Wrong code."));
    assert_eq!(
        app.send(get("/admin/forms").cookie(&other)).await.status(),
        SEE_OTHER
    );

    // Replaying the exact code that confirmed setup is refused. Sent from
    // another address so it does not consume the rate-limit budget for the
    // checks that follow.
    let response = app
        .send(give_code(&other, &current_code(&secret)).header("x-forwarded-for", "198.51.100.77"))
        .await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert!(text(response).await.contains("Wrong code."));

    // A fresh step's code lets it through to where it was going.
    let response = app.send(give_code(&other, &next_code(&secret))).await;
    assert_eq!(response.status(), SEE_OTHER);
    assert_eq!(header_value(&response, "location"), "/admin/forms");
    assert_eq!(
        app.send(get("/admin/forms").cookie(&other)).await.status(),
        OK
    );

    // Without a session the page is worth nothing, whatever the code.
    let response = app.send(give_code("", &current_code(&secret))).await;
    assert_eq!(response.status(), SEE_OTHER);
    assert_eq!(header_value(&response, "location"), "/login");
    let response = app.send(get("/login/code")).await;
    assert_eq!(header_value(&response, "location"), "/login");
}

/// Once two-factor authentication is on, the QR code can be shown again for a
/// new phone, and the whole thing turned off, both with the password.
#[tokio::test]
async fn two_factor_can_be_shown_again_and_turned_off() {
    let app = TestApp::new(&[]).await;
    let (secret, backup) = switch_two_factor_on(&app).await;

    // A backup code stands in for the app's code, and is spent by it.
    let signed_in = login_waiting_for_a_code(&app).await;
    let response = app.send(give_code(&signed_in, &backup[0])).await;
    assert_eq!(response.status(), SEE_OTHER, "{}", text(response).await);
    assert_eq!(
        app.send(get("/admin/forms").cookie(&signed_in))
            .await
            .status(),
        OK
    );
    let left = repository::get_two_factor(&app.state.db)
        .await
        .expect("the settings read back");
    assert_eq!(
        left,
        formr::totp::TwoFactor::On {
            secret: secret.clone(),
            backup: backup[1..]
                .iter()
                .map(|code| formr::totp::backup_hash(code))
                .collect(),
        },
        "the code is not kept once used"
    );

    // Showing the QR code again needs the password; a wrong one shows nothing.
    let change = |path: &str, body: &str| post(path, body, FORM).session(&app);
    let response = app
        .send(change(
            "/admin/settings/totp/reveal",
            "password=not-the-password",
        ))
        .await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    let page = text(response).await;
    assert!(page.contains("Wrong password."), "{page}");
    assert!(!page.contains("class=\"qr\""), "{page}");

    let response = app
        .send(change(
            "/admin/settings/totp/reveal",
            "password=hunter2-hunter2",
        ))
        .await;
    assert_eq!(response.status(), OK);
    let page = text(response).await;
    assert_eq!(
        shown_secret(&page),
        secret,
        "the same secret, to scan again"
    );
    assert!(
        page.contains("<span class=\"badge ok\">On</span>"),
        "{page}"
    );
    assert!(
        page.contains(r#"action="/admin/settings/totp/disable""#),
        "{page}"
    );

    // Turning it off needs the password and a fresh code together.
    let body = form_body(&[
        ("password", "hunter2-hunter2"),
        ("code", &next_code(&secret)),
    ]);
    let response = app
        .send(change("/admin/settings/totp/disable", &body))
        .await;
    assert_eq!(response.status(), SEE_OTHER);
    assert_eq!(
        header_value(&response, "location"),
        "/admin/settings?twofactor-off=1"
    );
    // A fresh login is in without a code, and the page says it is off.
    let after = app.login().await;
    let page = text(
        app.send(get("/admin/settings?twofactor-off=1").cookie(&after))
            .await,
    )
    .await;
    assert!(page.contains("Two-factor authentication is off."), "{page}");
    assert!(
        page.contains(r#"action="/admin/settings/totp/setup""#),
        "{page}"
    );
    assert!(
        !page.contains(r#"action="/admin/settings/totp/disable""#),
        "{page}"
    );
    assert_eq!(
        repository::get_two_factor(&app.state.db)
            .await
            .expect("the settings read back"),
        formr::totp::TwoFactor::Off,
        "the secret is forgotten"
    );

    // A login is a single step again.
    let response = app
        .send(post(
            "/login",
            "username=luigi&password=hunter2-hunter2",
            FORM,
        ))
        .await;
    assert_eq!(header_value(&response, "location"), "/admin/forms");
}

/// A set-up that was started and not confirmed can be given up. That asks for
/// no password, since the secret was never in use, but for the session's token.
#[tokio::test]
async fn a_two_factor_setup_can_be_cancelled() {
    let app = TestApp::new(&[]).await;
    let admin = app.login().await;
    let change = |path: &str, body: &str| post(path, body, FORM).session(&app);
    let response = app
        .send(change(
            "/admin/settings/totp/setup",
            "password=hunter2-hunter2",
        ))
        .await;
    assert_eq!(response.status(), SEE_OTHER);

    // Waiting to be confirmed, the page offers both ways on.
    let page = text(app.send(get("/admin/settings").cookie(&admin)).await).await;
    assert!(page.contains("class=\"qr\""), "{page}");
    assert!(
        page.contains(r#"action="/admin/settings/totp/confirm""#),
        "{page}"
    );
    assert!(
        page.contains(r#"action="/admin/settings/totp/cancel""#),
        "{page}"
    );

    // Without the token of the session, the request is refused.
    let response = app
        .send(post("/admin/settings/totp/cancel", "", FORM).cookie(&admin))
        .await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);

    let response = app.send(change("/admin/settings/totp/cancel", "")).await;
    assert_eq!(response.status(), SEE_OTHER);
    assert_eq!(header_value(&response, "location"), "/admin/settings");
    let page = text(app.send(get("/admin/settings").cookie(&admin)).await).await;
    assert!(!page.contains("class=\"qr\""), "{page}");
    assert!(!page.contains("id=\"totp-secret\""), "{page}");
    assert!(
        page.contains(r#"action="/admin/settings/totp/setup""#),
        "{page}"
    );
    assert!(
        !page.contains(r#"action="/admin/settings/totp/confirm""#),
        "{page}"
    );
    assert!(
        !page.contains(r#"action="/admin/settings/totp/cancel""#),
        "{page}"
    );
    assert_eq!(
        repository::get_two_factor(&app.state.db)
            .await
            .expect("the settings read back"),
        formr::totp::TwoFactor::Off,
        "the secret is forgotten"
    );

    // With nothing waiting, there is nothing to give up, and it stays off.
    let response = app.send(change("/admin/settings/totp/cancel", "")).await;
    assert_eq!(response.status(), SEE_OTHER);
    let response = app
        .send(post(
            "/login",
            "username=luigi&password=hunter2-hunter2",
            FORM,
        ))
        .await;
    assert_eq!(header_value(&response, "location"), "/admin/forms");
}

/// A backup code lets one login in, once. A login that waits for its code does
/// not wait for ever, and the code cannot be guessed at any length.
#[tokio::test]
async fn a_backup_code_works_once_and_a_waiting_login_expires() {
    let app = TestApp::new(&[]).await;
    let (secret, backup) = switch_two_factor_on(&app).await;

    // Spent by the first login that uses it.
    let first = login_waiting_for_a_code(&app).await;
    assert_eq!(
        app.send(give_code(&first, &backup[0])).await.status(),
        SEE_OTHER
    );
    let second = login_waiting_for_a_code(&app).await;
    let response = app.send(give_code(&second, &backup[0])).await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED, "only once");
    assert!(text(response).await.contains("Wrong code."));

    // The code page is only worth ten minutes from the password. After that
    // the login is swept out, and has to start over.
    sqlx::query("UPDATE sessions SET created_at = ? WHERE id = ?")
        .bind(formr::util::now_minus(Duration::from_secs(11 * 60)))
        .bind(formr::auth::SessionManager::token_hash(token_of(&second)))
        .execute(&app.state.db)
        .await
        .expect("the waiting login is aged");
    let third = login_waiting_for_a_code(&app).await;
    let response = app.send(get("/login/code").cookie(&second)).await;
    assert_eq!(response.status(), SEE_OTHER, "the waiting login is gone");
    assert_eq!(header_value(&response, "location"), "/login");
    assert_eq!(
        app.send(get("/login/code").cookie(&third)).await.status(),
        OK,
        "a fresh one is still waiting"
    );

    // Five codes a minute from one address: confirm, two backup codes, then
    // these. The sixth is told to wait, whatever it says.
    for _ in 0..2 {
        let response = app.send(give_code("", "000000")).await;
        assert_eq!(
            response.status(),
            SEE_OTHER,
            "no session: back to the login"
        );
    }
    let response = app.send(give_code("", &current_code(&secret))).await;
    assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
    assert!(!header_value(&response, "retry-after").is_empty());
    let page = text(response).await;
    assert!(page.contains("Too many attempts."), "{page}");
    assert!(
        !page.contains("Wrong code."),
        "nothing is said of the code: {page}"
    );
}

/// What the admin types cannot carry invisible characters, and a form cannot
/// name more recipients than a submission is sent to.
#[tokio::test]
async fn invisible_characters_and_too_many_recipients_are_refused_by_the_editor() {
    let app = TestApp::new(&[]).await;
    let _cookie = app.login().await;
    let save = |rows: Vec<(&'static str, &str)>| {
        post("/admin/forms", form_body(&rows), FORM).session(&app)
    };

    // A direction override in a label would make the page read as something
    // other than what is stored.
    let mut rows = common::contact_rows();
    rows[2] = ("f_label", "Na\u{202E}me");
    let response = app.send(save(rows)).await;
    assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
    let page = text(response).await;
    assert!(
        page.contains("the label has a control character or an invisible direction mark"),
        "{page}"
    );

    // Eleven addresses is one too many, and ten is fine.
    let emails: Vec<String> = (0..11)
        .map(|index| format!("e{index}@example.com"))
        .collect();
    let joined = emails.join(", ");
    let mut rows = common::contact_rows();
    rows.push(("notify_emails", joined.as_str()));
    let response = app.send(save(rows)).await;
    assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
    let page = text(response).await;
    assert!(page.contains("at most 10 email addresses"), "{page}");

    let ten: Vec<String> = (0..10)
        .map(|index| format!("e{index}@example.com"))
        .collect();
    let joined = ten.join(", ");
    let mut rows = common::contact_rows();
    rows.push(("notify_emails", joined.as_str()));
    assert_eq!(app.send(save(rows)).await.status(), SEE_OTHER);
}

/// While two-factor authentication is off, a session owes no code: it is
/// stored as through, the settings page says so, and it is not swept out with
/// the logins that wait for one.
#[tokio::test]
async fn sessions_owe_no_code_while_two_factor_is_off() {
    let app = TestApp::new(&[]).await;
    let first = app.login().await;

    // Older than the ten minutes a login waiting for a code gets.
    sqlx::query("UPDATE sessions SET created_at = ? WHERE id = ?")
        .bind(formr::util::now_minus(
            formr::auth::CODE_TTL + Duration::from_secs(60),
        ))
        .bind(formr::auth::SessionManager::token_hash(token_of(&first)))
        .execute(&app.state.db)
        .await
        .expect("the session is aged");

    // The next login sweeps, and leaves it alone.
    let second = app.login().await;
    assert_eq!(
        app.send(get("/admin/forms").cookie(&first)).await.status(),
        OK,
        "a session through its second factor, or needing none, is not swept"
    );
    let page = text(app.send(get("/admin/settings").cookie(&second)).await).await;
    assert!(page.contains("This session"), "{page}");
    assert!(!page.contains("No code yet"), "{page}");
}

#[tokio::test]
async fn login_attempts_are_rate_limited_per_client() {
    let app = TestApp::new(&[]).await;
    let attempt = post("/login", "username=luigi&password=wrong", FORM);

    for _ in 0..10 {
        assert_eq!(
            app.send(attempt.clone()).await.status(),
            StatusCode::UNAUTHORIZED
        );
    }
    let response = app.send(attempt.clone()).await;
    assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);

    // The budget belongs to the address, which comes from the proxy headers.
    let response = app.send(attempt.header("x-real-ip", "203.0.113.9")).await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

/// Failures are counted across all clients: a password attempt spread over
/// many addresses locks the login for everyone, and a success starts over.
#[tokio::test]
async fn repeated_failures_lock_the_login_for_everyone() {
    let app = TestApp::new(&[]).await;
    let wrong = post("/login", "username=luigi&password=wrong", FORM);
    let right = post("/login", "username=luigi&password=hunter2-hunter2", FORM);
    let fail = |n: u8| wrong.clone().header("x-real-ip", format!("198.51.100.{n}"));

    // Each address has its own budget of ten.
    for n in 0..2 {
        for _ in 0..10 {
            assert_eq!(app.send(fail(n)).await.status(), StatusCode::UNAUTHORIZED);
        }
    }

    // The twentieth failure locked the login: the right password gets nowhere
    // now, from an address that has never failed before.
    let response = app
        .send(right.clone().header("x-real-ip", "198.51.100.200"))
        .await;
    assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
    let retry: u64 = header_value(&response, "retry-after")
        .parse()
        .expect("Retry-After is set");
    assert!((1..=60).contains(&retry), "{retry}");
    let page = text(response).await;
    assert!(page.contains("Too many failed attempts"), "{page}");

    // Nineteen failures, then a login that works, then nineteen more: the
    // count starts again with the success, so nobody is locked out.
    let app = TestApp::new(&[]).await;
    for n in 0..2 {
        for _ in 0..9 {
            assert_eq!(app.send(fail(n)).await.status(), StatusCode::UNAUTHORIZED);
        }
    }
    assert_eq!(app.send(fail(2)).await.status(), StatusCode::UNAUTHORIZED);
    let response = app
        .send(right.clone().header("x-real-ip", "198.51.100.100"))
        .await;
    assert_eq!(
        response.status(),
        SEE_OTHER,
        "the nineteenth failure locks nobody"
    );
    for n in 10..12 {
        for _ in 0..9 {
            assert_eq!(app.send(fail(n)).await.status(), StatusCode::UNAUTHORIZED);
        }
    }
    assert_eq!(app.send(fail(12)).await.status(), StatusCode::UNAUTHORIZED);
    let response = app.send(right.header("x-real-ip", "198.51.100.101")).await;
    assert_eq!(
        response.status(),
        SEE_OTHER,
        "the count started over with the success"
    );
}

#[tokio::test]
async fn state_changing_requests_must_originate_from_the_app() {
    let app = TestApp::new(&[("APP_URL", "http://forms.test")]).await;
    let login = post("/login", "username=luigi&password=hunter2-hunter2", FORM);

    assert_eq!(
        app.send(login.clone().header("origin", "https://evil.example.com"))
            .await
            .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        app.send(login.clone().header("origin", "http://forms.test"))
            .await
            .status(),
        SEE_OTHER
    );
    assert_eq!(
        app.send(
            login
                .clone()
                .header("origin", "http://192.168.1.5:8080")
                .header("host", "192.168.1.5:8080")
        )
        .await
        .status(),
        SEE_OTHER,
        "the page may be served from another address"
    );
    assert_eq!(
        app.send(login.clone().header("origin", "null"))
            .await
            .status(),
        StatusCode::FORBIDDEN,
        "an opaque origin proves nothing"
    );

    // Under `no-referrer`, browsers send `Origin: null` with same-origin form
    // posts, which would lock the admin out of the login form for good.
    let response = app.send(get("/login")).await;
    assert_eq!(header_value(&response, "referrer-policy"), "same-origin");

    // Reading is never blocked, whichever site asked.
    let response = app
        .send(get("/login").header("origin", "https://evil.example.com"))
        .await;
    assert_eq!(response.status(), OK);
}

/// The admin area asks two things of every state-changing request: that it
/// comes from the app's own origin, and that it carries the CSRF token of the
/// session. `SameSite=Lax` alone lets another sub-domain of the same site
/// post with the admin's cookie.
#[tokio::test]
async fn admin_changes_need_the_own_origin_and_the_session_token() {
    let app = TestApp::new(&[("APP_URL", "https://forms.test")]).await;
    let cookie = app.login().await;
    let csrf = app.csrf(&cookie).await;
    let create = post("/admin/forms", form_body(&contact_rows()), FORM).cookie(&cookie);

    // Reading needs neither.
    assert_eq!(
        app.send(get("/admin/forms").cookie(&cookie)).await.status(),
        OK
    );

    // Another sub-domain of the same site, as far as a browser is concerned.
    let response = app
        .send(
            create
                .clone()
                .header("origin", "https://wiki.forms.test")
                .header("x-csrf-token", &csrf),
        )
        .await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);

    // The right origin, but no token, an empty one, or one made up.
    for token in [None, Some(String::new()), Some("0".repeat(64))] {
        let mut request = create.clone().header("origin", "https://forms.test");
        if let Some(token) = &token {
            request = request.header("x-csrf-token", token.clone());
        }
        let response = app.send(request).await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN, "{token:?}");
    }

    // htmx sends the token in a header; a plain form in a hidden field, with
    // or without an Origin header, which a client that is not a browser
    // leaves out.
    let response = app
        .send(
            create
                .clone()
                .header("origin", "https://forms.test")
                .header("x-csrf-token", &csrf),
        )
        .await;
    assert_eq!(response.status(), SEE_OTHER, "{}", text(response).await);
    let hidden = format!("_csrf={csrf}&{}", form_body(&contact_rows()));
    let response = app
        .send(post("/admin/forms", hidden.clone(), FORM).cookie(&cookie))
        .await;
    assert_eq!(response.status(), SEE_OTHER);

    // The token of another session does not do for this one.
    let response = app
        .send(post(
            "/login",
            "username=luigi&password=hunter2-hunter2",
            FORM,
        ))
        .await;
    let other = cookie_of(&response).expect("second session");
    let response = app
        .send(
            create
                .clone()
                .cookie(&other)
                .header("origin", "https://forms.test")
                .header("x-csrf-token", &csrf),
        )
        .await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);

    // Every admin page hands the token to htmx and to its own forms.
    for page in ["/admin/forms", "/admin/forms/new", "/admin/settings"] {
        let html = text(app.send(get(page).cookie(&cookie)).await).await;
        assert!(
            html.contains(r#"<body hx-headers='{"X-CSRF-Token":"#),
            "{page}"
        );
        // One body, opened once and closed once, carrying that attribute.
        assert_eq!(html.matches("<body").count(), 1, "{page}");
        assert_eq!(html.matches("</body>").count(), 1, "{page}");
        // At least the one of the log-out form in the navigation.
        let field = format!(r#"name="_csrf" value="{csrf}""#);
        assert!(html.contains(&field), "{page}");
    }
}

#[tokio::test]
async fn forms_are_created_edited_and_deleted_through_the_editor() {
    let app = TestApp::new(&[("APP_URL", "https://forms.example.com")]).await;
    let cookie = app.login().await;

    let page = text(app.send(get("/admin/forms/new").cookie(&cookie)).await).await;
    assert!(page.contains("New form"));
    assert!(
        page.contains(r#"hx-get="/admin/forms/field-row""#),
        "Add field uses htmx"
    );
    assert!(page.contains(r#"name="f_label""#));
    assert!(
        page.contains(r#"<option value="file" disabled>"#),
        "file uploads are not offered without storage"
    );

    // A file field is refused while storage is off; the draft is kept.
    let response = app
        .send(post("/admin/forms", form_body(&contact_rows_with_file()), FORM).session(&app))
        .await;
    assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
    let page = text(response).await;
    assert!(page.contains("need S3 storage"), "{page}");
    assert!(
        page.contains(r#"value="CV""#),
        "what was typed is still there"
    );

    let id = app.create_form(&cookie, &form_body(&contact_rows())).await;
    assert_eq!(id.len(), 16, "short URL-safe id");

    let response = app
        .send(get(format!("/admin/forms/{id}")).cookie(&cookie))
        .await;
    assert_eq!(response.status(), OK);
    let page = text(response).await;
    assert!(page.contains("Edit form"));
    assert!(
        page.contains(&format!("https://forms.example.com/f/{id}")),
        "the standalone link is shown"
    );
    assert!(
        page.contains(&format!("/api/submit/{id}")),
        "the embed code is shown"
    );
    assert!(page.contains("Copy embed code"));
    assert!(
        page.contains("Allowed origins"),
        "the origin requirement is explained"
    );

    // The standalone page runs the same markup, and its policy admits exactly that script.
    let response = app.send(get(format!("/f/{id}"))).await;
    assert_eq!(response.status(), OK);
    let csp = header_value(&response, "content-security-policy");
    assert_eq!(header_value(&response, "cache-control"), "no-store");
    let page = text(response).await;
    let script = page
        .split("<script>")
        .nth(1)
        .and_then(|rest| rest.split("</script>").next())
        .expect("inline script");
    let digest = formr::util::base64(Sha256::digest(script.as_bytes()).as_slice());
    assert!(
        csp.contains(&format!("script-src 'sha256-{digest}'")),
        "policy {csp} does not match the script"
    );
    assert!(script.contains(&format!(r#"form[data-formr="{id}"]"#)));
    assert!(page.contains(&format!(r#"<form data-formr="{id}""#)));
    assert!(page.contains("<h1>Contact</h1>"));

    // Renaming round-trips through the editor.
    let mut rows = contact_rows();
    rows[0].1 = "Contact us";
    let response = app
        .send(post(format!("/admin/forms/{id}"), form_body(&rows), FORM).session(&app))
        .await;
    assert_eq!(response.status(), SEE_OTHER, "{}", text(response).await);
    let form = repository::get_form(&app.state.db, &id)
        .await
        .expect("database")
        .expect("form is stored");
    assert_eq!(form.name, "Contact us");
    assert_eq!(form.fields.len(), 4);
    let page = text(
        app.send(get(format!("/admin/forms/{id}?saved=1")).cookie(&cookie))
            .await,
    )
    .await;
    assert!(page.contains("Saved.") && page.contains("Contact us"));

    // The overview links to the form.
    let page = text(app.send(get("/admin/forms").cookie(&cookie)).await).await;
    assert!(page.contains(&format!("/admin/forms/{id}")) && page.contains("Contact us"));

    // A DELETE is answered with a redirect header for htmx; a plain post
    // gets a 303 for the browser to follow.
    let response = app
        .send(
            request("DELETE", format!("/admin/forms/{id}/delete"))
                .session(&app)
                .header("hx-request", "true"),
        )
        .await;
    assert_eq!(response.status(), StatusCode::NO_CONTENT);
    assert_eq!(
        header_value(&response, "hx-redirect"),
        "/admin/forms?deleted=1"
    );
    assert!(
        repository::get_form(&app.state.db, &id)
            .await
            .expect("database")
            .is_none()
    );

    let id = app.create_form(&cookie, &form_body(&contact_rows())).await;
    let response = app
        .send(post(format!("/admin/forms/{id}/delete"), "", FORM).session(&app))
        .await;
    assert_eq!(response.status(), SEE_OTHER);
    assert_eq!(
        header_value(&response, "location"),
        "/admin/forms?deleted=1"
    );
}

#[tokio::test]
async fn editor_fragments_are_served_to_htmx() {
    let app = TestApp::new(&[]).await;
    let cookie = app.login().await;

    let row = text(
        app.send(get("/admin/forms/field-row").cookie(&cookie))
            .await,
    )
    .await;
    assert!(row.contains(r#"name="f_label""#));
    // The swap hangs off the row that holds the type select: htmx resolves
    // `find` among the element's *own descendants*, and the row is the closest
    // element that contains `.extra`. On the select itself the original
    // `closest .field-row .extra` target matched nothing and htmx dropped the
    // request without an error. The include is needed because a row is not a
    // form: htmx sends no values for other elements unless told to.
    assert!(row.contains(
        r#"<fieldset class="field-row" hx-get="/admin/forms/field-extra" hx-trigger="change from:[name=f_type]" hx-include="closest .field-row" hx-target="find .extra""#
    ));
    assert!(row.contains(r#"<div class="extra">"#));
    assert!(!row.contains("<html"), "a fragment, not a page");

    let extra = text(
        app.send(
            get("/admin/forms/field-extra?f_type=select&f_options=Red%0ABlue").cookie(&cookie),
        )
        .await,
    )
    .await;
    assert!(extra.contains(r#"name="f_options""#) && extra.contains("Red\nBlue"));
    assert!(!extra.contains("f_multiple"));

    let extra = text(
        app.send(get("/admin/forms/field-extra?f_type=file&f_multiple=on").cookie(&cookie))
            .await,
    )
    .await;
    assert!(extra.contains(r#"name="f_multiple" checked"#));
    assert!(!extra.contains("f_options"));

    // Radio buttons and checkboxes share the options box of the dropdown.
    for kind in ["radio", "checkboxes"] {
        let extra = text(
            app.send(
                get(format!(
                    "/admin/forms/field-extra?f_type={kind}&f_options=Red%0ABlue"
                ))
                .cookie(&cookie),
            )
            .await,
        )
        .await;
        assert!(
            extra.contains(r#"name="f_options""#) && extra.contains("Red\nBlue"),
            "{extra}"
        );
        assert!(!extra.contains("f_pattern"), "{extra}");
    }

    // Custom validation has a box of its own, no options, and a maximum
    // length next to its regular expression.
    let extra = text(
        app.send(
            get("/admin/forms/field-extra?f_type=pattern&f_pattern=%5BA-Z%5D%7B2%7D-%5Cd%7B4%7D")
                .cookie(&cookie),
        )
        .await,
    )
    .await;
    assert!(
        extra.contains(r#"name="f_pattern" value="[A-Z]{2}-\d{4}""#),
        "{extra}"
    );
    assert!(!extra.contains("f_options"), "{extra}");
    assert!(extra.contains(r#"name="f_max_length""#), "{extra}");

    // Typed answers get a maximum length whose placeholder names the default,
    // and a number typed for the field survives a change of type.
    let extra = text(
        app.send(get("/admin/forms/field-extra?f_type=textarea&f_max_length=750").cookie(&cookie))
            .await,
    )
    .await;
    assert!(
        extra.contains(
            r#"<input type="number" name="f_max_length" value="750" min="1" max="50000" step="1" placeholder="Default: 20000 characters">"#
        ),
        "{extra}"
    );
    assert!(
        !extra.contains("f_options") && !extra.contains("f_pattern"),
        "{extra}"
    );
    let extra = text(
        app.send(get("/admin/forms/field-extra?f_type=email").cookie(&cookie))
            .await,
    )
    .await;
    assert!(
        extra.contains(r#"placeholder="Default: 1000 characters""#),
        "{extra}"
    );

    // Picked and counted answers have nothing extra at all.
    for kind in ["number", "checkbox"] {
        let extra = text(
            app.send(
                get(format!(
                    "/admin/forms/field-extra?f_type={kind}&f_max_length=50"
                ))
                .cookie(&cookie),
            )
            .await,
        )
        .await;
        assert!(
            !extra.contains("<input") && !extra.contains("<textarea"),
            "{extra}"
        );
    }

    assert_eq!(
        app.send(get("/admin/forms/field-row")).await.status(),
        SEE_OTHER
    );
}

/// Every request htmx is told to make on the admin pages must reach a route
/// that accepts its method. A `DELETE` aimed at a GET-only path once made the
/// delete button fail without a word.
#[tokio::test]
async fn every_htmx_request_on_the_admin_pages_reaches_a_route() {
    let mut app = TestApp::new(&[]).await;
    app.with_memory_storage();
    let cookie = app.login().await;
    let id = app
        .create_form(&cookie, &form_body(&contact_rows_with_file()))
        .await;

    let mut parts = valid_values();
    parts.push(file("cv", "cv.txt", "text/plain", b"hello"));
    assert_eq!(submit(&app, &id, &parts).await.status(), OK);
    let submission = stored(&app, &id).await.remove(0);

    for page in [
        "/admin/forms".to_owned(),
        "/admin/forms/new".to_owned(),
        format!("/admin/forms/{id}"),
        format!("/admin/forms/{id}/submissions"),
        format!("/admin/submissions/{}", submission.id),
        "/admin/settings".to_owned(),
    ] {
        let html = text(app.send(get(&page).cookie(&cookie)).await).await;
        for (method, path) in htmx_requests(&html) {
            let probe = request(Box::leak(method.into_boxed_str()), &path)
                .session(&app)
                .header("hx-request", "true");
            let status = app.send(probe).await.status();
            assert_ne!(status, StatusCode::NOT_FOUND, "{page} sends htmx to {path}");
            assert_ne!(
                status,
                StatusCode::METHOD_NOT_ALLOWED,
                "{page} sends htmx to {path} with the wrong method"
            );
        }
    }
}

/// Verb and path of every `hx-get`, `hx-post`, `hx-put`, `hx-delete` and
/// `hx-patch` attribute in `html`, without their query string.
fn htmx_requests(html: &str) -> Vec<(String, String)> {
    let verbs = ["get", "post", "put", "delete", "patch"];
    let mut found = Vec::new();
    let mut rest = html;
    while let Some(at) = rest.find("hx-") {
        rest = &rest[at + 3..];
        let Some(equals) = rest.find("=\"") else {
            break;
        };
        let verb = &rest[..equals];
        if !verbs.contains(&verb) {
            continue;
        }
        let value = &rest[equals + 2..];
        let Some(end) = value.find('"') else {
            break;
        };
        rest = &value[end + 1..];
        if let Some(path) = value[..end].split('?').next() {
            found.push((verb.to_ascii_uppercase(), path.to_owned()));
        }
    }
    found
}

#[tokio::test]
async fn submissions_are_validated_and_stored() {
    let app = TestApp::new(&[("APP_URL", "https://forms.example.com")]).await;
    let cookie = app.login().await;
    let id = app.create_form(&cookie, &form_body(&contact_rows())).await;

    // Missing required fields and an option that does not exist.
    let response = submit(&app, &id, &[field("colour", "Green")]).await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let json: serde_json::Value = serde_json::from_str(&text(response).await).expect("json");
    assert_eq!(json["ok"], false);
    assert_eq!(json["message"], "Please fill in all required fields.");
    assert_eq!(json["fields"]["name"], "This field is required.");
    assert_eq!(json["fields"]["email"], "This field is required.");
    assert_eq!(
        json["fields"]["colour"],
        "Please choose one of the listed options."
    );

    let response = submit(&app, &id, &[field("name", "Jane"), field("email", "nope")]).await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let json: serde_json::Value = serde_json::from_str(&text(response).await).expect("json");
    assert_eq!(json["message"], "Please enter a valid email address.");
    assert_eq!(
        json["fields"]["email"],
        "Please enter a valid email address."
    );

    // Malformed multipart bodies are reported, not propagated as panics.
    let response = app
        .send(post(
            format!("/api/submit/{id}"),
            "not a multipart body",
            "text/plain",
        ))
        .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);

    // A valid submission is stored and answered with the form's own message.
    let mut parts = valid_values();
    parts.push(field("_website", ""));
    let response = submit(&app, &id, &parts).await;
    assert_eq!(response.status(), OK);
    assert_eq!(text(response).await, r#"{"ok":true,"message":"Thanks!"}"#);

    let rows = stored_settled(&app, &id).await;
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].data["name"], "Jane Doe");
    assert_eq!(rows[0].data["consent"], "on");
    assert_eq!(rows[0].data["colour"], "Blue");
    assert!(
        !rows[0].data.contains_key("_website"),
        "the honeypot is not stored"
    );
    assert_eq!(rows[0].sender_ip.as_deref(), Some("127.0.0.1"));
    assert_eq!(
        rows[0].email_status.as_deref(),
        Some("skipped: not configured")
    );
    assert_eq!(
        rows[0].telegram_status.as_deref(),
        Some("skipped: not configured")
    );

    // The client address comes from the proxy headers.
    let (content_type, body) = multipart_body(&valid_values());
    let response = app
        .send(
            post(format!("/api/submit/{id}"), body, &content_type)
                .header("x-real-ip", "203.0.113.7"),
        )
        .await;
    assert_eq!(response.status(), OK);
    assert_eq!(
        stored(&app, &id).await[0].sender_ip.as_deref(),
        Some("203.0.113.7")
    );

    // A filled honeypot gets the success answer, but nothing is stored.
    let mut parts = valid_values();
    parts.push(field("_website", "http://buy-spam.example"));
    let response = submit(&app, &id, &parts).await;
    assert_eq!(response.status(), OK);
    assert_eq!(text(response).await, r#"{"ok":true,"message":"Thanks!"}"#);
    assert_eq!(stored(&app, &id).await.len(), 2);

    // Unknown forms are not distinguishable from success.
    let response = submit(&app, "doesnotexist00", &valid_values()).await;
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
}

/// A form with one field of each newer kind: radio buttons, checkboxes, and
/// an answer checked against a regular expression.
fn choice_rows() -> Vec<(&'static str, &'static str)> {
    vec![
        ("name", "Order"),
        ("success_message", "Thanks!"),
        ("f_label", "Flavour"),
        ("f_name", "flavour"),
        ("f_type", "radio"),
        ("f_required", "on"),
        ("f_options", "Vanilla\nChocolate"),
        ("f_label", "Toppings"),
        ("f_name", "toppings"),
        ("f_type", "checkboxes"),
        ("f_options", "Cheese\nHam\nOlives"),
        ("f_label", "Code"),
        ("f_name", "code"),
        ("f_type", "pattern"),
        ("f_required", "on"),
        ("f_pattern", r"[A-Z]{2}-\d{4}"),
        ("f_placeholder", "AB-1234"),
    ]
}

#[tokio::test]
async fn radio_buttons_checkboxes_and_custom_validation_work_end_to_end() {
    let app = TestApp::new(&[("APP_URL", "https://forms.example.com")]).await;
    let cookie = app.login().await;

    // The editor offers the three types.
    let page = text(app.send(get("/admin/forms/new").cookie(&cookie)).await).await;
    for option in [
        r#"<option value="radio">Radio buttons</option>"#,
        r#"<option value="checkboxes">Checkboxes</option>"#,
        r#"<option value="pattern">Custom validation</option>"#,
    ] {
        assert!(page.contains(option), "missing {option}");
    }

    // A choice list needs options.
    let mut rows = choice_rows();
    rows.retain(|(name, _)| *name != "f_options");
    let response = app
        .send(post("/admin/forms", form_body(&rows), FORM).session(&app))
        .await;
    assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
    let page = text(response).await;
    assert!(
        page.contains("radio buttons need at least one option")
            && page.contains("checkboxes need at least one option"),
        "{page}"
    );

    // Custom validation needs a pattern, and one the server can compile. What
    // was typed comes back in the editor.
    let broken: Vec<_> = choice_rows()
        .into_iter()
        .map(|(name, value)| (name, if name == "f_pattern" { "(a" } else { value }))
        .collect();
    let response = app
        .send(post("/admin/forms", form_body(&broken), FORM).session(&app))
        .await;
    assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
    let page = text(response).await;
    assert!(
        page.contains("is not a regular expression this app can use")
            && page.contains(r#"value="(a""#),
        "{page}"
    );

    let id = app.create_form(&cookie, &form_body(&choice_rows())).await;
    let form = repository::get_form(&app.state.db, &id)
        .await
        .expect("database")
        .expect("form is stored");
    let kinds: Vec<&str> = form
        .fields
        .iter()
        .map(|field| field.field_type.as_str())
        .collect();
    assert_eq!(kinds, ["radio", "checkboxes", "pattern"]);
    assert_eq!(form.fields[2].pattern.as_deref(), Some(r"[A-Z]{2}-\d{4}"));

    // The editor shows the definition it saved.
    let page = text(
        app.send(get(format!("/admin/forms/{id}")).cookie(&cookie))
            .await,
    )
    .await;
    assert!(
        page.contains(r#"<option value="checkboxes" selected>"#),
        "{page}"
    );
    assert!(
        page.contains(r#"name="f_pattern" value="[A-Z]{2}-\d{4}""#),
        "{page}"
    );
    assert!(page.contains("Vanilla\nChocolate</textarea>"), "{page}");

    // The public page draws a group of radio buttons, a group of boxes, and
    // an input the browser can already check.
    let page = text(app.send(get(format!("/f/{id}"))).await).await;
    assert!(
        page.contains(
            r#"<fieldset>
<legend>Flavour <span class="formr-required" aria-hidden="true">*</span></legend>
<label><input type="radio" name="flavour" value="Vanilla" required> Vanilla</label>
<label><input type="radio" name="flavour" value="Chocolate" required> Chocolate</label>
</fieldset>"#
        ),
        "{page}"
    );
    assert!(
        page.contains(
            r#"<legend>Toppings</legend>
<label><input type="checkbox" name="toppings" value="Cheese"> Cheese</label>
<label><input type="checkbox" name="toppings" value="Ham"> Ham</label>
<label><input type="checkbox" name="toppings" value="Olives"> Olives</label>
</fieldset>"#
        ),
        "{page}"
    );
    assert!(page.contains(r#"<input type="text" name="code" required maxlength="1000" pattern="[A-Z]{2}-\d{4}" title="Expected format: [A-Z]{2}-\d{4}" placeholder="AB-1234">"#), "{page}");

    // A choice nobody offered and an answer in the wrong format are refused.
    let response = submit(
        &app,
        &id,
        &[
            field("flavour", "Strawberry"),
            field("toppings", "Pineapple"),
            field("code", "nope"),
        ],
    )
    .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let json: serde_json::Value = serde_json::from_str(&text(response).await).expect("json");
    assert_eq!(json["message"], "Please choose one of the listed options.");
    assert_eq!(
        json["fields"]["flavour"],
        "Please choose one of the listed options."
    );
    assert_eq!(
        json["fields"]["toppings"],
        "Please choose only the listed options."
    );
    assert_eq!(
        json["fields"]["code"],
        "Please enter the value in the requested format."
    );

    // Both mandatory fields are missing.
    let response = submit(&app, &id, &[field("toppings", "Ham")]).await;
    let json: serde_json::Value = serde_json::from_str(&text(response).await).expect("json");
    assert_eq!(json["message"], "Please fill in all required fields.");
    assert_eq!(json["fields"]["flavour"], "This field is required.");
    assert_eq!(json["fields"]["code"], "This field is required.");
    assert!(stored(&app, &id).await.is_empty());

    // One radio button, several boxes and a code in the right format.
    let response = submit(
        &app,
        &id,
        &[
            field("flavour", "Chocolate"),
            field("toppings", "Olives"),
            field("toppings", "Cheese"),
            field("code", "AB-1234"),
        ],
    )
    .await;
    assert_eq!(response.status(), OK, "{}", text(response).await);
    let rows = stored(&app, &id).await;
    assert_eq!(rows[0].data["flavour"], "Chocolate");
    assert_eq!(rows[0].data["toppings"], "Olives|Cheese");
    assert_eq!(rows[0].data["code"], "AB-1234");

    // Leaving every box unticked is an answer too.
    let response = submit(
        &app,
        &id,
        &[field("flavour", "Vanilla"), field("code", "XY-9999")],
    )
    .await;
    assert_eq!(response.status(), OK);
    assert!(!stored(&app, &id).await[0].data.contains_key("toppings"));

    // The admin pages show what was ticked as it was stored, pipes included.
    let page = text(
        app.send(get(format!("/admin/forms/{id}/submissions")).cookie(&cookie))
            .await,
    )
    .await;
    assert!(page.contains("Olives|Cheese"), "{page}");
    let older = stored(&app, &id).await.remove(1);
    let page = text(
        app.send(get(format!("/admin/submissions/{}", older.id)).cookie(&cookie))
            .await,
    )
    .await;
    assert!(page.contains("<dd>Olives|Cheese</dd>"), "{page}");
}

#[tokio::test]
async fn options_may_contain_commas_and_checkbox_groups_are_never_required() {
    let app = TestApp::new(&[]).await;
    let cookie = app.login().await;
    let definition = [
        ("name", "Trip"),
        ("f_label", "Cities"),
        ("f_name", "cities"),
        ("f_type", "checkboxes"),
        ("f_required", "on"),
        ("f_options", "Rome, Italy\nParis, France"),
        ("f_label", "Stop"),
        ("f_name", "stop"),
        ("f_type", "radio"),
        ("f_required", "on"),
        ("f_options", "Rome, Italy\nParis, France"),
    ];
    let id = app.create_form(&cookie, &form_body(&definition)).await;
    let form = repository::get_form(&app.state.db, &id)
        .await
        .expect("database")
        .expect("form is stored");

    // Options are split by line only, so a comma can be part of one. The
    // required flag is kept for radio buttons and dropped for a group.
    let options = ["Rome, Italy", "Paris, France"];
    assert_eq!(form.fields[0].options, options);
    assert_eq!(form.fields[1].options, options);
    assert!(
        !form.fields[0].required,
        "a group may be left empty, so it is never required"
    );
    assert!(form.fields[1].required);

    // The editor greys the box out for the group and leaves it for the rest.
    let page = text(
        app.send(get(format!("/admin/forms/{id}")).cookie(&cookie))
            .await,
    )
    .await;
    assert_eq!(
        page.matches(r#"name="f_required" disabled"#).count(),
        1,
        "{page}"
    );
    assert!(page.contains("Paris, France"), "{page}");

    // The page marks the radio buttons and not the group.
    let page = text(app.send(get(format!("/f/{id}"))).await).await;
    assert!(page.contains("<legend>Cities</legend>"), "{page}");
    assert!(
        page.contains(r#"<label><input type="checkbox" name="cities" value="Paris, France"> Paris, France</label>"#),
        "{page}"
    );
    assert!(
        page.contains(r#"<label><input type="radio" name="stop" value="Paris, France" required> Paris, France</label>"#),
        "{page}"
    );
    assert_eq!(page.matches("formr-required").count(), 1, "{page}");

    // Both kinds of answer are stored as typed.
    let response = submit(
        &app,
        &id,
        &[
            field("cities", "Paris, France"),
            field("cities", "Rome, Italy"),
            field("stop", "Rome, Italy"),
        ],
    )
    .await;
    assert_eq!(response.status(), OK, "{}", text(response).await);
    let rows = stored(&app, &id).await;
    assert_eq!(rows[0].data["cities"], "Paris, France|Rome, Italy");
    assert_eq!(rows[0].data["stop"], "Rome, Italy");

    // A pipe inside an option of a group would blur into the separator. For
    // radio buttons, which store a single answer, it is an ordinary character.
    let with_pipe: Vec<_> = definition
        .iter()
        .map(|(name, value)| {
            if *name == "f_options" {
                ("f_options", "Rome|Paris")
            } else {
                (*name, *value)
            }
        })
        .collect();
    let response = app
        .send(post(format!("/admin/forms/{id}"), form_body(&with_pipe), FORM).session(&app))
        .await;
    assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
    let page = text(response).await;
    assert!(
        page.contains("the character that separates the ticked answers")
            && page.contains("Rome|Paris"),
        "the complaint is shown and the draft is kept: {page}"
    );
}

#[tokio::test]
async fn mandatory_fields_are_marked_before_anything_is_submitted() {
    let app = TestApp::new(&[]).await;
    let cookie = app.login().await;
    let id = app.create_form(&cookie, &form_body(&contact_rows())).await;

    // Name and email are mandatory; the dropdown and the box are not.
    let page = text(app.send(get(format!("/f/{id}"))).await).await;
    assert!(
        page.contains(r#"<p class="formr-hint" aria-hidden="true">* Required field</p>"#),
        "{page}"
    );
    for marked in [
        r#"<label>Name <span class="formr-required" aria-hidden="true">*</span><br><input type="text" name="name" required maxlength="1000"></label>"#,
        r#"<label>Email <span class="formr-required" aria-hidden="true">*</span><br><input type="email" name="email" required maxlength="1000"></label>"#,
    ] {
        assert!(page.contains(marked), "missing {marked}");
    }
    assert!(
        page.contains(r#"<label>Colour<br><select name="colour">"#),
        "{page}"
    );
    assert!(
        page.contains(r#"<label><input type="checkbox" name="consent"> Consent</label>"#),
        "{page}"
    );
    assert_eq!(page.matches("formr-required").count(), 2, "{page}");

    // The embed code is the same markup.
    let page = text(
        app.send(get(format!("/admin/forms/{id}")).cookie(&cookie))
            .await,
    )
    .await;
    assert!(
        page.contains("* Required field") && page.contains("formr-required"),
        "{page}"
    );

    // A mandatory dropdown is marked like the rest, and asks for a choice.
    let mut rows = contact_rows();
    rows.extend([
        ("f_label", "Size"),
        ("f_name", "size"),
        ("f_type", "select"),
        ("f_required", "on"),
        ("f_options", "S\nM"),
    ]);
    let id = app.create_form(&cookie, &form_body(&rows)).await;
    let page = text(app.send(get(format!("/f/{id}"))).await).await;
    assert!(page.contains(
        r#"<label>Size <span class="formr-required" aria-hidden="true">*</span><br><select name="size" required>"#
    ), "{page}");
    assert!(
        page.contains(r#"<option value="" disabled selected>Choose an option…</option>"#),
        "{page}"
    );

    // With nothing mandatory there is no mark and nothing to explain.
    let optional: Vec<_> = contact_rows()
        .into_iter()
        .filter(|(name, _)| *name != "f_required")
        .collect();
    let id = app.create_form(&cookie, &form_body(&optional)).await;
    let page = text(app.send(get(format!("/f/{id}"))).await).await;
    assert!(
        !page.contains("formr-required") && !page.contains("formr-hint"),
        "{page}"
    );
    assert!(!page.contains(" required"), "{page}");
}

#[tokio::test]
async fn the_site_name_comes_from_the_environment() {
    // Unset, the site keeps its own name.
    let page = text(TestApp::new(&[]).await.send(get("/login")).await).await;
    assert!(
        page.contains("<title>Log in · FormR</title>") && page.contains("<h1>FormR</h1>"),
        "{page}"
    );

    let app = TestApp::new(&[("APP_NAME", "  Acme   Forms ")]).await;
    let page = text(app.send(get("/login")).await).await;
    assert!(
        page.contains("<title>Log in · Acme Forms</title>") && page.contains("<h1>Acme Forms</h1>"),
        "{page}"
    );

    // A failed attempt shows the same name.
    let response = app
        .send(post("/login", "username=luigi&password=wrong", FORM))
        .await;
    let page = text(response).await;
    assert!(
        page.contains("<h1>Acme Forms</h1>") && page.contains("Wrong username or password"),
        "{page}"
    );

    // So does every admin page, in the title and in the navigation.
    let cookie = app.login().await;
    let id = app.create_form(&cookie, &form_body(&contact_rows())).await;
    for (path, title) in [
        ("/admin/forms".to_owned(), "Forms"),
        ("/admin/forms/new".to_owned(), "New form"),
        (format!("/admin/forms/{id}"), "Edit Contact"),
        (
            format!("/admin/forms/{id}/submissions"),
            "Submissions · Contact",
        ),
        ("/admin/settings".to_owned(), "Settings"),
    ] {
        let page = text(app.send(get(&path).cookie(&cookie)).await).await;
        assert!(
            page.contains(&format!("<title>{title} · Acme Forms</title>")),
            "{page}"
        );
        assert!(
            page.contains(r#"<a href="/admin/forms" class="brand">Acme Forms</a>"#),
            "{page}"
        );
    }

    // The public page is titled after the form and the site.
    let page = text(app.send(get(format!("/f/{id}"))).await).await;
    assert!(
        page.contains("<title>Contact · Acme Forms</title>"),
        "{page}"
    );

    // The name is escaped wherever it is shown.
    let page = text(
        TestApp::new(&[("APP_NAME", "Acme <b>Forms</b>")])
            .await
            .send(get("/login"))
            .await,
    )
    .await;
    assert!(
        !page.contains("<b>Forms</b>") && page.contains("<h1>Acme "),
        "{page}"
    );
}

#[tokio::test]
async fn file_fields_follow_storage_availability() {
    let mut app = TestApp::new(&[]).await;
    app.with_memory_storage();
    let cookie = app.login().await;
    let id = app
        .create_form(&cookie, &form_body(&contact_rows_with_file()))
        .await;

    let page = text(app.send(get(format!("/f/{id}"))).await).await;
    assert!(page.contains(r#"<input type="file" name="cv" required>"#));

    // Storage goes away: the input is disabled and stops being required.
    app.state.set_storage(None);
    app.rebuild();
    let page = text(app.send(get(format!("/f/{id}"))).await).await;
    assert!(page.contains(r#"<input type="file" name="cv" disabled>"#));

    let mut parts = valid_values();
    parts.push(file("cv", "cv.txt", "text/plain", b"hello"));
    let response = submit(&app, &id, &parts).await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert!(
        text(response)
            .await
            .contains("File uploads are not available")
    );

    let response = submit(&app, &id, &valid_values()).await;
    assert_eq!(
        response.status(),
        OK,
        "the text goes through without the file"
    );
    assert!(stored(&app, &id).await[0].files.is_empty());

    // The editor keeps the file field it already has but refuses a new one.
    let page = text(
        app.send(get(format!("/admin/forms/{id}")).cookie(&cookie))
            .await,
    )
    .await;
    assert!(page.contains(r#"value="cv""#));
    let mut rows = contact_rows_with_file();
    rows.extend([
        ("f_label", "Photo"),
        ("f_name", "photo"),
        ("f_type", "file"),
    ]);
    let response = app
        .send(post(format!("/admin/forms/{id}"), form_body(&rows), FORM).session(&app))
        .await;
    assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
    assert!(text(response).await.contains("need S3 storage"));

    let response = app
        .send(
            post(
                format!("/admin/forms/{id}"),
                form_body(&contact_rows_with_file()),
                FORM,
            )
            .session(&app),
        )
        .await;
    assert_eq!(
        response.status(),
        SEE_OTHER,
        "the existing file field may stay"
    );
}

#[tokio::test]
async fn uploads_go_to_storage_and_come_back_as_temporary_links() {
    let mut app = TestApp::new(&[("APP_URL", "https://forms.example.com")]).await;
    let store = app.with_memory_storage();
    let cookie = app.login().await;
    let id = app
        .create_form(&cookie, &form_body(&contact_rows_with_file()))
        .await;
    let pdf = b"%PDF-1.4 not really";

    // The file is required now that uploads are possible.
    let response = submit(&app, &id, &valid_values()).await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);

    let mut parts = valid_values();
    parts.push(file("cv", "résumé final.pdf", "application/pdf", pdf));
    let response = submit(&app, &id, &parts).await;
    assert_eq!(response.status(), OK, "{}", text(response).await);

    let rows = stored(&app, &id).await;
    let meta = &rows[0].files[0];
    assert_eq!(rows[0].files.len(), 1);
    assert_eq!(meta.original_name, "résumé final.pdf");
    assert_eq!(meta.content_type.as_deref(), Some("application/pdf"));
    assert_eq!(meta.size_bytes, pdf.len() as i64);
    assert!(
        meta.s3_key
            .starts_with(&format!("forms/{id}/{}/", rows[0].id)),
        "{}",
        meta.s3_key
    );
    assert_eq!(store.keys(), vec![meta.s3_key.clone()]);
    assert_eq!(store.get(&meta.s3_key), Some(pdf.to_vec()));

    // The detail page links to it as a download: the browser saves the file
    // under its name instead of showing whatever the visitor uploaded.
    let page = text(
        app.send(get(format!("/admin/submissions/{}", rows[0].id)).cookie(&cookie))
            .await,
    )
    .await;
    assert!(page.contains(&format!("https://memory.invalid/{}", meta.s3_key)));
    assert!(
        page.contains("disposition=attachment;%20filename="),
        "{page}"
    );
    assert!(page.contains("r%C3%A9sum%C3%A9%20final.pdf"));
    assert!(page.contains("résumé final.pdf"));
    assert!(page.contains("not configured"));

    // A failed upload loses nothing that was already stored.
    store.reject_uploads(true);
    let response = submit(&app, &id, &parts).await;
    assert_eq!(response.status(), StatusCode::BAD_GATEWAY);
    assert_eq!(stored(&app, &id).await.len(), 1);

    // A submission that fails half-way leaves nothing behind either: the file
    // that made it in before the bucket gave up is removed again.
    let mut bulk_rows = contact_rows_with_file();
    bulk_rows.push(("f_multiple", "on"));
    let bulk = app.create_form(&cookie, &form_body(&bulk_rows)).await;
    store.accept_uploads(1);
    let mut several = valid_values();
    several.push(file("cv", "one.txt", "text/plain", b"one"));
    several.push(file("cv", "two.txt", "text/plain", b"two"));
    let response = submit(&app, &bulk, &several).await;
    assert_eq!(response.status(), StatusCode::BAD_GATEWAY);
    assert!(stored(&app, &bulk).await.is_empty());
    assert_eq!(store.keys(), vec![meta.s3_key.clone()], "nothing left over");

    // Deleting the submission deletes its file with it.
    let response = app
        .send(
            request(
                "DELETE",
                format!("/admin/submissions/{}/delete", rows[0].id),
            )
            .session(&app)
            .header("hx-request", "true"),
        )
        .await;
    assert_eq!(response.status(), StatusCode::NO_CONTENT);
    assert_eq!(
        header_value(&response, "hx-redirect"),
        format!("/admin/forms/{id}/submissions?deleted=1")
    );
    assert!(stored(&app, &id).await.is_empty());
    assert!(store.keys().is_empty(), "the file is gone too");

    // A second form with the same field stores under its own prefix.
    let other = app
        .create_form(&cookie, &form_body(&contact_rows_with_file()))
        .await;
    store.reject_uploads(false);
    assert_eq!(submit(&app, &other, &parts).await.status(), OK);
    assert!(store.keys().iter().all(|key| key.starts_with("forms/")));
    assert!(
        store
            .keys()
            .iter()
            .any(|key| key.starts_with(&format!("forms/{other}/")))
    );

    // Deleting the form takes the files of its submissions with it.
    let response = app
        .send(request("DELETE", format!("/admin/forms/{other}/delete")).session(&app))
        .await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    assert!(store.keys().is_empty(), "no file outlives its form");
}

#[tokio::test]
async fn oversized_uploads_are_rejected() {
    let mut app = TestApp::new(&[("MAX_UPLOAD_SIZE_MB", "1")]).await;
    app.with_memory_storage();
    let cookie = app.login().await;
    let id = app
        .create_form(&cookie, &form_body(&contact_rows_with_file()))
        .await;

    let mut parts = valid_values();
    parts.push(file(
        "cv",
        "big.bin",
        "application/octet-stream",
        &vec![0u8; 1_100_000],
    ));
    let response = submit(&app, &id, &parts).await;
    assert_eq!(
        response.status(),
        StatusCode::PAYLOAD_TOO_LARGE,
        "{}",
        text(response).await
    );
    assert!(stored(&app, &id).await.is_empty());
}

/// What a request may send beyond the body-size limit: answers are kept only
/// for fields the form defines, each no longer than its field allows, and a
/// submission has only so many parts and so much text.
#[tokio::test]
async fn answers_are_bounded_and_only_defined_fields_are_stored() {
    let app = TestApp::new(&[]).await;
    let cookie = app.login().await;
    let id = app
        .create_form(
            &cookie,
            &form_body(&[
                ("name", "Notes"),
                ("f_label", "Title"),
                ("f_name", "title"),
                ("f_type", "text"),
                ("f_max_length", "5"),
                ("f_label", "Body"),
                ("f_name", "body"),
                ("f_type", "textarea"),
            ]),
        )
        .await;

    // The limit reaches the input; a field without one shows the default.
    let page = text(app.send(get(format!("/f/{id}"))).await).await;
    assert!(
        page.contains(r#"<input type="text" name="title" maxlength="5">"#),
        "{page}"
    );
    assert!(
        page.contains(r#"<textarea name="body" rows="5" maxlength="20000"></textarea>"#),
        "{page}"
    );
    let page = text(
        app.send(get(format!("/admin/forms/{id}")).cookie(&cookie))
            .await,
    )
    .await;
    assert!(
        page.contains(r#"<input type="number" name="f_max_length" value="5""#),
        "the editor shows the saved limit: {page}"
    );

    // One character over the limit is refused, and the field is named.
    let response = submit(&app, &id, &[field("title", "abcdef")]).await;
    assert_eq!(
        response.status(),
        StatusCode::BAD_REQUEST,
        "{}",
        text(response).await
    );
    let json: serde_json::Value = serde_json::from_str(&text(response).await).expect("json");
    assert_eq!(json["message"], "Use at most 5 characters.");
    assert_eq!(json["fields"]["title"], "Use at most 5 characters.");

    // Control characters never make it into an answer.
    let response = submit(&app, &id, &[field("body", "two\u{0}lines\u{7f}")]).await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let json: serde_json::Value = serde_json::from_str(&text(response).await).expect("json");
    assert_eq!(
        json["fields"]["body"],
        "This answer contains characters that are not allowed."
    );

    // Parts for fields the form does not define are dropped, not stored.
    let response = submit(
        &app,
        &id,
        &[
            field("title", "abcde"),
            field("surprise", &"x".repeat(1_000)),
        ],
    )
    .await;
    assert_eq!(response.status(), OK, "{}", text(response).await);
    let rows = stored(&app, &id).await;
    assert_eq!(rows[0].data["title"], "abcde");
    assert_eq!(rows[0].data.len(), 1, "nothing else was stored");

    // A submission has only so many parts, and only so much text.
    let many: Vec<_> = (0..MAX_PARTS + 1).map(|_| field("title", "x")).collect();
    let response = submit(&app, &id, &many).await;
    assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
    assert!(text(response).await.contains("too many files or fields"));

    let long = "x".repeat(MAX_SUBMISSION_CHARS + 1);
    let response = submit(&app, &id, &[field("body", &long)]).await;
    assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
    assert!(text(response).await.contains("too long"));
    assert_eq!(stored(&app, &id).await.len(), 1);
}

#[tokio::test]
async fn only_allowed_origins_may_submit() {
    let app = TestApp::new(&[("APP_URL", "https://forms.example.com")]).await;
    let cookie = app.login().await;
    let id = app.create_form(&cookie, &form_body(&contact_rows())).await;
    let uri = format!("/api/submit/{id}");
    let (content_type, body) = multipart_body(&valid_values());

    // Without an Origin header the request does not come from a browser page.
    let response = app
        .send(post(uri.clone(), body.clone(), &content_type))
        .await;
    assert_eq!(response.status(), OK);
    assert_eq!(header_value(&response, "access-control-allow-origin"), "");

    // The app's own origin, used by the standalone page, is always allowed.
    let response = app
        .send(
            post(uri.clone(), body.clone(), &content_type)
                .header("origin", "https://forms.example.com"),
        )
        .await;
    assert_eq!(response.status(), OK);
    assert_eq!(
        header_value(&response, "access-control-allow-origin"),
        "https://forms.example.com"
    );
    assert_eq!(header_value(&response, "vary"), "Origin");

    // Anything else is refused, preflight included, and gets no CORS header.
    let refusal =
        post(uri.clone(), body.clone(), &content_type).header("origin", "https://evil.example.com");
    let preflight = options(uri.clone()).header("origin", "https://evil.example.com");
    for request in [refusal, preflight] {
        let response = app.send(request).await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        assert_eq!(header_value(&response, "access-control-allow-origin"), "");
    }

    // Until the admin lists the site.
    let response = app
        .send(
            post(
                "/admin/settings",
                "allowed_origins=https%3A%2F%2Fsite.example.com",
                FORM,
            )
            .session(&app),
        )
        .await;
    assert_eq!(response.status(), SEE_OTHER);
    let response = app
        .send(
            post(uri.clone(), body.clone(), &content_type)
                .header("origin", "https://site.example.com"),
        )
        .await;
    assert_eq!(response.status(), OK);
    assert_eq!(
        header_value(&response, "access-control-allow-origin"),
        "https://site.example.com"
    );

    // Errors carry the header too, so the embedding page can read them.
    let (invalid_type, invalid) = multipart_body(&[field("name", "")]);
    let response = app
        .send(
            post(uri.clone(), invalid, &invalid_type).header("origin", "https://site.example.com"),
        )
        .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        header_value(&response, "access-control-allow-origin"),
        "https://site.example.com"
    );

    // Preflight for an allowed origin.
    let response = app
        .send(
            options(uri.clone())
                .header("origin", "https://site.example.com")
                .header("access-control-request-method", "POST"),
        )
        .await;
    assert_eq!(response.status(), StatusCode::NO_CONTENT);
    assert_eq!(
        header_value(&response, "access-control-allow-methods"),
        "POST, OPTIONS"
    );
    assert_eq!(header_value(&response, "access-control-max-age"), "86400");

    // A sibling subdomain is a different origin.
    let response = app
        .send(post(uri, body, &content_type).header("origin", "https://www.site.example.com"))
        .await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn submissions_are_rate_limited_per_client() {
    let app = TestApp::new(&[("RATE_LIMIT_PER_MINUTE", "2")]).await;
    let cookie = app.login().await;
    let id = app.create_form(&cookie, &form_body(&contact_rows())).await;
    let (content_type, body) = multipart_body(&valid_values());
    let uri = format!("/api/submit/{id}");

    for _ in 0..2 {
        assert_eq!(
            app.send(post(uri.clone(), body.clone(), &content_type))
                .await
                .status(),
            OK
        );
    }
    let response = app
        .send(post(uri.clone(), body.clone(), &content_type))
        .await;
    assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
    let retry: u64 = header_value(&response, "retry-after")
        .parse()
        .expect("Retry-After is set");
    assert!((1..=60).contains(&retry), "{retry}");
    assert!(text(response).await.contains("Too many submissions"));

    // Another client has its own budget.
    let response = app
        .send(post(uri, body, &content_type).header("x-forwarded-for", "198.51.100.7, 10.0.0.1"))
        .await;
    assert_eq!(response.status(), OK);
    assert_eq!(stored(&app, &id).await.len(), 3);
}

/// Notes, for every notification, whether the submission was already stored,
/// and refuses recipients whose address starts with `fail`.
struct ProbingChannel {
    db: sqlx::SqlitePool,
    seen: Arc<Mutex<Vec<bool>>>,
}

#[async_trait::async_trait]
impl formr::notify::Channel for ProbingChannel {
    async fn deliver(
        &self,
        to: &str,
        payload: formr::notify::Payload<'_>,
    ) -> Result<(), formr::notify::NotifyError> {
        if let formr::notify::Payload::Submission(notification) = payload {
            let id = notification.link.rsplit('/').next().unwrap_or_default();
            let exists = repository::get_submission(&self.db, id)
                .await
                .ok()
                .flatten()
                .is_some();
            self.seen.lock().expect("probe").push(exists);
        }
        if to.starts_with("fail") {
            return Err(formr::notify::NotifyError("mailbox unavailable".to_owned()));
        }
        Ok(())
    }
}

#[tokio::test]
async fn notifications_run_after_persistence_and_record_their_outcome() {
    let mut app = TestApp::new(&[("APP_URL", "https://forms.example.com")]).await;
    let seen = Arc::new(Mutex::new(Vec::new()));
    let probe: Arc<dyn formr::notify::Channel> = Arc::new(ProbingChannel {
        db: app.state.db.clone(),
        seen: Arc::clone(&seen),
    });
    let telegram = Arc::new(RecordingChannel::new());
    app.state.notifier.email = Some(probe);
    app.state.notifier.telegram = Some(telegram.clone() as Arc<dyn formr::notify::Channel>);
    app.rebuild();
    let cookie = app.login().await;

    let mut rows = contact_rows();
    rows.extend([
        ("notify_emails", "ok@example.com, fail@example.com"),
        ("notify_telegram_ids", "123"),
    ]);
    let id = app.create_form(&cookie, &form_body(&rows)).await;

    let mut parts = valid_values();
    parts[0] = field("name", "Jane & Joe");
    let response = submit(&app, &id, &parts).await;
    assert_eq!(
        response.status(),
        OK,
        "a failing recipient never fails the visitor"
    );

    let rows = stored_settled(&app, &id).await;
    assert_eq!(
        rows[0].email_status.as_deref(),
        Some("failed: fail@example.com: mailbox unavailable")
    );
    assert_eq!(rows[0].telegram_status.as_deref(), Some("sent"));
    assert_eq!(
        *seen.lock().expect("probe"),
        vec![true, true],
        "the row exists before any recipient is tried"
    );

    let deliveries = telegram.recorded();
    assert_eq!(
        deliveries
            .iter()
            .map(|(to, _)| to.as_str())
            .collect::<Vec<_>>(),
        ["123"]
    );
    let message = &deliveries[0].1;
    assert!(
        message.contains("Name: Jane & Joe"),
        "the visitor's answers travel unchanged: {message}"
    );
    assert!(
        message.contains("View submission: https://forms.example.com/admin/submissions/"),
        "{message}"
    );
}

#[tokio::test]
async fn settings_show_service_state_and_send_test_messages() {
    let mut app = TestApp::new(&[]).await;
    let cookie = app.login().await;

    let page = text(app.send(get("/admin/settings").cookie(&cookie)).await).await;
    for needle in [
        "Allowed origins",
        "Not configured",
        "S3_ENDPOINT_URL",
        "SMTP_HOST",
        "TELEGRAM_BOT_TOKEN",
    ] {
        assert!(page.contains(needle), "missing {needle}");
    }
    assert!(
        !page.contains(r#"hx-post="/admin/settings/test-email""#),
        "nothing to test"
    );

    // Invalid origins are refused; valid ones round-trip.
    let response = app
        .send(post("/admin/settings", "allowed_origins=example.com", FORM).session(&app))
        .await;
    assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
    assert!(text(response).await.contains("is not an origin"));

    let response = app
        .send(
            post(
                "/admin/settings",
                "allowed_origins=https%3A%2F%2Fa.example.com%0Ahttps%3A%2F%2Fb.example.com",
                FORM,
            )
            .session(&app),
        )
        .await;
    assert_eq!(response.status(), SEE_OTHER);
    assert_eq!(
        app.state.allowed_origins().await,
        ["https://a.example.com", "https://b.example.com"]
    );
    let page = text(
        app.send(get("/admin/settings?saved=1").cookie(&cookie))
            .await,
    )
    .await;
    assert!(page.contains("Saved."));
    assert!(
        page.contains("https://a.example.com\nhttps://b.example.com"),
        "one per line"
    );

    // With a channel in place the test form appears; htmx receives a fragment.
    let email = Arc::new(RecordingChannel::new());
    app.state.notifier.email = Some(email.clone() as Arc<dyn formr::notify::Channel>);
    app.state.services.smtp.configured = true;
    app.rebuild();
    let page = text(app.send(get("/admin/settings").cookie(&cookie)).await).await;
    assert!(page.contains(r#"hx-post="/admin/settings/test-email""#));
    assert!(page.contains("Configured"));

    let probe = post("/admin/settings/test-email", "to=me%40example.com", FORM)
        .session(&app)
        .header("hx-request", "true");
    let response = app.send(probe).await;
    assert_eq!(response.status(), OK);
    let fragment = text(response).await;
    assert!(
        fragment.contains("Sent successfully.") && !fragment.contains("<html"),
        "{fragment}"
    );
    assert_eq!(email.recorded()[0].0, "me@example.com");

    let probe = post("/admin/settings/test-email", "to=not-an-email", FORM)
        .session(&app)
        .header("hx-request", "true");
    assert!(
        text(app.send(probe).await)
            .await
            .contains("is not an email address")
    );

    // Without JavaScript the whole page comes back with the outcome in place.
    let probe = post("/admin/settings/test-telegram", "to=42", FORM).session(&app);
    let page = text(app.send(probe).await).await;
    assert!(
        page.contains("Allowed origins") && page.contains("skipped: not configured"),
        "{page}"
    );
}

#[tokio::test]
async fn pages_carry_hardening_headers_and_assets_are_served() {
    let app = TestApp::new(&[]).await;
    let cookie = app.login().await;

    let response = app.send(get("/admin/forms").cookie(&cookie)).await;
    assert_eq!(header_value(&response, "x-frame-options"), "DENY");
    let csp = header_value(&response, "content-security-policy");
    assert!(csp.contains("script-src 'self';"));
    assert!(
        csp.contains("style-src 'self';") && !csp.contains("unsafe-inline"),
        "nothing inline, not even a style: {csp}"
    );
    assert!(csp.contains("frame-ancestors 'none'"), "{csp}");
    assert!(header_value(&response, "x-robots-tag").contains("noindex"));
    assert_eq!(header_value(&response, "x-content-type-options"), "nosniff");
    assert_eq!(header_value(&response, "cache-control"), "no-store");
    assert!(text(response).await.contains("/static/vendor/htmx.min.js"));

    // The public page admits its one script and nothing else, styles included,
    // and cannot be framed by another site. It is a public page: a search
    // engine may list it.
    let id = app.create_form(&cookie, &form_body(&contact_rows())).await;
    let response = app.send(get(format!("/f/{id}"))).await;
    let csp = header_value(&response, "content-security-policy");
    assert!(csp.contains("script-src 'sha256-"), "{csp}");
    assert!(
        csp.contains("style-src 'self';") && !csp.contains("unsafe-inline"),
        "{csp}"
    );
    assert!(csp.contains("frame-ancestors 'none'"), "{csp}");
    assert_eq!(header_value(&response, "x-robots-tag"), "");
    let page = text(response).await;
    assert!(
        page.contains(r#"<input type="text" name="_website" hidden tabindex="-1""#),
        "the honeypot is hidden by an attribute, not a style: {page}"
    );

    let response = app.send(get("/static/vendor/pico.min.css")).await;
    assert_eq!(response.status(), OK);
    assert!(header_value(&response, "content-type").starts_with("text/css"));

    // Vendored files never change between releases; the app's own may.
    for asset in ["/static/vendor/pico.min.css", "/static/vendor/htmx.min.js"] {
        let response = app.send(get(asset)).await;
        assert_eq!(response.status(), OK, "{asset}");
        assert_eq!(
            header_value(&response, "cache-control"),
            "public, max-age=604800",
            "{asset}"
        );
    }
    for asset in ["/static/app.css", "/static/app.js"] {
        let response = app.send(get(asset)).await;
        assert_eq!(response.status(), OK, "{asset}");
        assert_eq!(
            header_value(&response, "cache-control"),
            "no-cache",
            "{asset}"
        );
    }
    assert_eq!(
        app.send(get("/static/nothing.css")).await.status(),
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        app.send(get("/")).await.status(),
        StatusCode::TEMPORARY_REDIRECT
    );
}

/// Every response carries the hardening headers, the ones nobody wrote on
/// purpose included: an unknown path, a missing asset, a redirect.
#[tokio::test]
async fn every_response_carries_the_hardening_headers() {
    let app = TestApp::new(&[]).await;
    for uri in [
        "/nothing-here",
        "/static/nothing.css",
        "/",
        "/robots.txt",
        "/healthz",
        "/login",
        "/api/v1/forms",
        "/api/v1/openapi.json",
        "/api/v1/docs/",
    ] {
        let response = app.send(get(uri)).await;
        for (name, value) in [
            ("x-content-type-options", "nosniff"),
            ("referrer-policy", "same-origin"),
            ("cross-origin-opener-policy", "same-origin"),
            ("cross-origin-resource-policy", "same-origin"),
        ] {
            assert_eq!(header_value(&response, name), value, "{uri}: {name}");
        }
        assert!(
            header_value(&response, "permissions-policy").contains("camera=()"),
            "{uri}"
        );
        assert_eq!(
            header_value(&response, "strict-transport-security"),
            "",
            "{uri}: nothing to stick to over plain http"
        );
    }

    // The login page stays out of search engines, and robots.txt says so.
    let response = app.send(get("/login")).await;
    assert!(header_value(&response, "x-robots-tag").contains("noindex"));
    let robots = text(app.send(get("/robots.txt")).await).await;
    assert!(robots.contains("Disallow: /admin"), "{robots}");
    assert!(robots.contains("Disallow: /login"), "{robots}");
    assert!(robots.contains("Disallow: /api/"), "{robots}");

    // Over https, a year of it: for this host alone, never its sub-domains.
    let app = TestApp::new(&[("APP_URL", "https://forms.example.com")]).await;
    let response = app.send(get("/login")).await;
    assert_eq!(
        header_value(&response, "strict-transport-security"),
        "max-age=31536000"
    );
}

/// The health endpoint says whether the server is up and can reach its
/// database, and nothing more. The command the container runs asks it.
#[tokio::test]
async fn the_health_endpoint_and_the_health_check_command_agree() {
    let app = TestApp::new(&[]).await;
    let response = app.send(get("/healthz")).await;
    assert_eq!(response.status(), OK);
    assert_eq!(header_value(&response, "cache-control"), "no-store");
    assert_eq!(text(response).await, "ok");

    // With the database gone, it says so, with the status a health check reads.
    app.state.db.close().await;
    let response = app.send(get("/healthz")).await;
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(text(response).await, "database unavailable");

    // `formr --healthcheck` asks a real server, and exits with its answer.
    // Off the runtime's thread, which has a server to run meanwhile.
    let check = |port: u16| {
        tokio::task::spawn_blocking(move || {
            std::process::Command::new(env!("CARGO_BIN_EXE_formr"))
                .arg("--healthcheck")
                .env("PORT", port.to_string())
                .output()
                .expect("the binary runs")
        })
    };
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("a port to listen on");
    let port = listener.local_addr().expect("the address").port();
    let app = TestApp::new(&[]).await;
    let router = formr::router(app.state.clone());
    let server = tokio::spawn(async move {
        axum::serve(listener, router)
            .await
            .expect("the server serves");
    });
    let output = check(port).await.expect("the check finishes");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&output.stdout).trim(), "healthy");
    server.abort();

    // With nobody answering, it fails, and says why.
    let output = check(port).await.expect("the check finishes");
    assert!(!output.status.success(), "nothing is listening");
    assert!(!String::from_utf8_lossy(&output.stderr).trim().is_empty());
}

/// The "send a test message" forms have a budget of their own, and never
/// repeat an address too long to be one.
#[tokio::test]
async fn test_messages_are_rate_limited_and_long_addresses_are_not_echoed() {
    let mut app = TestApp::new(&[]).await;
    let email = Arc::new(RecordingChannel::new());
    app.state.notifier.email = Some(email.clone() as Arc<dyn formr::notify::Channel>);
    app.state.services.smtp.configured = true;
    app.rebuild();
    app.login().await;
    let probe = |to: &str| {
        post("/admin/settings/test-email", format!("to={to}"), FORM)
            .session(&app)
            .header("hx-request", "true")
    };

    // An address too long to be one is refused without being repeated.
    let long = format!("to={}", "x".repeat(400));
    let response = app
        .send(
            post("/admin/settings/test-email", long, FORM)
                .session(&app)
                .header("hx-request", "true"),
        )
        .await;
    assert_eq!(response.status(), OK);
    let fragment = text(response).await;
    assert!(
        fragment.contains("cannot be an email address"),
        "{fragment}"
    );
    assert!(!fragment.contains("xxxxxxxxxx"), "{fragment}");

    // Five requests go through in a minute; the sixth is told to wait.
    for _ in 0..4 {
        let response = app.send(probe("me%40example.com")).await;
        assert_eq!(response.status(), OK, "{}", text(response).await);
    }
    let response = app.send(probe("me%40example.com")).await;
    assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_ne!(header_value(&response, "retry-after"), "");
    let fragment = text(response).await;
    assert!(fragment.contains("Too many test messages"), "{fragment}");
    assert_eq!(
        email.recorded().len(),
        4,
        "nothing was sent for a refused request"
    );
}

#[tokio::test]
async fn submissions_are_listed_paged_and_exported() {
    let app = TestApp::new(&[("APP_URL", "https://forms.example.com")]).await;
    let cookie = app.login().await;
    let id = app.create_form(&cookie, &form_body(&contact_rows())).await;
    for n in 0..3 {
        let mut parts = valid_values();
        parts[0] = field("name", &format!("Visitor {n}"));
        assert_eq!(submit(&app, &id, &parts).await.status(), OK);
    }
    let list = format!("/admin/forms/{id}/submissions");

    let page = text(app.send(get(&list).cookie(&cookie)).await).await;
    let newest = page.find("Visitor 2").expect("listed");
    let middle = page.find("Visitor 1").expect("listed");
    let oldest = page.find("Visitor 0").expect("listed");
    assert!(newest < middle && middle < oldest, "newest first");
    assert!(page.contains("Page 1 of 1") && page.contains("3 submissions"));
    assert!(page.contains("skipped: not configured") && page.contains(r#"class="badge muted""#));
    assert!(page.contains("Export Excel"));

    // A page number past the end lands back on the last page.
    let response = app
        .send(get(format!("{list}?page=9")).cookie(&cookie))
        .await;
    assert_eq!(response.status(), SEE_OTHER);
    assert_eq!(
        header_value(&response, "location"),
        format!("{list}?page=1")
    );

    // The detail page shows everything that was stored.
    let newest = stored(&app, &id).await.remove(0);
    let page = text(
        app.send(get(format!("/admin/submissions/{}", newest.id)).cookie(&cookie))
            .await,
    )
    .await;
    for needle in [
        "Visitor 2",
        "Contact",
        "Sender IP",
        "127.0.0.1",
        "Submitted values",
        "jane@example.com",
        "No files were uploaded",
        "Delete submission",
    ] {
        assert!(page.contains(needle), "missing {needle}");
    }

    // The export covers the whole form, whatever page is being viewed.
    let response = app
        .send(get(format!("{list}/export.xlsx")).cookie(&cookie))
        .await;
    assert_eq!(response.status(), OK);
    assert!(header_value(&response, "content-type").starts_with("application/vnd.openxmlformats"));
    assert_eq!(
        header_value(&response, "content-disposition"),
        "attachment; filename=\"contact-submissions.xlsx\""
    );
    let strings = xlsx_strings(&bytes(response).await);
    for value in [
        "Visitor 0",
        "Visitor 1",
        "Visitor 2",
        "jane@example.com",
        "Blue",
        "Colour",
        "Consent",
        "skipped: not configured",
    ] {
        assert!(strings.contains(value), "the export lacks {value}");
    }

    // Unknown ids lead to a proper 404 page.
    let response = app
        .send(get("/admin/forms/doesnotexist00").cookie(&cookie))
        .await;
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    assert!(text(response).await.contains("does not exist"));
    assert_eq!(
        app.send(get("/f/doesnotexist00")).await.status(),
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        app.send(get("/admin/submissions/00000000-0000-0000-0000-000000000000").cookie(&cookie))
            .await
            .status(),
        StatusCode::NOT_FOUND
    );
}

/// Text of the shared-strings part of an `.xlsx` file.
fn xlsx_strings(bytes: &[u8]) -> String {
    assert!(bytes.starts_with(b"PK"), "an Excel file is a zip archive");
    let mut archive = zip::ZipArchive::new(std::io::Cursor::new(bytes)).expect("valid workbook");
    let mut part = archive
        .by_name("xl/sharedStrings.xml")
        .expect("shared strings");
    let mut strings = String::new();
    std::io::Read::read_to_string(&mut part, &mut strings).expect("utf-8 xml");
    strings
}

/// How long a request may take, and how many submissions may run at once.
mod limits {
    use super::*;
    use std::collections::VecDeque;
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// A store that takes a while over each upload, and keeps track of how
    /// many it has had in flight at once.
    struct SlowStore {
        /// Delay before each upload; the last one is repeated.
        delays: Mutex<VecDeque<Duration>>,
        in_flight: AtomicUsize,
        peak: AtomicUsize,
        stored: Mutex<Vec<String>>,
    }

    impl SlowStore {
        fn new(delays: &[Duration]) -> Arc<Self> {
            Arc::new(Self {
                delays: Mutex::new(delays.iter().copied().collect()),
                in_flight: AtomicUsize::new(0),
                peak: AtomicUsize::new(0),
                stored: Mutex::new(Vec::new()),
            })
        }

        fn peak(&self) -> usize {
            self.peak.load(Ordering::SeqCst)
        }

        fn stored(&self) -> Vec<String> {
            self.stored
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone()
        }

        fn lock<'a, T>(&self, value: &'a Mutex<T>) -> std::sync::MutexGuard<'a, T> {
            value
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
        }
    }

    #[async_trait::async_trait]
    impl formr::storage::ObjectStore for SlowStore {
        async fn put(
            &self,
            key: &str,
            _body: axum::body::Bytes,
        ) -> Result<(), formr::storage::StoreError> {
            let delay = {
                let mut delays = self.lock(&self.delays);
                if delays.len() > 1 {
                    delays.pop_front()
                } else {
                    delays.front().copied()
                }
                .unwrap_or_default()
            };
            let now = self.in_flight.fetch_add(1, Ordering::SeqCst) + 1;
            self.peak.fetch_max(now, Ordering::SeqCst);
            tokio::time::sleep(delay).await;
            self.in_flight.fetch_sub(1, Ordering::SeqCst);
            self.lock(&self.stored).push(key.to_owned());
            Ok(())
        }

        async fn presign_get(
            &self,
            key: &str,
            _download_name: &str,
            _expires: Duration,
        ) -> Result<String, formr::storage::StoreError> {
            Ok(format!("https://files.invalid/{key}"))
        }

        async fn delete(&self, key: &str) -> Result<(), formr::storage::StoreError> {
            self.lock(&self.stored).retain(|stored| stored != key);
            Ok(())
        }
    }

    /// Waits a moment for `condition`, which a background task makes true.
    async fn settles(condition: impl Fn() -> bool) -> bool {
        for _ in 0..400 {
            if condition() {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        condition()
    }

    /// A form with two required files.
    fn two_file_rows() -> Vec<(&'static str, &'static str)> {
        let mut rows = contact_rows();
        rows.extend([
            ("f_label", "CV"),
            ("f_name", "cv"),
            ("f_type", "file"),
            ("f_required", "on"),
            ("f_label", "Letter"),
            ("f_name", "letter"),
            ("f_type", "file"),
            ("f_required", "on"),
        ]);
        rows
    }

    /// A submission that takes too long is cut off, and the files it had
    /// stored by then go again: nothing is left behind.
    #[tokio::test]
    async fn a_submission_cut_off_leaves_no_files_behind() {
        let mut app = TestApp::new(&[]).await;
        // The first file goes straight in; the second takes longer than the
        // whole submission is allowed.
        let store = SlowStore::new(&[Duration::ZERO, Duration::from_millis(400)]);
        app.state.set_storage(Some(store.clone()));
        app.state.long_request_timeout = Duration::from_millis(60);
        app.rebuild();
        let _cookie = app.login().await;
        let form_id = app.create_form("", &form_body(&two_file_rows())).await;

        let response = submit(
            &app,
            &form_id,
            &[
                field("name", "Jane Doe"),
                field("email", "jane@example.com"),
                field("colour", "Blue"),
                file("cv", "cv.txt", "text/plain", b"curriculum"),
                file("letter", "letter.txt", "text/plain", b"letter"),
            ],
        )
        .await;
        assert_eq!(response.status(), StatusCode::REQUEST_TIMEOUT);
        assert!(
            text(response).await.contains("took too long"),
            "a plain sentence, which the embed script shows"
        );

        // The first file, stored by then, is removed; the second never was.
        assert_eq!(store.stored().len(), 1, "{:?}", store.stored());
        assert!(
            settles(|| store.stored().is_empty()).await,
            "still there: {:?}",
            store.stored()
        );
        assert!(
            stored(&app, &form_id).await.is_empty(),
            "and nothing was saved"
        );
    }

    /// At most eight submissions are handled at once; the rest wait for one
    /// of them to finish.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn submissions_in_flight_are_capped() {
        let mut app = TestApp::new(&[("RATE_LIMIT_PER_MINUTE", "1000")]).await;
        let store = SlowStore::new(&[Duration::from_millis(40)]);
        app.state.set_storage(Some(store.clone()));
        app.rebuild();
        let _cookie = app.login().await;
        let form_id = app
            .create_form("", &form_body(&contact_rows_with_file()))
            .await;
        let app = Arc::new(app);

        let mut tasks = Vec::new();
        for index in 0..24u8 {
            let app = Arc::clone(&app);
            let form_id = form_id.clone();
            tasks.push(tokio::spawn(async move {
                submit(
                    &app,
                    &form_id,
                    &[
                        field("name", "Jane Doe"),
                        field("email", "jane@example.com"),
                        field("colour", "Blue"),
                        field("consent", "on"),
                        file("cv", "cv.txt", "text/plain", &[index]),
                    ],
                )
                .await
                .status()
            }));
        }
        let mut statuses = Vec::new();
        for task in tasks {
            statuses.push(task.await.expect("the task finishes"));
        }
        assert!(
            statuses.iter().all(|status| *status == OK),
            "every submission gets its turn: {statuses:?}"
        );
        assert_eq!(stored(&app, &form_id).await.len(), 24);
        // More than the cap was asked for at once, and no more than the cap
        // was ever in flight: the count reached the cap and stopped there.
        assert_eq!(
            store.peak(),
            formr::state::MAX_CONCURRENT_SUBMISSIONS,
            "uploads in flight at once, at most"
        );
    }
}

/// Every admin form that posts on its own carries the session token in a
/// hidden field, so that it works without htmx too; htmx sends a header.
#[test]
fn admin_forms_that_post_on_their_own_carry_the_token() {
    let templates = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("templates/admin");
    let mut checked = 0;
    for entry in std::fs::read_dir(&templates).expect("the admin templates") {
        let path = entry.expect("an entry").path();
        if path.extension().is_none_or(|extension| extension != "html") {
            continue;
        }
        let text = std::fs::read_to_string(&path).expect("a template");
        for form in text.split("<form").skip(1) {
            let whole = form
                .split_once("</form>")
                .map_or(form, |(inside, _)| inside);
            let tag = whole.split('>').next().unwrap_or_default();
            if tag.contains(r#"method="post""#) {
                checked += 1;
                assert!(
                    whole.contains(r#"name="_csrf""#),
                    "{}: a form that posts on its own needs the hidden token: <form{tag}>",
                    path.file_name().unwrap_or_default().to_string_lossy()
                );
            }
        }
    }
    assert!(checked >= 8, "forms were looked at: {checked}");
}
