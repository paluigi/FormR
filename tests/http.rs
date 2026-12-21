//! End-to-end tests of the HTTP application: real router, real SQLite file.

mod common;

use std::sync::{Arc, Mutex};

use axum::http::StatusCode;
use common::{
    FORM, TestApp, bytes, contact_rows, contact_rows_with_file, cookie_of, field, file, form_body,
    get, header_value, multipart_body, options, post, request, text, valid_values,
};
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
            "username=luigi&password=hunter2&next=/admin/settings",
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
            "username=luigi&password=hunter2&next=https://evil.example.com",
            FORM,
        ))
        .await;
    assert_eq!(header_value(&response, "location"), "/admin/forms");

    // Logging out clears the cookie.
    let response = app.send(post("/logout", "", FORM).cookie(&cookie)).await;
    assert_eq!(response.status(), SEE_OTHER);
    let set_cookie = header_value(&response, "set-cookie");
    assert!(set_cookie.contains("Max-Age=0") && set_cookie.contains("formr_session=;"));

    // Under https the cookie is limited to TLS.
    app = TestApp::new(&[("APP_URL", "https://forms.example.com")]).await;
    let response = app
        .send(post("/login", "username=luigi&password=hunter2", FORM))
        .await;
    let set_cookie = header_value(&response, "set-cookie");
    assert!(set_cookie.contains("; Secure"), "{set_cookie}");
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

#[tokio::test]
async fn state_changing_requests_must_originate_from_the_app() {
    let app = TestApp::new(&[("APP_URL", "http://forms.test")]).await;
    let login = post("/login", "username=luigi&password=hunter2", FORM);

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
        .send(post("/admin/forms", form_body(&contact_rows_with_file()), FORM).cookie(&cookie))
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
        .send(post(format!("/admin/forms/{id}"), form_body(&rows), FORM).cookie(&cookie))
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
                .cookie(&cookie)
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
        .send(post(format!("/admin/forms/{id}/delete"), "", FORM).cookie(&cookie))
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

    let extra = text(
        app.send(get("/admin/forms/field-extra?f_type=text&f_options=Red").cookie(&cookie))
            .await,
    )
    .await;
    assert!(!extra.contains("<input") && !extra.contains("<textarea"));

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
                .cookie(&cookie)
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

    let rows = stored(&app, &id).await;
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
        .send(post(format!("/admin/forms/{id}"), form_body(&rows), FORM).cookie(&cookie))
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
            .cookie(&cookie),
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
    assert_eq!(store.get(&meta.s3_key).expect("stored object").0, pdf);

    // The detail page links to it and reports both channels.
    let page = text(
        app.send(get(format!("/admin/submissions/{}", rows[0].id)).cookie(&cookie))
            .await,
    )
    .await;
    assert!(page.contains(&format!("https://memory.invalid/{}", meta.s3_key)));
    assert!(page.contains("résumé final.pdf"));
    assert!(page.contains("not configured"));

    // A failed upload loses nothing that was already stored.
    store.reject_uploads(true);
    let response = submit(&app, &id, &parts).await;
    assert_eq!(response.status(), StatusCode::BAD_GATEWAY);
    assert_eq!(stored(&app, &id).await.len(), 1);

    // Deleting the submission keeps the file, as specified.
    let response = app
        .send(
            request(
                "DELETE",
                format!("/admin/submissions/{}/delete", rows[0].id),
            )
            .cookie(&cookie)
            .header("hx-request", "true"),
        )
        .await;
    assert_eq!(response.status(), StatusCode::NO_CONTENT);
    assert_eq!(
        header_value(&response, "hx-redirect"),
        format!("/admin/forms/{id}/submissions?deleted=1")
    );
    assert!(stored(&app, &id).await.is_empty());
    assert_eq!(store.keys().len(), 1);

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
            .cookie(&cookie),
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

    let rows = stored(&app, &id).await;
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
        .send(post("/admin/settings", "allowed_origins=example.com", FORM).cookie(&cookie))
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
            .cookie(&cookie),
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
        .cookie(&cookie)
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
        .cookie(&cookie)
        .header("hx-request", "true");
    assert!(
        text(app.send(probe).await)
            .await
            .contains("is not an email address")
    );

    // Without JavaScript the whole page comes back with the outcome in place.
    let probe = post("/admin/settings/test-telegram", "to=42", FORM).cookie(&cookie);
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
    assert!(header_value(&response, "content-security-policy").contains("script-src 'self';"));
    assert_eq!(header_value(&response, "x-content-type-options"), "nosniff");
    assert_eq!(header_value(&response, "cache-control"), "no-store");
    assert!(text(response).await.contains("/static/vendor/htmx.min.js"));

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
