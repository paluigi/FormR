//! End-to-end tests of the JSON API: who gets in, what it does with the
//! origins, the forms and the submissions, the documents that describe it,
//! and every refusal, which comes in the one shape.

mod common;

use axum::http::StatusCode;
use common::{
    FORM, TestApp, TestRequest, api, api_json, field, file, form_body, get, handed_out_secret,
    header_value, json, multipart_body, post, request, text, valid_values,
};
use formr::auth;
use formr::models::ApiKey;
use formr::repository;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

const OK: StatusCode = StatusCode::OK;
const CREATED: StatusCode = StatusCode::CREATED;
const NO_CONTENT: StatusCode = StatusCode::NO_CONTENT;

/// Every operation of the API: its method, the path its document gives it
/// (under the server's base), and the name the document calls it by.
const OPERATIONS: [(&str, &str, &str); 15] = [
    ("get", "/services", "getServices"),
    ("get", "/origins", "listOrigins"),
    ("put", "/origins", "replaceOrigins"),
    ("post", "/origins", "addOrigin"),
    ("put", "/origins/{origin}", "changeOrigin"),
    ("delete", "/origins/{origin}", "deleteOrigin"),
    ("get", "/forms", "listForms"),
    ("post", "/forms", "createForm"),
    ("get", "/forms/{form_id}", "getForm"),
    ("put", "/forms/{form_id}", "replaceForm"),
    ("patch", "/forms/{form_id}", "patchForm"),
    ("delete", "/forms/{form_id}", "deleteForm"),
    ("get", "/forms/{form_id}/submissions", "listSubmissions"),
    ("get", "/submissions/{submission_id}", "getSubmission"),
    ("delete", "/submissions/{submission_id}", "deleteSubmission"),
];

/// A contact form as the API takes it.
fn contact_form() -> Value {
    json!({
        "name": "Contact",
        "success_message": "Thanks!",
        "fields": [
            {"name": "name", "label": "Name", "type": "text", "required": true},
            {"name": "email", "label": "Email", "type": "email", "required": true},
            {"name": "colour", "label": "Colour", "type": "select", "options": ["Red", "Blue"]},
            {"name": "consent", "label": "Consent", "type": "checkbox"}
        ],
        "notify_emails": [],
        "notify_telegram_ids": []
    })
}

/// Creates a form through the API and returns its id.
async fn create(app: &TestApp, key: &str, form: &Value) -> String {
    let response = app
        .send(api_json("POST", "/api/v1/forms", key, Some(form)))
        .await;
    let status = response.status();
    let location = header_value(&response, "location");
    let body = json(response).await;
    assert_eq!(status, CREATED, "{body}");
    let id = body["id"].as_str().unwrap_or_default().to_owned();
    assert_eq!(location, format!("/api/v1/forms/{id}"), "{body}");
    id
}

/// Sends a request and hands back the status, the name of the error and the
/// whole answer.
async fn refusal(app: &TestApp, request: TestRequest) -> (StatusCode, String, Value) {
    let response = app.send(request).await;
    let status = response.status();
    let body = json(response).await;
    let code = body["error"].as_str().unwrap_or_default().to_owned();
    (status, code, body)
}

async fn submit(app: &TestApp, form_id: &str, parts: &[common::Part]) -> axum::response::Response {
    let (content_type, body) = multipart_body(parts);
    app.send(post(format!("/api/submit/{form_id}"), body, &content_type))
        .await
}

/// The hash a key is stored under, in hex.
fn digest(key: &str) -> String {
    Sha256::digest(key.as_bytes())
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// One card of the settings page, by its id.
fn card_of<'a>(page: &'a str, id: &str) -> &'a str {
    let (_, rest) = page
        .split_once(&format!("id=\"{id}\""))
        .unwrap_or_else(|| panic!("the page has no card {id}: {page}"));
    rest.split_once("</article>").map_or(rest, |(card, _)| card)
}

async fn keys_stored(app: &TestApp) -> Vec<ApiKey> {
    repository::list_api_keys(&app.state.db)
        .await
        .expect("keys can be listed")
}

#[tokio::test]
async fn the_api_opens_to_a_key_and_to_nobody_else() {
    let app = TestApp::new(&[]).await;
    let cookie = app.login().await;

    // No key.
    let response = app.send(get("/api/v1/forms")).await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert!(
        header_value(&response, "www-authenticate").starts_with("Bearer"),
        "the header says which scheme is wanted"
    );
    let (status, code, body) = refusal(&app, get("/api/v1/origins")).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(code, "unauthorized");
    assert!(
        body["message"]
            .as_str()
            .unwrap_or_default()
            .contains("Bearer"),
        "{body}"
    );
    assert!(body.get("errors").is_none(), "nothing to add: {body}");

    // Other shapes of the header are no key either.
    for value in ["", "Bearer", "Bearer ", "Basic abc", "Token abc"] {
        let response = app
            .send(request("GET", "/api/v1/forms").header("authorization", value))
            .await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED, "{value:?}");
    }

    // A session is nobody to the API.
    for uri in ["/api/v1/forms", "/api/v1/origins"] {
        let response = app.send(get(uri).cookie(&cookie)).await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED, "{uri}");
    }

    // A wrong key is refused, whichever way it is wrong.
    let mut near = "formr_0000000000000000000000000000000000000000".to_owned();
    near.pop();
    near.push('1');
    for wrong in [
        "formr_0000000000000000000000000000000000000000".to_owned(),
        near,
        "x".repeat(46),
        "hunter2-hunter2".to_owned(),
    ] {
        let (status, code, _) = refusal(&app, api("GET", "/api/v1/forms", &wrong)).await;
        assert_eq!(
            (status, code.as_str()),
            (StatusCode::UNAUTHORIZED, "invalid_key")
        );
    }

    // A key opens the API, and nothing else.
    let key = app.make_key("agent", false).await;
    assert_eq!(
        key.len(),
        auth::API_KEY_PREFIX.len() + 2 * auth::API_KEY_BYTES
    );
    assert!(key.starts_with(auth::API_KEY_PREFIX));
    assert!(
        key[auth::API_KEY_PREFIX.len()..]
            .chars()
            .all(|character| character.is_ascii_hexdigit())
    );
    let response = app.send(api("GET", "/api/v1/forms", &key)).await;
    assert_eq!(response.status(), OK);
    assert_eq!(header_value(&response, "content-type"), "application/json");
    assert_eq!(header_value(&response, "cache-control"), "no-store");
    assert_eq!(json(response).await, json!({"forms": []}));

    let response = app.send(api("GET", "/admin/forms", &key)).await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    assert!(
        header_value(&response, "location").starts_with("/login"),
        "a key is not a session"
    );
    let response = app
        .send(api("POST", "/admin/settings/keys", &key).header("origin", app.origin()))
        .await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    assert!(
        keys_stored(&app).await.len() == 1,
        "no key was made with a key"
    );
}

#[tokio::test]
async fn a_read_only_key_changes_nothing() {
    let app = TestApp::new(&[]).await;
    let full = app.make_key("admin", false).await;
    let reader = app.make_key("reader", true).await;
    let id = create(&app, &full, &contact_form()).await;
    let (content_type, body) = multipart_body(&valid_values());
    let response = app
        .send(post(format!("/api/submit/{id}"), body, &content_type))
        .await;
    assert_eq!(response.status(), OK);
    let submission = repository::list_submissions(&app.state.db, &id, 10, 0)
        .await
        .expect("submissions can be listed")
        .items[0]
        .id
        .clone();

    // It reads everything.
    for uri in [
        "/api/v1/origins",
        "/api/v1/forms",
        &format!("/api/v1/forms/{id}"),
        &format!("/api/v1/forms/{id}/submissions"),
        &format!("/api/v1/submissions/{submission}"),
    ] {
        let response = app.send(api("GET", uri, &reader)).await;
        assert_eq!(response.status(), OK, "{uri}");
    }

    // And changes nothing, whichever way it tries.
    let encoded = "https%3A%2F%2Fa.example";
    let requests = [
        api_json(
            "PUT",
            "/api/v1/origins",
            &reader,
            Some(&json!({"origins": ["https://a.example"]})),
        ),
        api_json(
            "POST",
            "/api/v1/origins",
            &reader,
            Some(&json!({"origin": "https://a.example"})),
        ),
        api_json(
            "PUT",
            format!("/api/v1/origins/{encoded}"),
            &reader,
            Some(&json!({"origin": "https://b.example"})),
        ),
        api("DELETE", format!("/api/v1/origins/{encoded}"), &reader),
        api_json("POST", "/api/v1/forms", &reader, Some(&contact_form())),
        api_json(
            "PUT",
            format!("/api/v1/forms/{id}"),
            &reader,
            Some(&contact_form()),
        ),
        api_json(
            "PATCH",
            format!("/api/v1/forms/{id}"),
            &reader,
            Some(&json!({"name": "Nope"})),
        ),
        api("DELETE", format!("/api/v1/forms/{id}"), &reader),
        api(
            "DELETE",
            format!("/api/v1/submissions/{submission}"),
            &reader,
        ),
    ];
    for request in requests {
        let (status, code, _) = refusal(&app, request).await;
        assert_eq!(
            (status, code.as_str()),
            (StatusCode::FORBIDDEN, "read_only_key")
        );
    }
    let response = app
        .send(api("GET", format!("/api/v1/forms/{id}"), &full))
        .await;
    assert_eq!(
        json(response).await["submission_count"],
        1,
        "nothing was deleted"
    );
    assert_eq!(
        json(app.send(api("GET", "/api/v1/origins", &full)).await).await,
        json!({"app_origin": app.origin(), "origins": []})
    );
}

#[tokio::test]
async fn keys_are_made_with_the_password_and_shown_once() {
    let app = TestApp::new(&[]).await;
    let cookie = app.login().await;
    let make = |name: &str, access: &str, password: &str| {
        post(
            "/admin/settings/keys",
            form_body(&[("name", name), ("access", access), ("password", password)]),
            FORM,
        )
        .session(&app)
    };

    // The password is asked, as for anything that hands a secret out.
    let response = app.send(make("agent", "readonly", "wrong")).await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    let page = text(response).await;
    assert!(
        card_of(&page, "api-keys").contains("Wrong password."),
        "{page}"
    );
    assert!(handed_out_secret(&page).is_none());
    assert!(keys_stored(&app).await.is_empty());
    // What was typed is still there, to try again.
    let card = card_of(&page, "api-keys");
    assert!(
        card.contains(r#"placeholder="Deployment script" value="agent""#),
        "{card}"
    );

    // Nothing to tell the key by, or nothing chosen for it.
    for (name, access, complaint) in [
        ("", "readonly", "Give the key a name"),
        ("agent", "everything", "Choose what the key may do"),
        ("a\u{202E}b", "readonly", "does not show as itself"),
        (&"x".repeat(61), "full", "at most 60 characters"),
    ] {
        let response = app.send(make(name, access, "hunter2-hunter2")).await;
        assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
        let page = text(response).await;
        let card = card_of(&page, "api-keys");
        assert!(card.contains(complaint), "{complaint} is not said: {card}");
        // The choice of access is kept as well.
        assert!(
            card.contains(r#"<option value="full" selected>"#) == (access == "full"),
            "{access}: {card}"
        );
    }
    assert!(keys_stored(&app).await.is_empty());

    // Made: the key is handed out once, and only its hash is kept.
    let response = app
        .send(make("release-bot", "readonly", "hunter2-hunter2"))
        .await;
    assert_eq!(response.status(), OK);
    let page = text(response).await;
    let key = handed_out_secret(&page).expect("the key is handed out");
    assert!(
        page.contains("keep it somewhere safe: whoever has it"),
        "the note reads as one sentence: {page}"
    );
    assert!(
        page.contains("This is the only time the key is shown"),
        "{page}"
    );
    let shown = &key[..auth::API_KEY_SHOWN];
    let card = card_of(&page, "api-keys");
    assert!(
        card.contains("release-bot")
            && card.contains(&format!("{shown}\u{2026}"))
            && card.contains("Read-only"),
        "{card}"
    );
    let stored = keys_stored(&app).await;
    assert_eq!(stored.len(), 1);
    assert_eq!(
        stored[0].id,
        digest(&key),
        "the key's hash, in hex, and nothing else"
    );
    assert!(stored[0].read_only);
    assert_eq!(stored[0].prefix, shown);
    assert!(stored[0].last_seen_at.is_none());

    // A plain visit shows the list, never the key, and says where the API is.
    let page = text(app.send(get("/admin/settings").cookie(&cookie)).await).await;
    assert!(handed_out_secret(&page).is_none());
    assert!(!page.contains(&key), "the key is not on the page twice");
    let card = card_of(&page, "api-keys");
    assert!(card.contains("Never"), "not used yet: {card}");
    assert!(card.contains("/api/v1/docs") && card.contains("/api/v1/openapi.json"));
    assert!(card.contains(&format!("{}/api/v1", app.state.config.base_url())));

    // Used: written down.
    assert_eq!(
        app.send(api("GET", "/api/v1/forms", &key)).await.status(),
        OK
    );
    let page = text(app.send(get("/admin/settings").cookie(&cookie)).await).await;
    assert!(
        !card_of(&page, "api-keys").contains("Never"),
        "the use is recorded"
    );
    assert!(keys_stored(&app).await[0].last_seen_at.is_some());

    // Revoked: refused from the next request on.
    let id = keys_stored(&app).await[0].id.clone();
    let response = app
        .send(post(format!("/admin/settings/keys/{id}/revoke"), "", FORM).session(&app))
        .await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        header_value(&response, "location"),
        "/admin/settings?key-revoked=1"
    );
    let page = text(
        app.send(get("/admin/settings?key-revoked=1").cookie(&cookie))
            .await,
    )
    .await;
    assert!(page.contains("The API key was revoked."), "{page}");
    assert!(
        !card_of(&page, "api-keys").contains("release-bot"),
        "the revoked key is no longer listed"
    );
    let (status, code, _) = refusal(&app, api("GET", "/api/v1/forms", &key)).await;
    assert_eq!(
        (status, code.as_str()),
        (StatusCode::UNAUTHORIZED, "invalid_key")
    );
    assert!(keys_stored(&app).await.is_empty());

    // Revoking is a change on the admin pages: it needs the session and its token.
    let key = app.make_key("again", false).await;
    let id = keys_stored(&app).await[0].id.clone();
    let revoke = format!("/admin/settings/keys/{id}/revoke");
    let response = app
        .send(post(revoke.clone(), "", FORM).header("origin", app.origin()))
        .await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER, "no session");
    let response = app
        .send(
            post(revoke, "", FORM)
                .cookie(&cookie)
                .header("origin", app.origin()),
        )
        .await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN, "no token");
    assert_eq!(
        app.send(api("GET", "/api/v1/forms", &key)).await.status(),
        OK
    );
}

#[tokio::test]
async fn at_most_twenty_keys_are_kept() {
    let app = TestApp::new(&[]).await;
    app.login().await;
    for number in 0..20u32 {
        repository::insert_api_key(
            &app.state.db,
            &ApiKey {
                id: format!("{number:064x}"),
                name: format!("key {number}"),
                prefix: format!("formr_{number:06x}"),
                read_only: false,
                created_at: "2026-12-26T10:00:00Z".to_owned(),
                last_seen_at: None,
            },
        )
        .await
        .expect("key is stored");
    }
    let response = app
        .send(
            post(
                "/admin/settings/keys",
                form_body(&[
                    ("name", "one too many"),
                    ("access", "readonly"),
                    ("password", "hunter2-hunter2"),
                ]),
                FORM,
            )
            .session(&app),
        )
        .await;
    assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
    let page = text(response).await;
    assert!(
        card_of(&page, "api-keys").contains("There are already 20 keys"),
        "{page}"
    );
    assert!(handed_out_secret(&page).is_none());
    assert_eq!(keys_stored(&app).await.len(), 20);
}

#[tokio::test]
async fn origins_are_listed_added_changed_and_deleted() {
    let app = TestApp::new(&[]).await;
    let key = app.make_key("agent", false).await;
    let cookie = app.login().await;
    let list = || api("GET", "/api/v1/origins", &key);
    let shown = |body: &Value| body["origins"].clone();

    // To begin with there is nothing but the app's own origin.
    let body = json(app.send(list()).await).await;
    assert_eq!(body["app_origin"], app.origin());
    assert_eq!(shown(&body), json!([]));

    // Added, with the address of the entry in the answer.
    let response = app
        .send(api_json(
            "POST",
            "/api/v1/origins",
            &key,
            Some(&json!({"origin": "https://www.example.com"})),
        ))
        .await;
    assert_eq!(response.status(), CREATED);
    assert_eq!(
        header_value(&response, "location"),
        "/api/v1/origins/https%3A%2F%2Fwww.example.com"
    );
    assert_eq!(
        json(response).await,
        json!({"app_origin": app.origin(), "origins": ["https://www.example.com"]})
    );

    // The same origin again, give or take the case of its host.
    let (status, code, body) = refusal(
        &app,
        api_json(
            "POST",
            "/api/v1/origins",
            &key,
            Some(&json!({"origin": "https://WWW.example.com"})),
        ),
    )
    .await;
    assert_eq!(
        (status, code.as_str()),
        (StatusCode::CONFLICT, "already_exists")
    );
    assert!(
        body["message"]
            .as_str()
            .unwrap_or_default()
            .contains("already allowed")
    );

    // Something that is not an origin.
    let (status, code, body) = refusal(
        &app,
        api_json(
            "POST",
            "/api/v1/origins",
            &key,
            Some(&json!({"origin": "https://www.example.com/path"})),
        ),
    )
    .await;
    assert_eq!(
        (status, code.as_str()),
        (StatusCode::UNPROCESSABLE_ENTITY, "validation_failed")
    );
    assert!(
        body["errors"][0]
            .as_str()
            .unwrap_or_default()
            .contains("is not an origin"),
        "{body}"
    );

    // One more, so that there is an order to keep.
    let response = app
        .send(api_json(
            "POST",
            "/api/v1/origins",
            &key,
            Some(&json!({"origin": "http://localhost:3000"})),
        ))
        .await;
    assert_eq!(response.status(), CREATED);

    // Changed in its place: the old one is gone, the new one is allowed.
    let entry = "/api/v1/origins/https%3A%2F%2Fwww.example.com";
    let body = json(
        app.send(api_json(
            "PUT",
            entry,
            &key,
            Some(&json!({"origin": "https://third.example"})),
        ))
        .await,
    )
    .await;
    assert_eq!(
        shown(&body),
        json!(["https://third.example", "http://localhost:3000"])
    );

    // Changed to one that is already there.
    let (status, code, _) = refusal(
        &app,
        api_json(
            "PUT",
            entry.replace("www.example.com", "third.example"),
            &key,
            Some(&json!({"origin": "http://localhost:3000"})),
        ),
    )
    .await;
    assert_eq!(
        (status, code.as_str()),
        (StatusCode::CONFLICT, "already_exists")
    );

    // Changed or deleted, and not there.
    for method in ["PUT", "DELETE"] {
        let (status, code, _) = refusal(
            &app,
            api_json(
                method,
                "/api/v1/origins/https%3A%2F%2Fnowhere.example",
                &key,
                Some(&json!({"origin": "https://x.example"})),
            ),
        )
        .await;
        assert_eq!(
            (status, code.as_str()),
            (StatusCode::NOT_FOUND, "not_found"),
            "{method}"
        );
    }

    // Deleted, written plainly in the path as well as encoded.
    let plain = "/api/v1/origins/http://localhost:3000";
    let body = json(app.send(api("DELETE", plain, &key)).await).await;
    assert_eq!(shown(&body), json!(["https://third.example"]));
    let body = json(
        app.send(api(
            "DELETE",
            entry.replace("www.example.com", "third.example"),
            &key,
        ))
        .await,
    )
    .await;
    assert_eq!(shown(&body), json!([]));

    // The whole list at once, without doubles; a wrong one is named and
    // nothing is saved.
    let body = json(app.send(api_json(
        "PUT",
        "/api/v1/origins",
        &key,
        Some(&json!({"origins": ["https://a.example", "https://a.example/", "https://b.example"]})),
    ))
    .await)
    .await;
    assert_eq!(
        shown(&body),
        json!(["https://a.example", "https://b.example"])
    );
    let (status, _, body) = refusal(
        &app,
        api_json(
            "PUT",
            "/api/v1/origins",
            &key,
            Some(&json!({"origins": ["https://c.example", "nope"]})),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(body["errors"].as_array().map(Vec::len), Some(1), "{body}");
    let body = json(app.send(list()).await).await;
    assert_eq!(
        shown(&body),
        json!(["https://a.example", "https://b.example"])
    );

    // The settings page and the API show the same list, whichever changed it.
    let page = text(app.send(get("/admin/settings").cookie(&cookie)).await).await;
    assert!(
        page.contains("https://a.example\nhttps://b.example"),
        "{page}"
    );
    app.send(
        post(
            "/admin/settings",
            form_body(&[("allowed_origins", "https://typed.example")]),
            FORM,
        )
        .session(&app),
    )
    .await;
    let body = json(app.send(list()).await).await;
    assert_eq!(shown(&body), json!(["https://typed.example"]));
}

#[tokio::test]
async fn forms_are_made_read_changed_and_deleted() {
    let app = TestApp::new(&[("APP_URL", "https://forms.example.com")]).await;
    let key = app.make_key("agent", false).await;
    let origin = app.origin();

    // Made, with the address of its page and the code that embeds it.
    let id = create(&app, &key, &contact_form()).await;
    let body = json(
        app.send(api("GET", format!("/api/v1/forms/{id}"), &key))
            .await,
    )
    .await;
    assert_eq!(body["name"], "Contact");
    assert_eq!(body["success_message"], "Thanks!");
    assert_eq!(
        body["fields"][0],
        json!({
            "name": "name", "label": "Name", "type": "text", "required": true,
            "placeholder": null, "options": [], "multiple": false, "pattern": null, "max_length": null
        })
    );
    assert_eq!(
        body["fields"][2],
        json!({
            "name": "colour", "label": "Colour", "type": "select", "required": false,
            "placeholder": null, "options": ["Red", "Blue"], "multiple": false, "pattern": null, "max_length": null
        })
    );
    assert_eq!(body["uploads_enabled"], false);
    assert_eq!(body["submission_count"], 0);
    assert_eq!(body["notify_emails"], json!([]));
    assert_eq!(body["url"], format!("{origin}/f/{id}"));
    let embed = body["embed_code"].as_str().unwrap_or_default();
    assert!(
        embed.contains(&format!("data-formr=\"{id}\"")) && embed.contains("<script"),
        "{embed}"
    );
    assert_eq!(body["created_at"], body["updated_at"]);
    assert!(
        body["created_at"]
            .as_str()
            .unwrap_or_default()
            .ends_with('Z')
    );
    // The editor shows it like any other form, embed code included.
    let cookie = app.login().await;
    let page = text(
        app.send(get(format!("/admin/forms/{id}")).cookie(&cookie))
            .await,
    )
    .await;
    assert!(
        page.contains("Contact") && page.contains("data-formr=") && page.contains(&id),
        "{page}"
    );

    // Listed, and read on its own; an unknown id is not found.
    let body = json(app.send(api("GET", "/api/v1/forms", &key)).await).await;
    assert_eq!(body["forms"].as_array().map(Vec::len), Some(1));
    assert_eq!(body["forms"][0]["id"], id);
    let (status, code, _) = refusal(&app, api("GET", "/api/v1/forms/nothing-here", &key)).await;
    assert_eq!(
        (status, code.as_str()),
        (StatusCode::NOT_FOUND, "not_found")
    );

    // A field with neither a name nor a label is refused on its own: the
    // editor would drop such a row without a word.
    let mut blank = contact_form();
    blank["fields"]
        .as_array_mut()
        .expect("fields are a list")
        .insert(0, json!({"name": "", "label": "", "type": "text"}));
    let (status, code, body) =
        refusal(&app, api_json("POST", "/api/v1/forms", &key, Some(&blank))).await;
    assert_eq!(
        (status, code.as_str()),
        (StatusCode::UNPROCESSABLE_ENTITY, "validation_failed")
    );
    assert_eq!(body["message"], "The form could not be saved.");
    assert_eq!(
        body["errors"],
        json!(["Field 1: a field needs a name and a label."])
    );

    // What the editor would refuse, it refuses, all at once.
    let mut broken = contact_form();
    broken["name"] = json!("");
    broken["fields"] = json!([
        {"name": "email", "label": "Email", "type": "select", "options": []},
        {"name": "email", "label": "Again", "type": "text"},
        {"name": "bad-name", "label": "Bad", "type": "text"},
        {"name": "cv", "label": "CV", "type": "file"}
    ]);
    let (status, code, body) =
        refusal(&app, api_json("POST", "/api/v1/forms", &key, Some(&broken))).await;
    assert_eq!(
        (status, code.as_str()),
        (StatusCode::UNPROCESSABLE_ENTITY, "validation_failed")
    );
    assert_eq!(body["message"], "The form could not be saved.");
    let errors: Vec<&str> = body["errors"]
        .as_array()
        .map(|errors| errors.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();
    for expected in [
        "Give the form a name.",
        "Field 1 (Email): a dropdown needs at least one option.",
        "Field 2 (Again): the name \"email\" is already used by another field.",
        "Field 3 (Bad): the name must start with a letter",
        "Field 4 (CV): file uploads need S3 storage",
    ] {
        assert!(
            errors.iter().any(|error| error.contains(expected)),
            "{expected} is missing: {errors:?}"
        );
    }
    assert_eq!(errors.len(), 5, "everything wrong, once each: {errors:?}");
    let body = json(app.send(api("GET", "/api/v1/forms", &key)).await).await;
    assert_eq!(
        body["forms"].as_array().map(Vec::len),
        Some(1),
        "nothing was made: {body}"
    );

    // A body that cannot be read: malformed, of the wrong sort, or with a key
    // the document does not show.
    let (status, code, body) = refusal(
        &app,
        post("/api/v1/forms", "{\"name\": ", "application/json").bearer(&key),
    )
    .await;
    assert_eq!(
        (status, code.as_str()),
        (StatusCode::BAD_REQUEST, "bad_request")
    );
    assert!(
        !body["errors"][0].as_str().unwrap_or_default().is_empty(),
        "{body}"
    );

    let (status, code, body) = refusal(
        &app,
        post("/api/v1/forms", "name=Contact", "text/plain").bearer(&key),
    )
    .await;
    assert_eq!(
        (status, code.as_str()),
        (StatusCode::BAD_REQUEST, "bad_request")
    );
    assert!(
        body["errors"][0]
            .as_str()
            .unwrap_or_default()
            .contains("application/json"),
        "it says how to send the body: {body}"
    );

    for (sent, named) in [
        (
            json!({"name": "Contact", "titel": "x"}),
            "unknown field `titel`",
        ),
        (
            json!({"name": "Contact", "fields": [{"name": "a", "label": "A", "type": "datte"}]}),
            "unknown variant `datte`",
        ),
        (
            json!({"name": "Contact", "fields": [{"name": "a", "label": "A"}]}),
            "missing field `type`",
        ),
        (json!({"fields": []}), "missing field `name`"),
    ] {
        let (status, code, body) =
            refusal(&app, api_json("POST", "/api/v1/forms", &key, Some(&sent))).await;
        assert_eq!(
            (status, code.as_str()),
            (StatusCode::BAD_REQUEST, "bad_request"),
            "{sent}"
        );
        assert!(
            body["errors"][0]
                .as_str()
                .unwrap_or_default()
                .contains(named),
            "{named} is not named: {body}"
        );
    }

    // One answer arrives while the first definition stands.
    let parts = [
        field("name", "Jane Doe"),
        field("email", "jane@example.com"),
        field("colour", "Red"),
    ];
    assert_eq!(submit(&app, &id, &parts).await.status(), OK);

    // Replaced whole: a field left out is gone.
    let mut replacement = contact_form();
    replacement["name"] = json!("Newsletter");
    replacement["fields"] =
        json!([{"name": "email", "label": "Your email", "type": "email", "required": true}]);
    replacement["success_message"] = json!("Signed up.");
    replacement["notify_emails"] = json!(["jane@example.com"]);
    let body = json(
        app.send(api_json(
            "PUT",
            format!("/api/v1/forms/{id}"),
            &key,
            Some(&replacement),
        ))
        .await,
    )
    .await;
    assert_eq!(body["name"], "Newsletter");
    assert_eq!(body["fields"].as_array().map(Vec::len), Some(1));
    assert_eq!(body["fields"][0]["label"], "Your email");
    assert_eq!(body["success_message"], "Signed up.");
    assert_eq!(body["notify_emails"], json!(["jane@example.com"]));
    assert_eq!(body["url"], format!("{origin}/f/{id}"), "the address stays");
    let stored = repository::get_form(&app.state.db, &id)
        .await
        .unwrap()
        .expect("the form is there");
    assert_eq!(stored.name, "Newsletter");
    assert_eq!(stored.fields.len(), 1);
    // What was received stays, under the names it was given, and still reads
    // by label: the labels follow the answers, not the fields of today.
    let body = json(
        app.send(api("GET", format!("/api/v1/forms/{id}/submissions"), &key))
            .await,
    )
    .await;
    assert_eq!(
        body["submissions"][0]["answers"],
        json!({"name": "Jane Doe", "email": "jane@example.com", "colour": "Red"})
    );
    assert_eq!(
        body["submissions"][0]["field_labels"],
        json!({
            "name": "name (removed field)",
            "email": "Your email",
            "colour": "colour (removed field)"
        })
    );
    let (status, code, _) = refusal(
        &app,
        api_json(
            "PUT",
            "/api/v1/forms/nothing-here",
            &key,
            Some(&replacement),
        ),
    )
    .await;
    assert_eq!(
        (status, code.as_str()),
        (StatusCode::NOT_FOUND, "not_found")
    );

    // Renamed, or given a new message or new recipients, without touching a field.
    let body = json(
        app.send(api_json(
            "PATCH",
            format!("/api/v1/forms/{id}"),
            &key,
            Some(&json!({"name": "Sign me up"})),
        ))
        .await,
    )
    .await;
    assert_eq!(body["name"], "Sign me up");
    assert_eq!(body["fields"][0]["label"], "Your email");
    assert_eq!(body["success_message"], "Signed up.");
    let body = json(
        app.send(api_json(
            "PATCH",
            format!("/api/v1/forms/{id}"),
            &key,
            Some(&json!({"notify_emails": [], "success_message": ""})),
        ))
        .await,
    )
    .await;
    assert_eq!(body["notify_emails"], json!([]));
    // An empty message leaves the default one, as the editor does.
    assert_eq!(
        body["success_message"],
        formr::models::DEFAULT_SUCCESS_MESSAGE
    );
    assert_eq!(body["name"], "Sign me up");
    let body = json(
        app.send(api_json(
            "PATCH",
            format!("/api/v1/forms/{id}"),
            &key,
            Some(&json!({})),
        ))
        .await,
    )
    .await;
    assert_eq!(body["name"], "Sign me up");
    for (sent, expected) in [
        (
            json!({"fields": []}),
            (StatusCode::BAD_REQUEST, "bad_request"),
        ),
        (
            json!({"notify_emails": ["nope"]}),
            (StatusCode::UNPROCESSABLE_ENTITY, "validation_failed"),
        ),
    ] {
        let (status, code, _) = refusal(
            &app,
            api_json("PATCH", format!("/api/v1/forms/{id}"), &key, Some(&sent)),
        )
        .await;
        assert_eq!((status, code.as_str()), expected, "{sent}");
    }

    // Deleted for good: by the API, by its own page, and from the editor's list.
    let response = app
        .send(api("DELETE", format!("/api/v1/forms/{id}"), &key))
        .await;
    assert_eq!(response.status(), NO_CONTENT);
    assert!(text(response).await.is_empty());
    let (status, code, _) = refusal(&app, api("GET", format!("/api/v1/forms/{id}"), &key)).await;
    assert_eq!(
        (status, code.as_str()),
        (StatusCode::NOT_FOUND, "not_found")
    );
    let (status, _, _) = refusal(&app, api("DELETE", format!("/api/v1/forms/{id}"), &key)).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert!(
        repository::get_form(&app.state.db, &id)
            .await
            .unwrap()
            .is_none()
    );
    let response = app.send(get(format!("/f/{id}"))).await;
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn submissions_are_listed_paged_read_and_deleted() {
    let app = TestApp::new(&[("APP_URL", "https://forms.example.com")]).await;
    let key = app.make_key("agent", false).await;
    let id = create(&app, &key, &contact_form()).await;
    for (name, colour, consent) in [
        ("Jane", "Red", "on"),
        ("Joe", "Blue", ""),
        ("Jill", "Red", "on"),
    ] {
        let mut parts = vec![
            field("name", name),
            field("email", "j@example.com"),
            field("colour", colour),
        ];
        if !consent.is_empty() {
            parts.push(field("consent", consent));
        }
        assert_eq!(submit(&app, &id, &parts).await.status(), OK);
    }
    let uri = format!("/api/v1/forms/{id}/submissions");
    let page = |query: &str| api("GET", format!("{uri}{query}"), &key);

    // The whole of one submission, as the visitor sent it.
    let body = json(app.send(page("")).await).await;
    assert_eq!(
        (
            body["total"].clone(),
            body["limit"].clone(),
            body["offset"].clone()
        ),
        (json!(3), json!(25), json!(0))
    );
    let rows = body["submissions"].as_array().cloned().unwrap_or_default();
    assert_eq!(rows.len(), 3);
    assert_eq!(rows[0]["answers"]["name"], "Jill", "newest first");
    assert_eq!(rows[2]["answers"]["name"], "Jane");
    let newest = &rows[0];
    assert_eq!(newest["form_id"], id);
    assert_eq!(
        newest["answers"],
        json!({"name": "Jill", "email": "j@example.com", "colour": "Red", "consent": "on"})
    );
    assert_eq!(
        newest["field_labels"],
        json!({"name": "Name", "email": "Email", "colour": "Colour", "consent": "Consent"})
    );
    assert_eq!(
        rows[1]["answers"],
        json!({"name": "Joe", "email": "j@example.com", "colour": "Blue"})
    );
    assert_eq!(newest["files"], json!([]));
    assert_eq!(newest["sender_ip"], "127.0.0.1");
    assert_eq!(newest["email_status"], "skipped: not configured");
    assert_eq!(newest["telegram_status"], "skipped: not configured");
    assert!(
        newest["received_at"]
            .as_str()
            .unwrap_or_default()
            .ends_with('Z')
    );
    assert_eq!(
        newest["url"],
        format!(
            "{}/admin/submissions/{}",
            app.state.config.base_url(),
            newest["id"].as_str().unwrap_or_default()
        )
    );
    let body = json(
        app.send(api("GET", format!("/api/v1/forms/{id}"), &key))
            .await,
    )
    .await;
    assert_eq!(body["submission_count"], 3);

    // Paged.
    let body = json(app.send(page("?limit=2")).await).await;
    assert_eq!(
        (
            body["total"].clone(),
            body["limit"].clone(),
            body["offset"].clone()
        ),
        (json!(3), json!(2), json!(0))
    );
    let names: Vec<&str> = body["submissions"]
        .as_array()
        .map(|rows| {
            rows.iter()
                .map(|row| row["answers"]["name"].as_str().unwrap_or_default())
                .collect()
        })
        .unwrap_or_default();
    assert_eq!(names, ["Jill", "Joe"]);
    let body = json(app.send(page("?limit=2&offset=2")).await).await;
    assert_eq!(body["offset"], 2);
    assert_eq!(body["submissions"][0]["answers"]["name"], "Jane");
    let body = json(app.send(page("?limit=1&offset=5")).await).await;
    assert_eq!(body["submissions"], json!([]));
    assert_eq!(body["total"], 3, "over all pages");
    for query in [
        "limit=0",
        "limit=101",
        "limit=abc",
        "offset=-1",
        "offset=x",
        "since=yesterday",
    ] {
        let (status, code, _) = refusal(&app, page(&format!("?{query}"))).await;
        assert_eq!(
            (status, code.as_str()),
            (StatusCode::BAD_REQUEST, "bad_request"),
            "{query}"
        );
    }

    // Within a span of time, in any offset.
    let dawn = "2000-01-01T00%3A00%3A00Z";
    let dusk = "2999-01-01T00%3A00%3A00Z";
    for (query, total) in [
        (format!("?since={dawn}"), 3),
        (format!("?until={dusk}"), 3),
        (format!("?since={dusk}"), 0),
        (format!("?until={dawn}"), 0),
        ("?since=2999-01-01T02%3A00%3A00%2B02%3A00".to_owned(), 0),
    ] {
        let body = json(app.send(page(&query)).await).await;
        assert_eq!(body["total"], total, "{query}");
    }

    // Read on its own; whatever is unknown is not found.
    let newest_id = newest["id"].as_str().unwrap_or_default().to_owned();
    let body = json(
        app.send(api("GET", format!("/api/v1/submissions/{newest_id}"), &key))
            .await,
    )
    .await;
    assert_eq!(body, *newest, "the same object as in the list");
    for uri in [
        "/api/v1/submissions/nothing-here".to_owned(),
        "/api/v1/forms/nothing-here/submissions".to_owned(),
    ] {
        let (status, code, _) = refusal(&app, api("GET", &uri, &key)).await;
        assert_eq!(
            (status, code.as_str()),
            (StatusCode::NOT_FOUND, "not_found"),
            "{uri}"
        );
    }

    // Deleted, and gone from the admin pages too.
    let joe = rows[1]["id"].as_str().unwrap_or_default().to_owned();
    let response = app
        .send(api("DELETE", format!("/api/v1/submissions/{joe}"), &key))
        .await;
    assert_eq!(response.status(), NO_CONTENT);
    assert!(text(response).await.is_empty());
    let body = json(app.send(page("")).await).await;
    assert_eq!(body["total"], 2);
    let (status, code, _) = refusal(
        &app,
        api("DELETE", format!("/api/v1/submissions/{joe}"), &key),
    )
    .await;
    assert_eq!(
        (status, code.as_str()),
        (StatusCode::NOT_FOUND, "not_found")
    );
    assert_eq!(
        repository::list_submissions(&app.state.db, &id, 10, 0)
            .await
            .unwrap()
            .items
            .len(),
        2
    );
}

#[tokio::test]
async fn deleting_a_form_or_a_submission_takes_its_files_along() {
    let mut app = TestApp::new(&[]).await;
    let store = app.with_memory_storage();
    let key = app.make_key("agent", false).await;

    // A file field can be made now that uploads are possible.
    let mut form = contact_form();
    form["fields"]
        .as_array_mut()
        .expect("fields are a list")
        .push(json!({"name": "cv", "label": "CV", "type": "file"}));
    let id = create(&app, &key, &form).await;
    let body = json(
        app.send(api("GET", format!("/api/v1/forms/{id}"), &key))
            .await,
    )
    .await;
    assert_eq!(body["uploads_enabled"], true);
    let pdf = b"%PDF-1.4 not really";
    let mut parts = valid_values();
    parts.push(file("cv", "cv.pdf", "application/pdf", pdf));
    assert_eq!(submit(&app, &id, &parts).await.status(), OK);

    // Listed with a link that downloads it.
    let body = json(
        app.send(api("GET", format!("/api/v1/forms/{id}/submissions"), &key))
            .await,
    )
    .await;
    let submission = &body["submissions"][0];
    assert_eq!(
        submission["files"][0],
        json!({
            "field": "cv", "name": "cv.pdf", "size_bytes": pdf.len(),
            "content_type": "application/pdf", "url": submission["files"][0]["url"]
        })
    );
    let url = submission["files"][0]["url"].as_str().unwrap_or_default();
    assert!(url.starts_with("https://memory.invalid/forms/"), "{url}");
    assert_eq!(store.keys().len(), 1);

    // Deleting the submission deletes the file.
    let submission_id = submission["id"].as_str().unwrap_or_default().to_owned();
    let response = app
        .send(api(
            "DELETE",
            format!("/api/v1/submissions/{submission_id}"),
            &key,
        ))
        .await;
    assert_eq!(response.status(), NO_CONTENT);
    assert!(store.keys().is_empty());

    // Deleting the form takes its submissions and their files with it.
    for _ in 0..2 {
        assert_eq!(submit(&app, &id, &parts).await.status(), OK);
    }
    assert_eq!(store.keys().len(), 2);
    let response = app
        .send(api("DELETE", format!("/api/v1/forms/{id}"), &key))
        .await;
    assert_eq!(response.status(), NO_CONTENT);
    assert!(store.keys().is_empty());
    assert!(
        repository::list_submissions(&app.state.db, &id, 10, 0)
            .await
            .unwrap()
            .items
            .is_empty()
    );
    assert!(
        repository::get_form(&app.state.db, &id)
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn refusals_come_in_one_shape() {
    // So many requests a minute per key, and no more.
    let app = TestApp::new(&[("API_RATE_LIMIT_PER_MINUTE", "3")]).await;
    let key = app.make_key("agent", false).await;
    for _ in 0..3 {
        assert_eq!(
            app.send(api("GET", "/api/v1/forms", &key)).await.status(),
            OK
        );
    }
    let response = app.send(api("GET", "/api/v1/forms", &key)).await;
    assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
    let wait = header_value(&response, "retry-after");
    assert!(
        wait.parse::<u64>().is_ok_and(|seconds| seconds >= 1),
        "Retry-After says how long: {wait:?}"
    );
    assert_eq!(header_value(&response, "content-type"), "application/json");
    let body = json(response).await;
    assert_eq!(body["error"], "rate_limited");
    assert!(
        body["errors"][0]
            .as_str()
            .unwrap_or_default()
            .starts_with("Try again in"),
        "{body}"
    );

    // Wrong keys are counted per address, and never towards the lockout of
    // the login.
    let app = TestApp::new(&[]).await;
    let wrong = api("GET", "/api/v1/forms", "formr_wrong");
    for _ in 0..30 {
        let (status, code, _) = refusal(&app, wrong.clone()).await;
        assert_eq!(
            (status, code.as_str()),
            (StatusCode::UNAUTHORIZED, "invalid_key")
        );
    }
    let response = app.send(wrong).await;
    assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(json(response).await["error"], "rate_limited");
    app.login().await;

    // A body too large to read.
    let app = TestApp::new(&[]).await;
    let key = app.make_key("agent", false).await;
    let huge = format!("{{\"name\": \"{}\"}}", "a".repeat(2 * 1024 * 1024 + 16));
    let response = app
        .send(post("/api/v1/forms", huge, "application/json").bearer(&key))
        .await;
    assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(json(response).await["error"], "too_large");

    // A real path, with a method it does not take: named, with the ones it does.
    let response = app.send(api("POST", "/api/v1/forms/anything", &key)).await;
    assert_eq!(response.status(), StatusCode::METHOD_NOT_ALLOWED);
    let allow = header_value(&response, "allow");
    assert!(
        allow.contains("GET") && allow.contains("DELETE") && allow.contains("PATCH"),
        "{allow}"
    );
    let body = json(response).await;
    assert_eq!(body["error"], "method_not_allowed");
    assert!(
        body["message"]
            .as_str()
            .unwrap_or_default()
            .contains(&allow),
        "{body}"
    );
    // What paths there are, is told only to a key.
    let response = app
        .send(post("/api/v1/forms/anything", "{}", "application/json"))
        .await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

    // A path that is not there at all.
    let (status, code, _) = refusal(&app, api("GET", "/api/v1/nothing", &key)).await;
    assert_eq!(
        (status, code.as_str()),
        (StatusCode::NOT_FOUND, "not_found")
    );
    let (status, code, _) = refusal(&app, get("/api/v1/nothing")).await;
    assert_eq!(
        (status, code.as_str()),
        (StatusCode::UNAUTHORIZED, "unauthorized")
    );
}

#[tokio::test]
async fn the_documents_need_no_key() {
    let app = TestApp::new(&[("APP_URL", "https://forms.example.com")]).await;

    // The document, as a program reads it.
    let response = app.send(get("/api/v1/openapi.json")).await;
    assert_eq!(response.status(), OK);
    assert!(header_value(&response, "content-type").starts_with("application/json"));
    assert_eq!(header_value(&response, "cache-control"), "no-cache");
    assert!(header_value(&response, "x-robots-tag").contains("noindex"));
    let document = json(response).await;
    assert!(
        document["openapi"]
            .as_str()
            .unwrap_or_default()
            .starts_with("3.1"),
        "{}",
        document["openapi"]
    );
    assert_eq!(document["info"]["title"], "FormR API");
    assert_eq!(
        document["servers"][0]["url"],
        "https://forms.example.com/api/v1"
    );
    let scheme = &document["components"]["securitySchemes"]["api_key"];
    assert_eq!(
        (scheme["type"].clone(), scheme["scheme"].clone()),
        (json!("http"), json!("bearer"))
    );
    let intro = document["info"]["description"].as_str().unwrap_or_default();
    assert!(
        intro.contains("120 requests a minute") && intro.contains("Authorization: Bearer"),
        "{intro}"
    );

    // Every route the API has is in it, under its method and its own name,
    // and asks for the key.
    for (method, path, name) in OPERATIONS {
        let operation = &document["paths"][path][method];
        assert!(
            operation.is_object(),
            "{method} {path} is not in the document"
        );
        assert_eq!(operation["operationId"], name, "{method} {path}");
        assert!(
            operation["security"][0]["api_key"].is_array(),
            "{method} {path} asks for the key"
        );
        for status in ["400", "401", "403", "429", "500"] {
            let response = &operation["responses"][status];
            let shape = &response["content"]["application/json"]["schema"]["$ref"];
            assert!(
                response["description"].is_string() && shape == "#/components/schemas/ErrorBody",
                "{method} {path}: the error {status} is documented in the one shape: {response}"
            );
        }
    }
    let operations: Vec<String> = document["paths"]
        .as_object()
        .into_iter()
        .flat_map(|paths| paths.values())
        .filter_map(Value::as_object)
        .flat_map(|item| item.values())
        .filter(|operation| operation.get("operationId").is_some())
        .filter_map(|operation| operation["operationId"].as_str())
        .map(str::to_owned)
        .collect();
    let mut unique = operations.clone();
    unique.sort();
    unique.dedup();
    assert_eq!(operations.len(), OPERATIONS.len());
    assert_eq!(unique.len(), operations.len(), "no name is given twice");

    // A client joins the server and the path, as Swagger UI does: the result
    // is a route, not the base written twice.
    let key = app.make_key("agent", false).await;
    let call = format!(
        "{}/forms",
        document["servers"][0]["url"].as_str().unwrap_or_default()
    );
    let response = app.send(api("GET", call, &key)).await;
    assert_eq!(
        response.status(),
        OK,
        "the server and a path join into a route"
    );
    assert_eq!(json(response).await, json!({"forms": []}));

    // The page, under a policy that admits only the app.
    let response = app.send(get("/api/v1/docs")).await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    assert_eq!(header_value(&response, "location"), "/api/v1/docs/");
    let response = app.send(get("/api/v1/docs/")).await;
    assert_eq!(response.status(), OK);
    let csp = header_value(&response, "content-security-policy");
    for directive in [
        "default-src 'self';",
        "script-src 'self';",
        "style-src 'self' 'unsafe-inline';",
        "connect-src 'self';",
        "frame-ancestors 'none';",
    ] {
        assert!(csp.contains(directive), "{directive} is missing: {csp}");
    }
    assert!(
        !csp.contains("unsafe-eval") && !csp.contains("sha256-"),
        "{csp}"
    );
    assert_eq!(header_value(&response, "cache-control"), "no-store");
    assert!(header_value(&response, "x-robots-tag").contains("noindex"));
    let page = text(response).await;
    // No script with a body of its own: each one is a file under the app.
    for tag in page.split("<script").skip(1) {
        let attributes = tag.split('>').next().unwrap_or_default();
        assert!(
            attributes.contains("src=\"./"),
            "a script of the page's own: {tag}"
        );
    }

    // Its files, with the online validator switched off.
    for file in [
        "swagger-ui.css",
        "swagger-ui-bundle.js",
        "swagger-ui-standalone-preset.js",
        "swagger-initializer.js",
    ] {
        let response = app.send(get(format!("/api/v1/docs/{file}"))).await;
        assert_eq!(response.status(), OK, "{file}");
        assert_eq!(header_value(&response, "cache-control"), "no-cache");
        assert!(header_value(&response, "x-robots-tag").contains("noindex"));
    }
    let initializer = text(app.send(get("/api/v1/docs/swagger-initializer.js")).await).await;
    assert!(
        initializer.contains("/api/v1/openapi.json"),
        "{initializer}"
    );
    assert!(
        initializer.contains("\"validatorUrl\": \"none\""),
        "{initializer}"
    );
    assert_eq!(
        app.send(get("/api/v1/docs/nothing.js")).await.status(),
        StatusCode::NOT_FOUND
    );

    // The hardening headers cover the documents too.
    for uri in ["/api/v1/docs/", "/api/v1/openapi.json"] {
        let response = app.send(get(uri)).await;
        assert_eq!(
            header_value(&response, "x-content-type-options"),
            "nosniff",
            "{uri}"
        );
        assert_eq!(header_value(&response, "x-frame-options"), "DENY", "{uri}");
    }
}

#[tokio::test]
async fn services_reports_status_without_exposing_configuration() {
    let mut app = TestApp::new(&[]).await;
    let readonly = app.make_key("reader", true).await;

    // With nothing configured, all three services report false and nothing else.
    let response = app.send(api("GET", "/api/v1/services", &readonly)).await;
    assert_eq!(response.status(), OK);
    let body = json(response).await;
    assert_eq!(
        body,
        json!({"uploads": false, "email": false, "telegram": false})
    );

    // Enabling storage and email flips only those flags; no addresses or keys appear.
    let _store = app.with_memory_storage();
    app.state.notifier.email = Some(std::sync::Arc::new(
        formr::notify::test_support::RecordingChannel::new(),
    ));
    app.rebuild();

    let response = app.send(api("GET", "/api/v1/services", &readonly)).await;
    assert_eq!(response.status(), OK);
    let body = json(response).await;
    assert_eq!(
        body,
        json!({"uploads": true, "email": true, "telegram": false})
    );
    assert_eq!(
        body.as_object().expect("json object").len(),
        3,
        "only the three boolean flags are exposed: {body}"
    );

    // Write methods on /services are refused.
    let full = app.make_key("writer", false).await;
    let (status, code, _) = refusal(&app, api("POST", "/api/v1/services", &full)).await;
    assert_eq!(
        (status, code.as_str()),
        (StatusCode::METHOD_NOT_ALLOWED, "method_not_allowed")
    );
}
