//! Shared harness for the integration tests: the real application on a
//! temporary SQLite database, driven one request at a time. Each test binary
//! is compiled with all of it and uses a part of it.
#![allow(dead_code)]

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};

use axum::body::Body;
use axum::http::{Request, header};
use axum::response::Response;
use formr::storage::ObjectStore;
use formr::storage::memory::MemoryStore;
use formr::web::respond::CSRF_FIELD;
use formr::{AppState, config::AppConfig};
use http_body_util::BodyExt;
use tower::ServiceExt;

/// Address every test request appears to come from.
const PEER: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 40000);

/// Boundary used by the hand-built multipart bodies.
const BOUNDARY: &str = "formr4testboundary";

/// Content type of an ordinary HTML form post.
pub const FORM: &str = "application/x-www-form-urlencoded";

/// The application under test, wired to a temporary database and no
/// integrations unless a test adds them.
pub struct TestApp {
    pub state: AppState,
    router: axum::Router,
    /// Cookie and CSRF token of the last [`TestApp::login`].
    session: Mutex<Option<(String, String)>>,
    /// Keeps the database directory alive for as long as the app exists.
    _dir: tempfile::TempDir,
}

impl TestApp {
    /// `values` are extra configuration variables. Credentials and a session
    /// secret are supplied automatically and may be overridden by name.
    pub async fn new(values: &[(&str, &str)]) -> Self {
        let dir = tempfile::tempdir().expect("temporary directory");
        let database_url = format!("sqlite://{}?mode=rwc", dir.path().join("test.db").display());
        let config = AppConfig::from_lookup(|key| match key {
            "DATABASE_URL" => Some(database_url.clone()),
            "ADMIN_USERNAME" => Some(setting(values, key, "luigi")),
            "ADMIN_PASSWORD" => Some(setting(values, key, "hunter2-hunter2")),
            "SESSION_SECRET" => Some(setting(values, key, "0123456789abcdef0123456789abcdef")),
            _ => values
                .iter()
                .find(|(name, _)| *name == key)
                .map(|(_, value)| (*value).to_owned()),
        })
        .expect("configuration parses");

        let state = AppState::init(config).await.expect("application starts");
        let router = formr::router(state.clone());
        Self {
            state,
            router,
            session: Mutex::new(None),
            _dir: dir,
        }
    }

    /// Re-creates the router so that it picks up changes made to `state`.
    pub fn rebuild(&mut self) {
        self.router = formr::router(self.state.clone());
    }

    /// Stores uploads in memory and hands the store back for inspection.
    pub fn with_memory_storage(&mut self) -> Arc<MemoryStore> {
        let store = Arc::new(MemoryStore::new());
        self.state
            .set_storage(Some(store.clone() as Arc<dyn ObjectStore>));
        self.rebuild();
        store
    }

    /// Sends a request through the full middleware stack.
    pub async fn send(&self, request: TestRequest) -> Response {
        let make_service = self
            .router
            .clone()
            .into_make_service_with_connect_info::<SocketAddr>();
        let service = make_service
            .oneshot(PEER)
            .await
            .expect("connection service");
        service.oneshot(request.build()).await.expect("response")
    }

    /// Signs in with the default credentials and returns the cookie to reuse.
    ///
    /// The session's CSRF token is kept as well, so that [`TestRequest::session`]
    /// can send the way an admin page does.
    pub async fn login(&self) -> String {
        let response = self
            .send(post(
                "/login",
                "username=luigi&password=hunter2-hunter2",
                FORM,
            ))
            .await;
        assert_eq!(response.status(), axum::http::StatusCode::SEE_OTHER);
        let cookie = cookie_of(&response).expect("session cookie");
        let csrf = self.csrf(&cookie).await;
        *self.session() = Some((cookie.clone(), csrf));
        cookie
    }

    /// The CSRF token that the admin pages hand to `cookie`.
    pub async fn csrf(&self, cookie: &str) -> String {
        let page = text(self.send(get("/admin/forms").cookie(cookie)).await).await;
        csrf_token_of(&page).expect("the admin page carries a CSRF token")
    }

    /// The origin this app is served from. A browser sends it with every
    /// state-changing request it makes from the app's own pages.
    pub fn origin(&self) -> String {
        self.state.config.app_url.origin().ascii_serialization()
    }

    fn session(&self) -> std::sync::MutexGuard<'_, Option<(String, String)>> {
        self.session
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Makes an API key on the Settings page, as the admin does, and hands
    /// it back. The admin is signed in first.
    pub async fn make_key(&self, name: &str, read_only: bool) -> String {
        self.login().await;
        let access = if read_only { "readonly" } else { "full" };
        let response = self
            .send(
                post(
                    "/admin/settings/keys",
                    form_body(&[
                        ("name", name),
                        ("access", access),
                        ("password", "hunter2-hunter2"),
                    ]),
                    FORM,
                )
                .session(self),
            )
            .await;
        let status = response.status();
        let page = text(response).await;
        assert_eq!(status, axum::http::StatusCode::OK, "{page}");
        handed_out_secret(&page).expect("the page hands the key out, the once")
    }

    /// Creates a form through the editor and returns its id.
    pub async fn create_form(&self, _cookie: &str, body: &str) -> String {
        let response = self
            .send(post("/admin/forms", body, FORM).session(self))
            .await;
        assert_eq!(
            response.status(),
            axum::http::StatusCode::SEE_OTHER,
            "form is created: {}",
            text(response).await
        );
        let location = response
            .headers()
            .get(header::LOCATION)
            .and_then(|value| value.to_str().ok())
            .unwrap_or_default()
            .to_owned();
        location
            .trim_start_matches("/admin/forms/")
            .split('?')
            .next()
            .unwrap_or_default()
            .to_owned()
    }
}

/// A request under construction; see [`get`] and [`post`].
#[derive(Clone)]
pub struct TestRequest {
    method: &'static str,
    uri: String,
    cookie: Option<String>,
    body: Option<(Vec<u8>, String)>,
    headers: Vec<(&'static str, String)>,
}

pub fn get(uri: impl Into<String>) -> TestRequest {
    TestRequest {
        method: "GET",
        uri: uri.into(),
        cookie: None,
        body: None,
        headers: Vec::new(),
    }
}

pub fn post(uri: impl Into<String>, body: impl Into<Vec<u8>>, content_type: &str) -> TestRequest {
    TestRequest {
        method: "POST",
        uri: uri.into(),
        cookie: None,
        body: Some((body.into(), content_type.to_owned())),
        headers: Vec::new(),
    }
}

pub fn options(uri: impl Into<String>) -> TestRequest {
    TestRequest {
        method: "OPTIONS",
        uri: uri.into(),
        cookie: None,
        body: None,
        headers: Vec::new(),
    }
}

/// A request the way a program sends one to the API: with its key.
pub fn api(method: &'static str, uri: impl Into<String>, key: &str) -> TestRequest {
    request(method, uri).bearer(key)
}

/// A JSON request with an API key; without a body when `body` is `None`.
pub fn api_json(
    method: &'static str,
    uri: impl Into<String>,
    key: &str,
    body: Option<&serde_json::Value>,
) -> TestRequest {
    TestRequest {
        body: body.map(|value| {
            (
                serde_json::to_vec(value).expect("JSON that can be written"),
                "application/json".to_owned(),
            )
        }),
        ..api(method, uri, key)
    }
}

/// A request with any method, the way htmx sends one: without a body for
/// safe methods, with an empty form body otherwise.
pub fn request(method: &'static str, uri: impl Into<String>) -> TestRequest {
    TestRequest {
        method,
        uri: uri.into(),
        cookie: None,
        body: (!matches!(method, "GET" | "HEAD" | "OPTIONS"))
            .then(|| (Vec::new(), FORM.to_owned())),
        headers: Vec::new(),
    }
}

impl TestRequest {
    pub fn cookie(mut self, value: &str) -> Self {
        self.cookie = Some(value.to_owned());
        self
    }

    /// Sends the request the way an admin page does: with the session's
    /// cookie, its CSRF token in the header htmx uses, and the app's origin.
    pub fn session(self, app: &TestApp) -> Self {
        let (cookie, csrf) = app
            .session()
            .clone()
            .expect("log in before making a request with a session");
        self.cookie(&cookie)
            .header("x-csrf-token", csrf)
            .header("origin", app.origin())
    }

    pub fn header(mut self, name: &'static str, value: impl Into<String>) -> Self {
        self.headers.push((name, value.into()));
        self
    }

    /// With an API key in the header a program sends it in.
    pub fn bearer(mut self, key: &str) -> Self {
        self.headers
            .push(("authorization", format!("Bearer {key}")));
        self
    }

    fn build(self) -> Request<Body> {
        let mut builder = Request::builder().method(self.method).uri(self.uri);
        if let Some(cookie) = &self.cookie {
            builder = builder.header(header::COOKIE, cookie);
        }
        for (name, value) in &self.headers {
            builder = builder.header(*name, value);
        }
        match self.body {
            Some((body, content_type)) => builder
                .header(header::CONTENT_TYPE, content_type)
                .body(Body::from(body)),
            None => builder.body(Body::empty()),
        }
        .expect("valid request")
    }
}

/// Response body as text.
pub async fn text(response: Response) -> String {
    String::from_utf8_lossy(&bytes(response).await).into_owned()
}

/// Response body as raw bytes.
pub async fn bytes(response: Response) -> Vec<u8> {
    response
        .into_body()
        .collect()
        .await
        .expect("body can be read")
        .to_bytes()
        .to_vec()
}

/// A JSON body, failing with the text when it is not one.
pub async fn json(response: Response) -> serde_json::Value {
    let body = text(response).await;
    serde_json::from_str(&body).unwrap_or_else(|error| panic!("not JSON ({error}): {body}"))
}

/// Value of a response header, or an empty string when absent.
pub fn header_value(response: &Response, name: &str) -> String {
    response
        .headers()
        .get(name)
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default()
        .to_owned()
}

/// The `name=value` pair of the session cookie set by `response`.
pub fn cookie_of(response: &Response) -> Option<String> {
    let set_cookie = response.headers().get(header::SET_COOKIE)?;
    Some(
        set_cookie
            .to_str()
            .ok()?
            .split(';')
            .next()?
            .trim()
            .to_owned(),
    )
}

/// A secret a page hands out in its copy field, such as a new API key.
pub fn handed_out_secret(page: &str) -> Option<String> {
    page.split_once(r#"id="new-secret" value=""#)
        .map(|(_, rest)| rest.split('"').next().unwrap_or_default().to_owned())
        .filter(|secret| !secret.is_empty())
}

/// The CSRF token in the hidden field that every admin form carries.
pub fn csrf_token_of(page: &str) -> Option<String> {
    let marker = format!(r#"name="{CSRF_FIELD}" value=""#);
    let after = page.split_once(&marker)?.1;
    after
        .split('"')
        .next()
        .filter(|token| !token.is_empty())
        .map(str::to_owned)
}

/// Encodes ordered form pairs the way a browser posts them.
pub fn form_body(pairs: &[(&str, &str)]) -> String {
    pairs
        .iter()
        .map(|(name, value)| format!("{}={}", urlencode(name), urlencode(value)))
        .collect::<Vec<_>>()
        .join("&")
}

fn urlencode(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for byte in value.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(byte as char)
            }
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
}

/// One part of a multipart body.
pub struct Part {
    name: &'static str,
    value: Vec<u8>,
    filename: Option<&'static str>,
    content_type: Option<&'static str>,
}

pub fn field(name: &'static str, value: &str) -> Part {
    Part {
        name,
        value: value.as_bytes().to_vec(),
        filename: None,
        content_type: None,
    }
}

pub fn file(
    name: &'static str,
    filename: &'static str,
    content_type: &'static str,
    bytes: &[u8],
) -> Part {
    Part {
        name,
        value: bytes.to_vec(),
        filename: Some(filename),
        content_type: Some(content_type),
    }
}

/// Builds a `multipart/form-data` body; returns the content type and bytes.
pub fn multipart_body(parts: &[Part]) -> (String, Vec<u8>) {
    let mut body = Vec::new();
    for part in parts {
        body.extend_from_slice(format!("--{BOUNDARY}\r\n").as_bytes());
        let mut disposition = format!("Content-Disposition: form-data; name=\"{}\"", part.name);
        if let Some(filename) = part.filename {
            disposition.push_str(&format!("; filename=\"{filename}\""));
        }
        body.extend_from_slice(disposition.as_bytes());
        body.extend_from_slice(b"\r\n");
        if let Some(content_type) = part.content_type {
            body.extend_from_slice(format!("Content-Type: {content_type}\r\n").as_bytes());
        }
        body.extend_from_slice(b"\r\n");
        body.extend_from_slice(&part.value);
        body.extend_from_slice(b"\r\n");
    }
    body.extend_from_slice(format!("--{BOUNDARY}--\r\n").as_bytes());
    (format!("multipart/form-data; boundary={BOUNDARY}"), body)
}

/// A valid four-field contact form: name, email, dropdown, checkbox.
pub fn contact_rows() -> Vec<(&'static str, &'static str)> {
    vec![
        ("name", "Contact"),
        ("success_message", "Thanks!"),
        ("f_label", "Name"),
        ("f_name", "name"),
        ("f_type", "text"),
        ("f_required", "on"),
        ("f_label", "Email"),
        ("f_name", "email"),
        ("f_type", "email"),
        ("f_required", "on"),
        ("f_label", "Colour"),
        ("f_name", "colour"),
        ("f_type", "select"),
        ("f_options", "Red\nBlue"),
        ("f_label", "Consent"),
        ("f_name", "consent"),
        ("f_type", "checkbox"),
    ]
}

/// [`contact_rows`] plus a required file upload.
pub fn contact_rows_with_file() -> Vec<(&'static str, &'static str)> {
    let mut rows = contact_rows();
    rows.extend([
        ("f_label", "CV"),
        ("f_name", "cv"),
        ("f_type", "file"),
        ("f_required", "on"),
    ]);
    rows
}

/// Values that satisfy the text fields of [`contact_rows`].
pub fn valid_values() -> Vec<Part> {
    vec![
        field("name", "Jane Doe"),
        field("email", "jane@example.com"),
        field("colour", "Blue"),
        field("consent", "on"),
    ]
}

fn setting(values: &[(&str, &str)], key: &str, default: &str) -> String {
    values
        .iter()
        .find(|(name, _)| *name == key)
        .map_or(default, |(_, value)| *value)
        .to_owned()
}
