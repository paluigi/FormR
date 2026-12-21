//! Shared harness for the integration tests: the real application on a
//! temporary SQLite database, driven one request at a time.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, header};
use axum::response::Response;
use formr::storage::ObjectStore;
use formr::storage::memory::MemoryStore;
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
            "ADMIN_PASSWORD" => Some(setting(values, key, "hunter2")),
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
    pub async fn login(&self) -> String {
        let response = self
            .send(post("/login", "username=luigi&password=hunter2", FORM))
            .await;
        assert_eq!(response.status(), axum::http::StatusCode::SEE_OTHER);
        cookie_of(&response).expect("session cookie")
    }

    /// Creates a form through the editor and returns its id.
    pub async fn create_form(&self, cookie: &str, body: &str) -> String {
        let response = self
            .send(post("/admin/forms", body, FORM).cookie(cookie))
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

    pub fn header(mut self, name: &'static str, value: impl Into<String>) -> Self {
        self.headers.push((name, value.into()));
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
