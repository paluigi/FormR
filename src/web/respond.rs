//! Response helpers and middleware shared by the HTML handlers.

use std::convert::Infallible;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;

use axum::body::Body;
use axum::extract::{FromRequestParts, Request, State};
use axum::http::request::Parts;
use axum::http::{HeaderName, HeaderValue, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Redirect, Response};
use url::Url;

use crate::AppState;
use crate::auth;
use crate::client_ip::{self, TrustedProxies};
use crate::config::AppConfig;
use crate::web::views::Flash;

/// Policy for pages that only load the app's own scripts and styles. Nothing
/// is allowed inline: no script, and no style either, so that no page of the
/// app can be made to carry either.
const ADMIN_CSP: &str = "default-src 'self'; script-src 'self'; style-src 'self'; \
     img-src 'self' data:; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; \
     form-action 'self'";

/// Fallback if the inline-script policy cannot be expressed as a header.
const DENY_ALL_CSP: &str = "default-src 'none'";

/// Header that htmx sends the CSRF token in on every request it makes.
pub const CSRF_HEADER: HeaderName = HeaderName::from_static("x-csrf-token");

/// Hidden field that carries the CSRF token in a plain form post.
pub const CSRF_FIELD: &str = "_csrf";

// Headers the `http` crate has no constant for.
const CROSS_ORIGIN_OPENER_POLICY: HeaderName =
    HeaderName::from_static("cross-origin-opener-policy");
const CROSS_ORIGIN_RESOURCE_POLICY: HeaderName =
    HeaderName::from_static("cross-origin-resource-policy");
const PERMISSIONS_POLICY: HeaderName = HeaderName::from_static("permissions-policy");
const X_ROBOTS_TAG: HeaderName = HeaderName::from_static("x-robots-tag");

/// Most bytes read from a request body while looking for that field, which is
/// the most any admin form may weigh in the first place.
const MAX_CSRF_BODY_BYTES: usize = 1024 * 1024;

/// The session's CSRF token, as [`require_admin`] hands it to the page.
#[derive(Debug, Clone)]
pub struct Csrf(pub String);

impl<S: Send + Sync> FromRequestParts<S> for Csrf {
    type Rejection = Infallible;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        // Without a token, which only happens outside the admin area, every
        // form rendered with it is refused on submission: it fails closed.
        Ok(parts
            .extensions
            .get::<Csrf>()
            .cloned()
            .unwrap_or(Csrf(String::new())))
    }
}

/// A rendered askama template, served as an HTML page with the admin policy.
pub struct Html<T>(pub T);

impl<T: askama::Template> IntoResponse for Html<T> {
    fn into_response(self) -> Response {
        match render(&self.0) {
            Ok(body) => html_page(body, &HeaderValue::from_static(ADMIN_CSP)),
            Err(error) => {
                tracing::error!(%error, "template rendering failed");
                (
                    axum::http::StatusCode::INTERNAL_SERVER_ERROR,
                    [(header::CONTENT_TYPE, "text/plain; charset=utf-8")],
                    "Something went wrong on the server; the details are in the logs.",
                )
                    .into_response()
            }
        }
    }
}

/// Renders a template to bytes.
pub fn render<T: askama::Template>(template: &T) -> Result<Vec<u8>, askama::Error> {
    let mut body = Vec::with_capacity(T::SIZE_HINT);
    askama::Template::write_into(template, &mut body)?;
    Ok(body)
}

/// Wraps rendered HTML with the headers every page carries.
pub fn html_page(body: Vec<u8>, csp: &HeaderValue) -> Response {
    let mut response = Response::new(axum::body::Body::from(body));
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/html; charset=utf-8"),
    );
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(header::CONTENT_SECURITY_POLICY, csp.clone());
    response
}

/// Content-Security-Policy that admits exactly one inline script, identified
/// by its SHA-256 digest, and nothing else. The page cannot be framed, and
/// carries no inline style: the honeypot is hidden with an attribute.
pub fn csp_with_inline_script(script: &str) -> HeaderValue {
    use sha2::{Digest, Sha256};

    let csp = format!(
        "default-src 'self'; script-src 'sha256-{}'; style-src 'self'; \
         object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'",
        crate::util::base64(Sha256::digest(script.as_bytes()).as_slice())
    );
    HeaderValue::from_str(&csp).unwrap_or_else(|_| HeaderValue::from_static(DENY_ALL_CSP))
}

/// Adds hardening headers that are safe for every response, the ones a panic
/// or an unknown path produces included. This is the outermost layer.
pub async fn security_headers(
    State(state): State<AppState>,
    request: Request,
    next: Next,
) -> Response {
    let mut response = next.run(request).await;
    let headers = response.headers_mut();
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    // `same-origin`, not `no-referrer`: under `no-referrer` browsers send
    // `Origin: null` with every same-origin form post, which the
    // `require_same_origin` check rightly refuses. Other sites still learn
    // nothing about the page a visitor came from.
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("same-origin"),
    );
    // The app's pages open no windows and are fetched by nobody else's tags;
    // neither keeps the other site's window, nor lets one read a response.
    headers.insert(
        CROSS_ORIGIN_OPENER_POLICY,
        HeaderValue::from_static("same-origin"),
    );
    // The embed talks to the submit endpoint with a CORS request, which this
    // does not concern; it only bars other origins from embedding the app's
    // own resources in tags.
    headers.insert(
        CROSS_ORIGIN_RESOURCE_POLICY,
        HeaderValue::from_static("same-origin"),
    );
    headers.insert(
        PERMISSIONS_POLICY,
        HeaderValue::from_static("camera=(), microphone=(), geolocation=(), payment=(), usb=()"),
    );
    // A year of HTTPS, once the app is served over it. Without
    // `includeSubDomains`, which would reach every sibling of the host.
    if state.config.secure_cookies() {
        headers.insert(
            header::STRICT_TRANSPORT_SECURITY,
            HeaderValue::from_static("max-age=31536000"),
        );
    }
    response
}

/// Cuts a request off after the time it is registered with, and answers with
/// a plain sentence.
///
/// A slow or stuck request cannot hold a connection and its memory for ever.
/// Files it was in the middle of storing or removing go again on their own:
/// see [`crate::storage::StagedFiles`].
pub async fn time_limit(State(limit): State<Duration>, request: Request, next: Next) -> Response {
    let method = request.method().clone();
    let path = request.uri().path().to_owned();
    match tokio::time::timeout(limit, next.run(request)).await {
        Ok(response) => response,
        Err(_) => {
            tracing::warn!(%method, %path, secs = limit.as_secs(), "a request took too long and was cut off");
            (
                StatusCode::REQUEST_TIMEOUT,
                [(
                    header::CONTENT_TYPE,
                    HeaderValue::from_static("text/plain; charset=utf-8"),
                )],
                "The request took too long and was set aside. Please try again.",
            )
                .into_response()
        }
    }
}

/// Redirects unauthenticated visitors of `/admin/*` to the login page, keeps
/// out sessions that still owe a second factor, and refuses state-changing
/// requests that do not prove their session twice.
///
/// htmx requests get a 401 with an `HX-Redirect` header instead, so an expired
/// session leads to a full page navigation rather than the login form being
/// swapped into some fragment.
///
/// A session alone is not enough to post: the request also has to carry the
/// CSRF token of that session, in a header for htmx or in a hidden field for a
/// plain form. Another page that could make the visitor's browser post here
/// cannot read the token, whatever it knows about their cookies.
pub async fn require_admin(
    State(state): State<AppState>,
    request: Request,
    next: Next,
) -> Response {
    let htmx = is_htmx(request.headers());
    let Some(token) = auth::session_token(request.headers()) else {
        return unauthenticated(htmx);
    };
    let Some(session) = state.current_session(&token).await else {
        return unauthenticated(htmx);
    };
    // With two-factor authentication on, the password only gets a session as
    // far as the page that asks for the code.
    match state.needs_second_factor(&session).await {
        Ok(false) => {}
        Ok(true) => return second_factor_required(htmx),
        Err(error) => {
            // Whether a code is owed cannot be told, so nothing is let through.
            tracing::error!(%error, "cannot tell whether a session owes a second factor");
            return (StatusCode::INTERNAL_SERVER_ERROR, SERVICE_ERROR).into_response();
        }
    }

    let mut request = request;
    if !request.method().is_safe() && !proves_session(&state, &token, &mut request).await {
        tracing::warn!(method = %request.method(), "refused a request without a valid CSRF token");
        return csrf_refusal();
    }
    let extensions = request.extensions_mut();
    extensions.insert(Csrf(state.sessions.csrf_token(&token)));
    extensions.insert(CurrentSession(session.id));

    let mut response = next.run(request).await;
    let headers = response.headers_mut();
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers.insert(X_ROBOTS_TAG, HeaderValue::from_static("noindex, nofollow"));
    response
}

/// What a request that the server cannot answer says. It is the sentence a
/// panicking handler leaves behind, too.
const SERVICE_ERROR: &str = "Something went wrong on the server; the details are in the logs.";

/// Where a request without a live session is sent: to the login page, by a
/// navigation for htmx and by a redirect for everything else.
fn unauthenticated(htmx: bool) -> Response {
    if htmx {
        redirect_for_htmx("/login", StatusCode::UNAUTHORIZED)
    } else {
        Redirect::to("/login").into_response()
    }
}

/// Where a session that still owes its second factor is sent: to the page
/// that asks for it, the same two ways.
fn second_factor_required(htmx: bool) -> Response {
    if htmx {
        redirect_for_htmx("/login/code", StatusCode::UNAUTHORIZED)
    } else {
        Redirect::to("/login/code").into_response()
    }
}

/// The row id of the session that made the request, as [`require_admin`]
/// worked it out.
#[derive(Debug, Clone)]
pub struct CurrentSession(pub String);

impl<S: Send + Sync> FromRequestParts<S> for CurrentSession {
    type Rejection = Infallible;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        Ok(parts
            .extensions
            .get::<CurrentSession>()
            .cloned()
            .unwrap_or(CurrentSession(String::new())))
    }
}

/// A page of the sign-in, kept out of search engines and of framed pages alike.
pub fn login_response(view: impl askama::Template, status: StatusCode) -> Response {
    let mut response = (status, Html(view)).into_response();
    response
        .headers_mut()
        .insert(X_ROBOTS_TAG, HeaderValue::from_static("noindex, nofollow"));
    response
}

/// Whether the request carries the CSRF token that belongs to `session`.
///
/// htmx sends it in a header. A plain form post has it in a hidden field, so
/// the body is read, inspected and put back for the handler.
async fn proves_session(state: &AppState, session: &str, request: &mut Request) -> bool {
    if let Some(given) = request
        .headers()
        .get(CSRF_HEADER)
        .and_then(|value| value.to_str().ok())
    {
        return state.sessions.csrf_matches(session, given);
    }

    let body = std::mem::replace(request.body_mut(), Body::empty());
    let Ok(bytes) = axum::body::to_bytes(body, MAX_CSRF_BODY_BYTES).await else {
        return false;
    };
    let given = serde_urlencoded::from_bytes::<Vec<(String, String)>>(&bytes)
        .ok()
        .and_then(|pairs| {
            pairs
                .into_iter()
                .find(|(name, _)| name == CSRF_FIELD)
                .map(|(_, value)| value)
        });
    *request.body_mut() = Body::from(bytes);
    given.is_some_and(|given| state.sessions.csrf_matches(session, &given))
}

/// Answer to a request that could not prove its session: a plain sentence, so
/// that neither a form post nor htmx mistakes it for a page to show.
pub fn csrf_refusal() -> Response {
    (
        axum::http::StatusCode::FORBIDDEN,
        [(header::CONTENT_TYPE, "text/plain; charset=utf-8")],
        "Request refused: the security token is missing or no longer valid. \
         Reload the page and try again.",
    )
        .into_response()
}

/// Refuses state-changing browser requests that did not originate on this site.
///
/// The session cookie is `SameSite=Lax`, which already stops other sites from
/// sending it; this check is defence in depth. Requests without an `Origin`
/// header do not come from a browser page and are let through.
pub async fn require_same_origin(
    State(state): State<AppState>,
    request: Request,
    next: Next,
) -> Response {
    if request.method().is_safe() {
        return next.run(request).await;
    }
    let Some(origin) = request
        .headers()
        .get(header::ORIGIN)
        .and_then(|value| value.to_str().ok())
    else {
        return next.run(request).await;
    };
    if is_app_origin(origin, request.headers(), peer_of(&request), &state.config) {
        next.run(request).await
    } else {
        tracing::warn!(%origin, "refused a cross-origin request");
        (
            axum::http::StatusCode::FORBIDDEN,
            "Cross-origin request refused.",
        )
            .into_response()
    }
}

/// Address the request arrived from, as far as the server can tell.
pub fn peer_of(request: &Request) -> Option<SocketAddr> {
    request
        .extensions()
        .get::<axum::extract::ConnectInfo<SocketAddr>>()
        .map(|info| info.0)
}

/// Whether the request was issued by htmx rather than by a full page load.
pub fn is_htmx(headers: &axum::http::HeaderMap) -> bool {
    headers
        .get("hx-request")
        .is_some_and(|value| value == "true")
}

/// A redirect that both htmx and a plain form submission follow.
///
/// htmx honours `HX-Redirect` for any status; everything else gets a 303.
pub fn redirect(target: &str, htmx: bool) -> Response {
    if htmx {
        redirect_for_htmx(target, axum::http::StatusCode::NO_CONTENT)
    } else {
        see_other(target)
    }
}

/// `303 See Other`, which makes a browser follow up with a GET.
///
/// A 307 would re-send the POST body to the target, so it does not fit the
/// post/redirect/get flow the admin pages use.
pub fn see_other(target: &str) -> Response {
    let location = HeaderValue::from_str(target).unwrap_or_else(|_| HeaderValue::from_static("/"));
    (
        axum::http::StatusCode::SEE_OTHER,
        [(header::LOCATION, location)],
    )
        .into_response()
}

fn redirect_for_htmx(target: &str, status: axum::http::StatusCode) -> Response {
    let location = HeaderValue::from_str(target).unwrap_or_else(|_| HeaderValue::from_static("/"));
    (
        status,
        [(axum::http::HeaderName::from_static("hx-redirect"), location)],
    )
        .into_response()
}

/// Whether `origin` designates this app itself: the configured `APP_URL`, or
/// whatever host the request was served on, which also covers LAN access.
///
/// A forwarded host is only read when the connection comes from a trusted
/// proxy; a client that reaches the app directly chooses its own `Host`.
pub fn is_app_origin(
    origin: &str,
    headers: &axum::http::HeaderMap,
    peer: Option<SocketAddr>,
    config: &AppConfig,
) -> bool {
    let Ok(parsed) = Url::parse(origin) else {
        return false;
    };
    if !matches!(parsed.scheme(), "http" | "https") {
        return false;
    }
    if parsed.origin() == config.app_url.origin() {
        return true;
    }
    let Some(host_header) = request_host(headers, peer, &config.trusted_proxies) else {
        return false;
    };
    let expected_scheme = forwarded_proto(headers, peer, &config.trusted_proxies).or_else(|| {
        let (host, _) = split_host(host_header);
        config
            .app_url
            .host_str()
            .filter(|app_host| app_host.eq_ignore_ascii_case(host))
            .map(|_| config.app_url.scheme())
    });
    if let Some(scheme) = expected_scheme
        && !parsed.scheme().eq_ignore_ascii_case(scheme)
    {
        return false;
    }
    same_host_and_port(&parsed, host_header)
}

/// Compares two origins the way browsers do: scheme, host and effective port.
pub fn same_origin(a: &str, b: &str) -> bool {
    match (Url::parse(a), Url::parse(b)) {
        (Ok(a), Ok(b)) => a.origin() == b.origin(),
        _ => a
            .trim_end_matches('/')
            .eq_ignore_ascii_case(b.trim_end_matches('/')),
    }
}

/// Best client IP for a request, as far as the app can tell.
pub fn request_ip(
    headers: &axum::http::HeaderMap,
    peer: Option<SocketAddr>,
    trusted: &TrustedProxies,
) -> IpAddr {
    client_ip::client_ip(headers, peer, trusted).unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED))
}

/// The host the request was served on: the proxy's word, when the connection
/// comes from one, and the client's own `Host` otherwise.
fn request_host<'a>(
    headers: &'a axum::http::HeaderMap,
    peer: Option<SocketAddr>,
    trusted: &TrustedProxies,
) -> Option<&'a str> {
    let forwarded = peer
        .filter(|peer| trusted.contains(peer.ip()))
        .and_then(|_| headers.get("x-forwarded-host"));
    let header = forwarded.or_else(|| headers.get(header::HOST))?;
    let first = header.to_str().ok()?.split(',').next()?;
    Some(first.trim())
}

/// The scheme the proxy received the request over, when a trusted proxy says so.
fn forwarded_proto<'a>(
    headers: &'a axum::http::HeaderMap,
    peer: Option<SocketAddr>,
    trusted: &TrustedProxies,
) -> Option<&'a str> {
    let value = peer
        .filter(|peer| trusted.contains(peer.ip()))
        .and_then(|_| headers.get("x-forwarded-proto"))?
        .to_str()
        .ok()?
        .split(',')
        .next()?
        .trim();
    matches!(value.to_ascii_lowercase().as_str(), "http" | "https").then_some(value)
}

fn same_host_and_port(origin: &Url, host_header: &str) -> bool {
    let Some(origin_host) = origin.host_str() else {
        return false;
    };
    let (host, port) = split_host(host_header);
    if !origin_host.eq_ignore_ascii_case(host) {
        return false;
    }
    match port {
        Some(port) => origin.port_or_known_default() == Some(port),
        // A Host header without a port designates the scheme's default port,
        // which `Url::parse` normalises to `origin.port() == None`.
        None => origin.port().is_none(),
    }
}

/// Splits a `Host` header into host and optional port, IPv6 literals included.
fn split_host(host_header: &str) -> (&str, Option<u16>) {
    if let Some(bracketed) = host_header.strip_prefix('[') {
        let (host, tail) = bracketed.split_once(']').unwrap_or((bracketed, ""));
        let port = tail.strip_prefix(':').and_then(|port| port.parse().ok());
        return (host, port);
    }
    match host_header.rsplit_once(':') {
        Some((host, port)) => (host, port.parse().ok()),
        None => (host_header, None),
    }
}

/// Flash message carried through the URL after a redirect.
#[derive(Debug, Clone, Default)]
pub struct Notice(pub Option<Flash>);

impl<S: Send + Sync> axum::extract::FromRequestParts<S> for Notice {
    type Rejection = Infallible;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        let query = parts.uri.query().unwrap_or_default();
        let flash = if has_flag(query, "saved") {
            Some(Flash::success("Saved."))
        } else if has_flag(query, "deleted") {
            Some(Flash::success("Deleted."))
        } else if has_flag(query, "revoked") {
            Some(Flash::success("The session was ended."))
        } else if has_flag(query, "signed-out") {
            Some(Flash::success("Every other session was ended."))
        } else if has_flag(query, "twofactor-off") {
            Some(Flash::success("Two-factor authentication is off."))
        } else if has_flag(query, "key-revoked") {
            Some(Flash::success(
                "The API key was revoked. Requests signed with it are refused from now on.",
            ))
        } else {
            None
        };
        Ok(Notice(flash))
    }
}

fn has_flag(query: &str, flag: &str) -> bool {
    query
        .split('&')
        .filter_map(|pair| pair.split_once('='))
        .any(|(key, value)| key == flag && value == "1")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config(app_url: &str) -> AppConfig {
        AppConfig::from_lookup(|key| match key {
            "APP_URL" => Some(app_url.to_owned()),
            "ADMIN_USERNAME" => Some("luigi".into()),
            "ADMIN_PASSWORD" => Some("hunter2-hunter2".into()),
            "SESSION_SECRET" => Some("0123456789abcdef0123456789abcdef".into()),
            _ => None,
        })
        .expect("config parses")
    }

    fn host(value: &str) -> axum::http::HeaderMap {
        let mut headers = axum::http::HeaderMap::new();
        headers.insert(header::HOST, value.parse().expect("valid host header"));
        headers
    }

    #[test]
    fn same_origin_normalises_case_slashes_and_default_ports() {
        assert!(same_origin(
            "https://forms.example.com",
            "https://forms.example.com/"
        ));
        assert!(same_origin(
            "HTTPS://EXAMPLE.COM:443",
            "https://example.com"
        ));
        assert!(same_origin(
            "http://localhost:8080",
            "http://localhost:8080/"
        ));
        assert!(!same_origin("http://example.com", "https://example.com"));
        assert!(!same_origin(
            "https://example.com",
            "https://example.com:8443"
        ));
        assert!(!same_origin(
            "https://example.com.evil.com",
            "https://example.com"
        ));
        assert!(same_origin("null", "null"));
        assert!(!same_origin("null", "https://example.com"));
    }

    /// A reverse proxy on a private network, whose forwarded headers count.
    fn proxy() -> Option<SocketAddr> {
        Some("10.0.0.1:5000".parse().expect("valid socket address"))
    }

    #[test]
    fn app_origin_covers_configured_url_and_request_host() {
        let config = config("https://forms.example.com");

        assert!(is_app_origin(
            "https://forms.example.com",
            &host("forms.example.com"),
            proxy(),
            &config
        ));
        assert!(
            is_app_origin(
                "https://forms.example.com",
                &host("10.0.0.5:8080"),
                proxy(),
                &config
            ),
            "APP_URL wins regardless of Host"
        );

        let lan = host("192.168.1.5:8080");
        assert!(
            is_app_origin("http://192.168.1.5:8080", &lan, proxy(), &config),
            "LAN access to the standalone page"
        );
        assert!(
            !is_app_origin("http://192.168.1.6:8080", &lan, proxy(), &config),
            "different address"
        );
        assert!(!is_app_origin(
            "https://evil.example.com",
            &host("forms.example.com"),
            proxy(),
            &config
        ));
        assert!(!is_app_origin(
            "not a url",
            &host("forms.example.com"),
            proxy(),
            &config
        ));
        // A portless Host header must not match an arbitrary port or downgrade
        // the configured HTTPS origin to plain HTTP.
        assert!(
            !is_app_origin(
                "http://forms.example.com",
                &host("forms.example.com"),
                proxy(),
                &config
            ),
            "scheme downgrade is refused"
        );
        assert!(
            !is_app_origin(
                "https://forms.example.com:8443",
                &host("forms.example.com"),
                proxy(),
                &config
            ),
            "non-default port does not match a portless Host"
        );
        assert!(
            is_app_origin(
                "https://forms.example.com:443",
                &host("forms.example.com"),
                proxy(),
                &config
            ),
            "explicit default port matches"
        );
        let mut https_headers = host("lan.example.com");
        https_headers.insert(
            axum::http::HeaderName::from_static("x-forwarded-proto"),
            "https".parse().expect("valid header value"),
        );
        assert!(is_app_origin(
            "https://lan.example.com",
            &https_headers,
            proxy(),
            &config
        ));
        assert!(!is_app_origin(
            "http://lan.example.com",
            &https_headers,
            proxy(),
            &config
        ));
    }

    #[test]
    fn a_forwarded_host_is_only_read_from_a_trusted_proxy() {
        let config = config("https://forms.example.com");
        let mut headers = host("internal.name:8080");
        headers.insert(
            axum::http::HeaderName::from_static("x-forwarded-host"),
            "192.168.1.5:8080".parse().expect("valid header value"),
        );

        // Through a proxy, the proxy says which host the visitor asked for.
        assert!(is_app_origin(
            "http://192.168.1.5:8080",
            &headers,
            proxy(),
            &config
        ));

        // Direct, the client's own `Host` is what counts, whatever it claims
        // was forwarded.
        let direct = Some("203.0.113.5:5000".parse().expect("valid socket address"));
        assert!(!is_app_origin(
            "http://192.168.1.5:8080",
            &headers,
            direct,
            &config
        ));
        assert!(is_app_origin(
            "http://internal.name:8080",
            &headers,
            direct,
            &config
        ));
    }

    #[test]
    fn split_host_handles_ipv6_and_missing_ports() {
        assert_eq!(split_host("example.com"), ("example.com", None));
        assert_eq!(split_host("example.com:8080"), ("example.com", Some(8080)));
        assert_eq!(split_host("[::1]:8080"), ("::1", Some(8080)));
        assert_eq!(split_host("[2001:db8::1]"), ("2001:db8::1", None));
    }

    /// A router with one slow and one quick route, cut off after `limit`.
    fn timed_router(limit: Duration) -> axum::Router {
        async fn slow() -> Response {
            tokio::time::sleep(Duration::from_millis(400)).await;
            "finally".into_response()
        }
        async fn quick() -> Response {
            "at once".into_response()
        }
        axum::Router::new()
            .route("/slow", axum::routing::get(slow))
            .route("/quick", axum::routing::get(quick))
            .layer(axum::middleware::from_fn_with_state(limit, time_limit))
    }

    fn header_value(response: &Response, name: &str) -> String {
        response
            .headers()
            .get(name)
            .and_then(|value| value.to_str().ok())
            .unwrap_or_default()
            .to_owned()
    }

    async fn fetch(router: &axum::Router, path: &str) -> Response {
        tower::ServiceExt::oneshot(
            router.clone(),
            Request::builder()
                .uri(path)
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("response")
    }

    #[tokio::test]
    async fn a_request_is_cut_off_when_it_takes_too_long() {
        let router = timed_router(Duration::from_millis(20));

        let response = fetch(&router, "/quick").await;
        assert_eq!(response.status(), StatusCode::OK);
        let body = axum::body::to_bytes(response.into_body(), 1024)
            .await
            .expect("body");
        assert_eq!(body, "at once");

        let response = fetch(&router, "/slow").await;
        assert_eq!(response.status(), StatusCode::REQUEST_TIMEOUT);
        assert_eq!(
            header_value(&response, header::CONTENT_TYPE.as_str()),
            "text/plain; charset=utf-8"
        );
        let body = axum::body::to_bytes(response.into_body(), 1024)
            .await
            .expect("body");
        assert_eq!(
            body,
            "The request took too long and was set aside. Please try again."
        );
    }

    #[test]
    fn inline_script_policy_is_valid_and_names_the_digest() {
        let csp = csp_with_inline_script("alert(1)");
        assert!(
            csp.to_str()
                .unwrap_or_default()
                .contains("script-src 'sha256-")
        );
        assert!(
            csp.to_str()
                .unwrap_or_default()
                .contains("form-action 'self'")
        );
    }
}
