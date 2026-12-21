//! Response helpers and middleware shared by the HTML handlers.

use std::convert::Infallible;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use axum::extract::{Request, State};
use axum::http::request::Parts;
use axum::http::{HeaderValue, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Redirect, Response};
use url::Url;

use crate::AppState;
use crate::auth;
use crate::client_ip;
use crate::config::AppConfig;
use crate::web::views::Flash;

/// Policy for pages that only load the app's own scripts. Inline style
/// attributes are still allowed; inline scripts are not.
const ADMIN_CSP: &str = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; \
     img-src 'self' data:; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; \
     form-action 'self'";

/// Fallback if the inline-script policy cannot be expressed as a header.
const DENY_ALL_CSP: &str = "default-src 'none'";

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
/// by its SHA-256 digest, and nothing else.
pub fn csp_with_inline_script(script: &str) -> HeaderValue {
    use sha2::{Digest, Sha256};

    let csp = format!(
        "default-src 'self'; script-src 'sha256-{}'; style-src 'self' 'unsafe-inline'; \
         object-src 'none'; base-uri 'none'; form-action 'self'",
        crate::util::base64(Sha256::digest(script.as_bytes()).as_slice())
    );
    HeaderValue::from_str(&csp).unwrap_or_else(|_| HeaderValue::from_static(DENY_ALL_CSP))
}

/// Adds hardening headers that are safe for every response.
pub async fn security_headers(request: Request, next: Next) -> Response {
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
    response
}

/// Redirects unauthenticated visitors of `/admin/*` to the login page.
///
/// htmx requests get a 401 with an `HX-Redirect` header instead, so an expired
/// session leads to a full page navigation rather than the login form being
/// swapped into some fragment.
pub async fn require_admin(
    State(state): State<AppState>,
    request: Request,
    next: Next,
) -> Response {
    let authenticated =
        auth::session_token(request.headers()).is_some_and(|token| state.sessions.verify(&token));
    if !authenticated {
        return if is_htmx(request.headers()) {
            redirect_for_htmx("/login", axum::http::StatusCode::UNAUTHORIZED)
        } else {
            Redirect::to("/login").into_response()
        };
    }

    let mut response = next.run(request).await;
    response
        .headers_mut()
        .insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    response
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
    if is_app_origin(origin, request.headers(), &state.config) {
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
pub fn is_app_origin(origin: &str, headers: &axum::http::HeaderMap, config: &AppConfig) -> bool {
    let Ok(parsed) = Url::parse(origin) else {
        return false;
    };
    if parsed.origin() == config.app_url.origin() {
        return true;
    }
    let Some(host_header) = request_host(headers) else {
        return false;
    };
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
pub fn request_ip(headers: &axum::http::HeaderMap, peer: Option<SocketAddr>) -> IpAddr {
    client_ip::client_ip(headers, peer).unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED))
}

fn request_host(headers: &axum::http::HeaderMap) -> Option<&str> {
    let header = headers
        .get("x-forwarded-host")
        .or_else(|| headers.get(header::HOST))?;
    let first = header.to_str().ok()?.split(',').next()?;
    Some(first.trim())
}

fn same_host_and_port(origin: &Url, host_header: &str) -> bool {
    let Some(origin_host) = origin.host_str() else {
        return false;
    };
    let (host, port) = split_host(host_header);
    origin_host.eq_ignore_ascii_case(host)
        && origin.port_or_known_default() == port.or_else(|| origin.port_or_known_default())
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
            "ADMIN_PASSWORD" => Some("hunter2".into()),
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

    #[test]
    fn app_origin_covers_configured_url_and_request_host() {
        let config = config("https://forms.example.com");

        assert!(is_app_origin(
            "https://forms.example.com",
            &host("forms.example.com"),
            &config
        ));
        assert!(
            is_app_origin("https://forms.example.com", &host("10.0.0.5:8080"), &config),
            "APP_URL wins regardless of Host"
        );

        let lan = host("192.168.1.5:8080");
        assert!(
            is_app_origin("http://192.168.1.5:8080", &lan, &config),
            "LAN access to the standalone page"
        );
        assert!(
            !is_app_origin("http://192.168.1.6:8080", &lan, &config),
            "different address"
        );
        assert!(!is_app_origin(
            "https://evil.example.com",
            &host("forms.example.com"),
            &config
        ));
        assert!(!is_app_origin(
            "not a url",
            &host("forms.example.com"),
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
