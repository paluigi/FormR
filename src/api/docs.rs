//! The documents that describe the API: the OpenAPI document, written from
//! the handlers' own annotations, and the Swagger UI page that reads it.
//!
//! Both are served without a key. They hold no secret, and a hosted assistant
//! has to fetch the document before it can present one.

use axum::Router;
use axum::extract::Request;
use axum::http::{HeaderName, HeaderValue, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::Response;
use utoipa::openapi::info::LicenseBuilder;
use utoipa::openapi::security::{HttpAuthScheme, HttpBuilder, SecurityScheme};
use utoipa::openapi::{
    Content, OpenApi as Document, PathItem, Ref, RefOr, Response as OpenApiResponse,
    SecurityRequirement, Server,
};
use utoipa::{Modify, OpenApi};
use utoipa_swagger_ui::{Config, SwaggerUi};

use super::BASE;

/// Where the Swagger UI page lives, and where its JSON is served from.
const DOCS: &str = "/api/v1/docs";
const DOCUMENT: &str = "/api/v1/openapi.json";

/// What someone reading the document needs to know before the first call.
/// `{per_minute}` and `{link_minutes}` are replaced with what this instance
/// allows, so the document cannot promise another number than it keeps.
const INTRO: &str = r#"FormR stores forms and what visitors send through them. This API does what the admin pages do with three things: the forms, their submissions, and the websites that are allowed to embed a form.

Every request carries an API key: `Authorization: Bearer <key>`. Keys are made on the Settings page of FormR, and are either **full** or **read-only**. A read-only key gets `403 read_only_key` from anything that changes something. Cookies are never accepted here, and a key never opens the admin pages.

## Conventions

- **Answers.** A request that changes something answers with the object as it stands afterwards. A delete answers `204` and is final.
- **Errors.** One shape, with a name to go by:
  `{"error": "not_found", "message": "There is no form with the id abc.", "errors": ["…"]}`.
  `error` is one of `bad_request`, `unauthorized`, `invalid_key`, `read_only_key`, `not_found`, `already_exists`, `too_large`, `validation_failed`, `rate_limited`, `timeout`, `method_not_allowed`, `server_error`. `errors` is present for a body that could not be read (`400`) and for a form that failed validation (`422`), and lists everything wrong at once, as the editor would.
- **Unknown keys are refused.** Send only the keys the document shows; a typo is caught at once.
- **Timestamps** are written to the second in UTC, as `2026-12-24T02:08:56Z`. `since` and `until` take any RFC 3339 moment.
- **Answers of a submission** are by field name, as the visitor typed or picked them. What was ticked in a group of checkboxes is joined with `|`. `field_labels` gives the label of each.
- **File links** (`files[].url`) download the file and are good for {link_minutes} minutes.
- **Rate limit.** {per_minute} requests a minute per key; beyond that `429 rate_limited`, with a `Retry-After` header saying how long to wait.
- **Deleting a form** deletes its submissions and their uploaded files with it.
- **The app's own origin** (`app_origin`) is always allowed to embed a form and is never part of `origins`.

## Recipes

**Create a form and put it on a website.** `POST /forms` with the fields; the answer carries `embed_code`, to paste into the page, and `url`, the form's own page to share by link. The website's origin has to be allowed: `POST /origins` with it, unless the site is the app's own.

**Read what arrived today.** `GET /forms`, then for a form `GET /forms/{form_id}/submissions?since=<midnight today, in UTC>`. A page holds 25 submissions; ask for the next with `offset`.
"#;

/// The document before any route is added: what it is about, and the names
/// its parts go by. Each route then adds the description of itself, with the
/// types it speaks of.
#[derive(OpenApi)]
#[openapi(
    info(title = "FormR API", version = "1"),
    tags(
        (name = "services", description = "Whether optional integrations (uploads, email, Telegram) are enabled."),
        (name = "origins", description = "The websites allowed to embed a form."),
        (name = "forms", description = "Forms: their definition, the address of their page and the code that embeds them."),
        (name = "submissions", description = "What visitors sent through a form."),
    ),
)]
struct ApiDoc;

/// The document with nothing in it yet.
pub fn base() -> Document {
    ApiDoc::openapi()
}

/// The complete document as it is served for an instance.
#[cfg(test)]
fn document(base_url: &str) -> Document {
    finish(crate::api::routes().split_for_parts().1, base_url, 120)
}

/// Serves the Swagger UI page and the JSON it reads. Both are reachable
/// without a key and kept out of search engines.
pub fn serve(document: Document) -> Router<crate::AppState> {
    // The online validator is switched off: left to itself, Swagger UI would
    // hand the address of this instance's document to swagger.io.
    let ui: Router<crate::AppState> = SwaggerUi::new(DOCS)
        .url(DOCUMENT, document)
        .config(Config::default().validator_url("none"))
        .into();
    Router::new()
        .merge(ui)
        .layer(middleware::from_fn(page_headers))
}

/// Adds to the document what only this instance knows: where it is, how it is
/// entered, how much it allows, and what someone needs to know before the
/// first call.
pub fn finish(mut document: Document, base_url: &str, per_minute: u32) -> Document {
    document.info.license = Some(
        LicenseBuilder::new()
            .name("MIT")
            .identifier(Some("MIT"))
            .build(),
    );
    document.info.description = Some(
        INTRO
            .replace("{per_minute}", &per_minute.to_string())
            .replace(
                "{link_minutes}",
                &(crate::storage::PRESIGN_TTL.as_secs() / 60).to_string(),
            ),
    );
    document.servers = Some(vec![Server::new(format!("{base_url}{BASE}"))]);
    let components = document.components.get_or_insert_with(Default::default);
    components.security_schemes.insert(
        "api_key".to_owned(),
        RefOr::T(SecurityScheme::Http(
            HttpBuilder::new()
                .scheme(HttpAuthScheme::Bearer)
                .description(Some(
                    "An API key, as made on the Settings page of FormR. Sent as `Authorization: Bearer <key>`.",
                ))
                .build(),
        )),
    );
    EveryOperation.modify(&mut document);
    relative_paths(&mut document);
    document
}

/// The paths as the document writes them. Each handler's annotation is one
/// with its route, which axum wants written whole, `/api/v1/origins/{*origin}`:
/// here it stands under the base of its server, and the whole rest of a path
/// is a plain `{origin}`. The route is corrected rather than the annotation,
/// which stays as axum reads it.
fn relative_paths(document: &mut Document) {
    let routes: Vec<String> = document.paths.paths.keys().cloned().collect();
    for route in routes {
        let Some(item) = document.paths.paths.remove(&route) else {
            continue;
        };
        let written = route
            .strip_prefix(BASE)
            .unwrap_or(&route)
            .replace("{*", "{");
        document.paths.paths.insert(written, item);
    }
}

/// Adds to every operation what they all have in common: the key they need,
/// and the errors any request can meet.
struct EveryOperation;

/// Errors that any request can meet, whichever operation it asks for.
const COMMON_ERRORS: [(StatusCode, &str); 6] = [
    (
        StatusCode::BAD_REQUEST,
        "The request could not be read: malformed JSON, an unknown key, a parameter that does not parse. `errors` says what.",
    ),
    (
        StatusCode::UNAUTHORIZED,
        "No API key, or one that is not recognised (`error` is `unauthorized` or `invalid_key`).",
    ),
    (
        StatusCode::FORBIDDEN,
        "The key is read-only and the request changes something: `read_only_key`.",
    ),
    (
        StatusCode::TOO_MANY_REQUESTS,
        "More requests than the key may make in a minute. Wait as the `Retry-After` header says.",
    ),
    (
        StatusCode::REQUEST_TIMEOUT,
        "The request took too long and was set aside. Try again.",
    ),
    (
        StatusCode::INTERNAL_SERVER_ERROR,
        "The server failed. The details are in its logs, not in the answer.",
    ),
];

impl Modify for EveryOperation {
    fn modify(&self, openapi: &mut Document) {
        for item in openapi.paths.paths.values_mut() {
            let PathItem {
                get,
                put,
                post,
                delete,
                patch,
                head,
                options,
                trace,
                ..
            } = item;
            for operation in [get, put, post, delete, patch, head, options, trace]
                .into_iter()
                .flatten()
            {
                operation
                    .security
                    .get_or_insert_with(Vec::new)
                    .push(SecurityRequirement::new("api_key", Vec::<String>::new()));
                for (status, description) in COMMON_ERRORS {
                    // An error an operation documents itself is left as it is.
                    operation
                        .responses
                        .responses
                        .entry(status.as_u16().to_string())
                        .or_insert_with(|| {
                            let mut response = OpenApiResponse::new(description);
                            response.content.insert(
                                "application/json".to_owned(),
                                RefOr::T(Content::new(Some(Ref::from_schema_name("ErrorBody")))),
                            );
                            RefOr::T(response)
                        });
                }
            }
        }
    }
}

/// The policy of the docs page. Swagger UI's page carries no script of its
/// own: it loads its code from files under the app, and sets styles from that
/// code, which is why styles may be inline. It talks only to the app.
const DOCS_CSP: &str = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; \
     img-src 'self' data:; font-src 'self' data:; connect-src 'self'; object-src 'none'; \
     base-uri 'none'; frame-ancestors 'none'; form-action 'self'";

/// Headers for the docs: nothing cached, nothing indexed, and for the page
/// its policy.
async fn page_headers(request: Request, next: Next) -> Response {
    let mut response = next.run(request).await;
    let headers = response.headers_mut();
    let is_html = headers
        .get(header::CONTENT_TYPE)
        .is_some_and(|value| value.as_bytes().starts_with(b"text/html"));
    if is_html {
        headers.insert(
            header::CONTENT_SECURITY_POLICY,
            HeaderValue::from_static(DOCS_CSP),
        );
    }
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static(if is_html { "no-store" } else { "no-cache" }),
    );
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers.insert(
        HeaderName::from_static("x-robots-tag"),
        HeaderValue::from_static("noindex, nofollow"),
    );
    response
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::dto::FieldDto;
    use utoipa::PartialSchema;

    #[test]
    fn the_document_describes_every_route_with_its_key_and_its_errors() {
        let document = document("https://forms.example.com");

        assert_eq!(document.info.title, "FormR API");
        assert_eq!(
            document
                .info
                .license
                .as_ref()
                .map(|license| license.name.as_str()),
            Some("MIT"),
            "the document names the licence of the code it is generated from"
        );
        assert_eq!(
            document.servers.as_deref().unwrap_or_default()[0].url,
            "https://forms.example.com/api/v1"
        );
        let intro = document.info.description.as_deref().unwrap_or_default();
        assert!(
            intro.contains("Authorization: Bearer"),
            "the introduction says how to sign in"
        );
        assert!(
            intro.contains("120 requests a minute")
                && intro.contains("good for 15 minutes")
                && !intro.contains("{per_minute}")
                && !intro.contains("{link_minutes}"),
            "the introduction gives the rate limit and the link life of this instance: {intro}"
        );

        // Every type a route speaks of is in the document, under its own name.
        let schemas: Vec<_> = document
            .components
            .as_ref()
            .map(|components| components.schemas.keys().map(String::as_str).collect())
            .unwrap_or_default();
        assert_eq!(
            schemas,
            [
                "ErrorBody",
                "FieldDto",
                "FileOut",
                "FormIn",
                "FormOut",
                "FormPatchIn",
                "FormsOut",
                "OriginIn",
                "OriginsIn",
                "OriginsOut",
                "ServicesOut",
                "SubmissionOut",
                "SubmissionsOut",
            ]
        );
        assert!(
            document
                .components
                .as_ref()
                .is_some_and(|components| components.security_schemes.contains_key("api_key")),
            "the document says which scheme the key goes in"
        );

        // Under the base of the server, the way a client joins the two; and
        // with a tail written the way OpenAPI does.
        let paths: Vec<&str> = document.paths.paths.keys().map(String::as_str).collect();
        assert_eq!(
            paths,
            [
                "/forms",
                "/forms/{form_id}",
                "/forms/{form_id}/submissions",
                "/origins",
                "/origins/{origin}",
                "/services",
                "/submissions/{submission_id}",
            ]
        );

        let mut operations = Vec::new();
        for (path, item) in &document.paths.paths {
            let PathItem {
                get,
                put,
                post,
                delete,
                patch,
                head,
                options,
                trace,
                ..
            } = item;
            for operation in [get, put, post, delete, patch, head, options, trace]
                .into_iter()
                .flatten()
            {
                assert!(
                    operation.operation_id.is_some(),
                    "{path}: every operation is named"
                );
                assert!(
                    operation.description.is_some() || operation.summary.is_some(),
                    "{path}: every operation is explained"
                );
                assert!(
                    operation.tags.iter().flatten().all(|tag| {
                        ["services", "origins", "forms", "submissions"].contains(&tag.as_str())
                    }),
                    "{path}: every operation is filed under a tag the document names"
                );
                let asked = operation.security.as_deref().unwrap_or_default();
                assert!(
                    asked.iter().any(|need| serde_json::to_value(need)
                        .ok()
                        .is_some_and(|need| need.get("api_key").is_some())),
                    "{path}: every operation asks for the key"
                );
                for status in ["400", "401", "403", "408", "429", "500"] {
                    assert!(
                        operation.responses.responses.contains_key(status),
                        "{path}: the common error {status} is documented"
                    );
                }
                for (status, response) in &operation.responses.responses {
                    let described = match response {
                        RefOr::Ref(_) => false,
                        RefOr::T(response) => response
                            .description
                            .trim()
                            .chars()
                            .next()
                            .is_some_and(char::is_uppercase),
                    };
                    assert!(described, "{path}: the answer {status} says what it is");
                }
                operations.push(operation.operation_id.clone().unwrap_or_default());
            }
        }
        let mut names: Vec<_> = operations.iter().map(String::as_str).collect();
        names.sort_unstable();
        assert_eq!(
            names,
            [
                "addOrigin",
                "changeOrigin",
                "createForm",
                "deleteForm",
                "deleteOrigin",
                "deleteSubmission",
                "getForm",
                "getServices",
                "getSubmission",
                "listForms",
                "listOrigins",
                "listSubmissions",
                "patchForm",
                "replaceForm",
                "replaceOrigins",
            ],
            "every operation is named once"
        );
    }

    #[test]
    fn field_types_are_documented_as_they_travel() {
        let schema = FieldDto::schema();
        let json = serde_json::to_value(&schema).unwrap_or_default();
        let kinds = json["properties"]["type"]["enum"].as_array();
        assert_eq!(
            kinds,
            Some(&vec![
                serde_json::json!("text"),
                serde_json::json!("email"),
                serde_json::json!("number"),
                serde_json::json!("pattern"),
                serde_json::json!("textarea"),
                serde_json::json!("checkbox"),
                serde_json::json!("select"),
                serde_json::json!("radio"),
                serde_json::json!("checkboxes"),
                serde_json::json!("file"),
            ]),
            "the key is `type`, with the names the editor uses: {json}"
        );
        assert_eq!(
            json.get("additionalProperties"),
            Some(&serde_json::json!(false)),
            "a key the document does not show is refused"
        );
    }

    #[test]
    fn the_page_policy_admits_only_the_app() {
        let directives: Vec<&str> = DOCS_CSP.split(';').map(str::trim).collect();
        for directive in [
            "default-src 'self'",
            "script-src 'self'",
            "style-src 'self' 'unsafe-inline'",
            "connect-src 'self'",
            "object-src 'none'",
            "frame-ancestors 'none'",
        ] {
            assert!(
                directives.contains(&directive),
                "{DOCS_CSP} lacks {directive}"
            );
        }
        assert!(
            !DOCS_CSP.contains("unsafe-eval"),
            "no page of this app evaluates code"
        );
    }
}
