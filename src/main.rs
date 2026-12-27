//! Process bootstrap for the FormR server.

use std::io::{IsTerminal, Read, Write};
use std::net::{Ipv4Addr, SocketAddr};
use std::time::Duration;

use anyhow::{Context, bail};
use formr::{AppState, auth, config::AppConfig, web};
use tracing_subscriber::EnvFilter;

fn main() -> anyhow::Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        None => {}
        Some("--hash-password") => return hash_password_command(args.get(1).map(String::as_str)),
        Some("--healthcheck") => return healthcheck_command(),
        Some(other) => bail!(
            "unknown argument {other:?}; supported: --hash-password [PASSWORD], --healthcheck"
        ),
    }

    init_tracing();
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .context("failed to start the async runtime")?;
    runtime.block_on(serve())
}

async fn serve() -> anyhow::Result<()> {
    let config = AppConfig::from_env()?;
    let addr = SocketAddr::from((Ipv4Addr::UNSPECIFIED, config.port));
    let state = AppState::init(config).await?;
    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .with_context(|| format!("cannot listen on {addr}"))?;

    tracing::info!(%addr, "FormR is listening");
    let router = web::router(state).into_make_service_with_connect_info::<SocketAddr>();
    axum::serve(listener, router)
        .with_graceful_shutdown(shutdown_signal())
        .await
        .context("server error")
}

async fn shutdown_signal() {
    let ctrl_c = async {
        if let Err(err) = tokio::signal::ctrl_c().await {
            tracing::error!(error = %err, "failed to install the Ctrl+C handler");
        }
    };
    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut signal) => {
                signal.recv().await;
            }
            Err(err) => tracing::error!(error = %err, "failed to install the SIGTERM handler"),
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        () = ctrl_c => {},
        () = terminate => {},
    }
    tracing::info!("shutting down");
}

fn init_tracing() {
    let filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new("info,tower_http=warn"));
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false)
        .init();
}

/// `formr --healthcheck` asks the server on this host whether it is up and can
/// reach its database, and exits with its answer.
///
/// It speaks plain HTTP over a socket itself, so that the image needs no curl
/// or wget for its health check.
fn healthcheck_command() -> anyhow::Result<()> {
    let port = std::env::var("PORT")
        .ok()
        .and_then(|port| port.parse::<u16>().ok())
        .unwrap_or(8080);
    let mut stream = std::net::TcpStream::connect((Ipv4Addr::LOCALHOST, port))
        .context("cannot connect to the server")?;
    let wait = Some(Duration::from_secs(3));
    stream
        .set_read_timeout(wait)
        .context("cannot set a read timeout")?;
    stream
        .write_all(b"GET /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .context("cannot ask for the health")?;
    let mut response = String::new();
    stream
        .read_to_string(&mut response)
        .context("cannot read the answer")?;
    let status = response.lines().next().unwrap_or_default();
    let space = status.find(' ').map_or(0, |at| at + 1);
    if status[space..].starts_with("200") {
        println!("healthy");
        Ok(())
    } else {
        bail!(
            "unhealthy: {}",
            if status.is_empty() {
                "no answer"
            } else {
                status
            }
        )
    }
}

/// `formr --hash-password [PASSWORD]` prints an Argon2id hash usable as `ADMIN_PASSWORD`.
fn hash_password_command(password: Option<&str>) -> anyhow::Result<()> {
    let password = match password {
        Some(password) => password.to_owned(),
        None => {
            let mut stdin = std::io::stdin();
            if stdin.is_terminal() {
                eprint!("Password to hash (input is not hidden): ");
            }
            let mut line = String::new();
            stdin
                .read_to_string(&mut line)
                .context("cannot read the password from stdin")?;
            line.trim_end_matches(['\r', '\n']).to_owned()
        }
    };
    if password.is_empty() {
        bail!("the password must not be empty");
    }
    let hash = auth::hash_password(&password).context("failed to hash the password")?;
    println!("{hash}");
    Ok(())
}
