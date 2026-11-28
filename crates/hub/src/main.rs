//! `rootnod-hub [--config /etc/rootnod/hub.toml]`. Runs as its own unprivileged user (ADR-0004), never as root.

use std::path::PathBuf;
use std::process::ExitCode;

use rootnod_hub::app::{AppState, router};
use rootnod_hub::config::Config;

async fn run() -> Result<(), String> {
    let args: Vec<String> = std::env::args().collect();
    let path = match args.as_slice() {
        [_] => PathBuf::from("/etc/rootnod/hub.toml"),
        [_, flag, p] if flag == "--config" => PathBuf::from(p),
        _ => return Err("usage: rootnod-hub [--config <path>]".into()),
    };
    if nix::unistd::geteuid().is_root() {
        return Err("must not run as root".into());
    }
    let text = std::fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
    let config = Config::parse(&text).map_err(|e| format!("{}: {e}", path.display()))?;
    let transport = std::sync::Arc::new(rootnod_hub::push::Https::new()?);
    let pusher = std::sync::Arc::new(rootnod_hub::push::open(&config, transport)?);
    let sessions = rootnod_hub::session::Sessions::open(&config.state_dir.join("sessions.db"))?;
    let digest_at = config.digest_time();
    let state = AppState::new(config).with_push(pusher.clone()).with_sessions(sessions);
    if let Some(at) = digest_at {
        tokio::spawn(rootnod_hub::push::digest_loop(state.approver.clone(), pusher.clone(), at));
    }
    tokio::spawn(rootnod_hub::push::watch(state.approver.clone(), pusher, state.explainer.clone()));
    let listener = tokio::net::TcpListener::bind(state.config.listen).await.map_err(|e| e.to_string())?;
    eprintln!("rootnod-hub: listening on {}", state.config.listen);
    axum::serve(listener, router(state)).await.map_err(|e| e.to_string())
}

#[tokio::main]
async fn main() -> ExitCode {
    match run().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("rootnod-hub: {e}");
            ExitCode::FAILURE
        }
    }
}
