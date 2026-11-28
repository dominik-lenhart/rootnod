//! rootnod-proxy: see the library. Usage: `rootnod-proxy [--config /etc/rootnod/proxy.toml]`. Runs under its own
//! system user (`deploy/systemd/rootnod-proxy.service`), never as root or as an agent's user.
#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::process::ExitCode;

fn run() -> Result<(), String> {
    let args: Vec<String> = std::env::args().collect();
    let path = match args.as_slice() {
        [_] => PathBuf::from(rootnod_proxy::DEFAULT_CONFIG),
        [_, flag, p] if flag == "--config" => PathBuf::from(p),
        _ => return Err("usage: rootnod-proxy [--config <path>]".into()),
    };
    if nix::unistd::geteuid().is_root() || nix::unistd::getuid().is_root() {
        return Err("must not run as root: it runs under its own system user (rootnod-proxy)".into());
    }
    let cfg = rootnod_proxy::Config::load(&path)?;
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .map_err(|e| e.to_string())?;
    rt.block_on(async {
        let running = rootnod_proxy::start(cfg).await?;
        eprintln!("rootnod-proxy: ready");
        tokio::select! {
            () = running.wait() => Err("a listener stopped".to_string()),
            _ = tokio::signal::ctrl_c() => Ok(()),
        }
    })
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("rootnod-proxy: {e}");
            ExitCode::FAILURE
        }
    }
}
