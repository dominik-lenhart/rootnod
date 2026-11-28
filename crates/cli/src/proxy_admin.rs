//! `rootnod admin secret proxy|github-app` (P7-07, P7-08, ADR-0015): binding a secret to a proxy route, or a GitHub
//! App key to the record its tokens go to. Only through the admin socket, which only root can use: neither the phone
//! nor the proxy can set either.

use std::path::Path;

use rootnod_vault::{GithubApp, ProxyRoute};

pub const USAGE: &str = "usage: rootnod admin secret proxy <name> <https://host[:port][/path]> [--header <Name>] \
                         [--scheme <Scheme>|--no-scheme]\n\
                         \x20      rootnod admin secret proxy <name> off\n\
                         \x20      rootnod admin secret github-app <key> --token <name> --app-id <n> --installation <n> \
                         [--repo <name>]... [--permission <name>=read|write|admin]... [--api <https url>]\n\
                         \x20      rootnod admin secret github-app <key> off";

/// The admin line for `proxy <name> ...`.
pub fn proxy_line(name: &str, args: &[&str]) -> Result<String, String> {
    if !rootnod_vault::valid_name(name) {
        return Err(USAGE.into());
    }
    if args == ["off"] {
        return Ok(format!("secret-proxy {name} off"));
    }
    let [upstream, opts @ ..] = args else { return Err(USAGE.into()) };
    let (mut header, mut scheme) = ("Authorization".to_string(), Some("Bearer".to_string()));
    let mut it = opts.iter();
    while let Some(o) = it.next() {
        match (*o, it.clone().next()) {
            ("--header", Some(h)) => {
                header = (*h).into();
                it.next();
            }
            ("--scheme", Some(s)) => {
                scheme = Some((*s).into());
                it.next();
            }
            ("--no-scheme", _) => scheme = None,
            _ => return Err(USAGE.into()),
        }
    }
    let route = ProxyRoute { upstream: (*upstream).into(), header, scheme };
    if !route.valid() {
        return Err("a route is an https URL without a trailing slash, query or `..` (a host, an optional port and \
                    base path), a header name other than Host, Cookie or a hop-by-hop header, and an optional scheme"
            .into());
    }
    Ok(format!("secret-proxy {name} {} {} {}", route.upstream, route.header, route.scheme.as_deref().unwrap_or("-")))
}

/// The admin line for `github-app <key> ...`.
pub fn github_app_line(key: &str, args: &[&str]) -> Result<String, String> {
    if !rootnod_vault::valid_name(key) {
        return Err(USAGE.into());
    }
    if args == ["off"] {
        return Ok(format!("secret-github-app {key} off"));
    }
    let mut app = GithubApp {
        app_id: 0,
        installation_id: 0,
        token: String::new(),
        api: "https://api.github.com".into(),
        repositories: Vec::new(),
        permissions: Default::default(),
    };
    let number = |v: &str| v.parse::<u64>().map_err(|_| format!("{v} is not a number"));
    let mut it = args.iter();
    while let Some(o) = it.next() {
        let v = it.next().ok_or_else(|| USAGE.to_string())?;
        match *o {
            "--token" => app.token = (*v).into(),
            "--app-id" => app.app_id = number(v)?,
            "--installation" => app.installation_id = number(v)?,
            "--api" => app.api = (*v).into(),
            "--repo" => app.repositories.push((*v).into()),
            "--permission" => {
                let (k, level) = v.split_once('=').ok_or_else(|| USAGE.to_string())?;
                app.permissions.insert(k.into(), level.into());
            }
            _ => return Err(USAGE.into()),
        }
    }
    if !app.valid(key) {
        return Err("needs --token (another record than the key), --app-id and --installation; repositories are \
                    names without the owner, permissions name=read|write|admin, --api an https URL"
            .into());
    }
    let json = serde_json::to_vec(&app).map_err(|e| e.to_string())?;
    Ok(format!("secret-github-app {key} {}", rootnod_vault::hex::encode(&json).as_str()))
}

/// Runs `secret proxy|github-app ...` against the admin socket.
pub fn run(socket: &Path, cmd: &str, args: &[&str]) -> Result<(), String> {
    let (name, rest) = args.split_first().ok_or_else(|| USAGE.to_string())?;
    let line = match cmd {
        "proxy" => proxy_line(name, rest)?,
        "github-app" => github_app_line(name, rest)?,
        _ => return Err(USAGE.into()),
    };
    crate::admin::call_ok(socket, &line)?;
    match (cmd, rest) {
        (_, ["off"]) => println!("{name}: {cmd} off"),
        ("proxy", _) => println!(
            "{name}: proxied to {} (needs policy allow; agents use http://<proxy>/{}/...)",
            rest[0],
            name.replace('/', "+")
        ),
        _ => println!(
            "{name}: GitHub App key; rootnod-proxy mints tokens into the record given with --token (policy allow \
             when new)"
        ),
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn proxy_lines() {
        assert_eq!(
            proxy_line("cf", &["https://api.cloudflare.com/client/v4"]).unwrap(),
            "secret-proxy cf https://api.cloudflare.com/client/v4 Authorization Bearer"
        );
        assert_eq!(
            proxy_line("k/x", &["https://h.example", "--header", "X-Api-Key", "--no-scheme"]).unwrap(),
            "secret-proxy k/x https://h.example X-Api-Key -"
        );
        assert_eq!(proxy_line("cf", &["off"]).unwrap(), "secret-proxy cf off");
        for bad in [
            &["http://h.example"][..],
            &["https://h.example/"],
            &["https://h.example", "--header", "Host"],
            &["https://h.example", "--scheme", "a b"],
            &["https://h.example", "--bogus"],
            &[],
        ] {
            assert!(proxy_line("cf", bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn github_app_lines() {
        let line = github_app_line(
            "gh/key",
            &[
                "--token",
                "gh/token",
                "--app-id",
                "7",
                "--installation",
                "8",
                "--repo",
                "rootnod",
                "--permission",
                "contents=write",
            ],
        )
        .unwrap();
        let hex = line.strip_prefix("secret-github-app gh/key ").unwrap();
        let app: GithubApp = serde_json::from_slice(&rootnod_vault::hex::decode(hex).unwrap()).unwrap();
        assert_eq!((app.app_id, app.installation_id, app.token.as_str()), (7, 8, "gh/token"));
        assert_eq!(app.api, "https://api.github.com");
        assert_eq!(app.permissions.get("contents").map(String::as_str), Some("write"));
        assert_eq!(github_app_line("gh/key", &["off"]).unwrap(), "secret-github-app gh/key off");
        for bad in [
            &["--token", "gh/key", "--app-id", "7", "--installation", "8"][..],
            &["--token", "t", "--app-id", "x", "--installation", "8"],
            &["--token", "t", "--app-id", "7"],
            &["--token", "t", "--app-id", "7", "--installation", "8", "--permission", "contents=owner"],
            &["--token", "t", "--app-id", "7", "--installation", "8", "--api", "http://x.example"],
        ] {
            assert!(github_app_line("gh/key", bad).is_err(), "{bad:?}");
        }
    }
}
