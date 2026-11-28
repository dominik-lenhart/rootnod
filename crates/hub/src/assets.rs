//! The PWA, embedded at build time (build.rs). No CDN, no files read at runtime.

macro_rules! asset {
    ($name:literal, $type:literal) => {
        ($name, $type, include_bytes!(concat!(env!("OUT_DIR"), "/web/", $name)) as &[u8])
    };
}

/// (path without the leading slash, content type, body).
pub static ASSETS: &[(&str, &str, &[u8])] = &[
    asset!("index.html", "text/html; charset=utf-8"),
    asset!("app.js", "text/javascript; charset=utf-8"),
    asset!("shared.js", "text/javascript; charset=utf-8"),
    asset!("sw.js", "text/javascript; charset=utf-8"),
    asset!("app.css", "text/css; charset=utf-8"),
    asset!("manifest.webmanifest", "application/manifest+json"),
    asset!("icon.svg", "image/svg+xml"),
    asset!("apple-touch-icon.png", "image/png"),
    // Inter (SIL OFL 1.1, web/public/inter-license.txt), for app.css; served from 'self' like everything else.
    asset!("inter.woff2", "font/woff2"),
];

/// Whether the real PWA (not the placeholder) is embedded.
pub const PWA_BUILT: bool = matches!(env!("ROOTNOD_PWA_BUILT").as_bytes(), b"1");

pub fn get(path: &str) -> Option<(&'static str, &'static [u8])> {
    let name = if path.is_empty() { "index.html" } else { path };
    ASSETS.iter().find(|(n, _, _)| *n == name).map(|(_, t, b)| (*t, *b))
}
