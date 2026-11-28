//! Embeds the built PWA (`web/dist`, see web/vite.config.ts for the fixed names). Without a build (a Rust-only
//! checkout or CI job), a placeholder page is embedded instead, so the hub still compiles and serves its API.

use std::path::PathBuf;

const FILES: &[&str] = &[
    "index.html",
    "app.js",
    "shared.js",
    "sw.js",
    "app.css",
    "manifest.webmanifest",
    "icon.svg",
    "apple-touch-icon.png",
    "inter.woff2",
];
const PLACEHOLDER: &str = "<!doctype html><meta charset=utf-8><title>rootnod</title><p>The rootnod PWA was not built \
                           into this hub (run <code>bun run build</code> in <code>web/</code>, then rebuild).</p>";

fn main() {
    let dist = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap_or_default()).join("../../web/dist");
    let out = PathBuf::from(std::env::var("OUT_DIR").unwrap_or_default()).join("web");
    let _ = std::fs::create_dir_all(&out);
    println!("cargo:rerun-if-changed={}", dist.display());
    let built = FILES.iter().all(|f| dist.join(f).is_file());
    // Release builds set ROOTNOD_REQUIRE_PWA=1: a package without the PWA would install a hub that cannot approve.
    println!("cargo:rerun-if-env-changed=ROOTNOD_REQUIRE_PWA");
    if !built && std::env::var("ROOTNOD_REQUIRE_PWA").as_deref() == Ok("1") {
        eprintln!("ROOTNOD_REQUIRE_PWA=1 but web/dist is not built: run `bun run build` in web/ first");
        std::process::exit(1);
    }
    for f in FILES {
        println!("cargo:rerun-if-changed={}", dist.join(f).display());
        let body = if built {
            std::fs::read(dist.join(f)).unwrap_or_default()
        } else if *f == "index.html" {
            PLACEHOLDER.as_bytes().to_vec()
        } else {
            Vec::new()
        };
        let _ = std::fs::write(out.join(f), body);
    }
    println!("cargo:rustc-env=ROOTNOD_PWA_BUILT={}", if built { "1" } else { "0" });
}
