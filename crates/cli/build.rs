//! Embeds root's enrolment page from the PWA build (`web/dist`, see web/vite.config.ts for the fixed names). Without a
//! build, a placeholder page is embedded, so the CLI still compiles; `rootnod admin enroll` then refuses to start.

use std::path::PathBuf;

const FILES: &[&str] = &["enroll.html", "enroll.js", "shared.js", "app.css", "icon.svg", "inter.woff2"];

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
        let body = if built { std::fs::read(dist.join(f)).unwrap_or_default() } else { Vec::new() };
        let _ = std::fs::write(out.join(f), body);
    }
    println!("cargo:rustc-env=ROOTNOD_ENROLL_PAGE_BUILT={}", if built { "1" } else { "0" });
}
