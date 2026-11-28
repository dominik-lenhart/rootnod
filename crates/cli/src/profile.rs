//! Project profiles (P7-02): a `.rootnod.toml` names, per profile, which secrets a project's commands need and how.
//! It holds names only (it may be committed), never a value:
//!
//! ```toml
//! [profile.default.env]
//! CF_API_TOKEN = "infra/cloudflare"
//!
//! [profile.default.files.NPM_CONFIG_USERCONFIG]
//! secret = "npm/token"
//! file = ".npmrc"
//! template = "//registry.npmjs.org/:_authToken={{value}}\n"
//!
//! [profile.deploy.files.DOCKER_CONFIG]
//! secret = "docker/hub"
//! file = "config.json"
//! dir = true
//! ```
//!
//! `rootnod run [--profile <p>] -- <command>` (default profile `default`) finds the file from the working directory up
//! to the repository root (the nearest directory with `.git`; outside a repository only the working directory) and
//! re-executes itself with the explicit options (`--secret ENV=name`, `--secret-file ENV=name:file`, `--secret-dir
//! ENV=name:file`), so the approver checks and the owner sees the same command line as for options typed by hand.
//! A template is not on that command line itself, only its hash (128 bits) and the hosts it names
//! (`--secret-file ENV=name:file#<hash>@registry.npmjs.org`), so the owner sees which template shapes the file and
//! where it points the value. The re-executed run reads the templates from the same profile (named in
//! `ROOTNOD_PROFILE_FILE`/`ROOTNOD_PROFILE`, removed from the command's environment) and stops unless the profile still
//! expands to exactly the command line's uses, template hashes included: a profile edited in between, or pointed at
//! another file, never shapes a file the owner did not see.
//!
//! Refused: a file that is a symbolic link, not the caller's, writable by its group or by everyone, or over 64 KiB; an
//! unknown key; a
//! profile that does not exist; anything that is not a secret name where a name belongs; and anything shaped like a
//! token (a run of 16 or more letters and digits with both in it), in a name or a template. A parse error names the
//! line only, never its content.

use std::collections::BTreeMap;
use std::io::Read;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use rootnod_core::secret_args::{Delivery, MAX_SECRETS, SecretUse, valid_env_name, valid_file_name, valid_secret_name};
use serde::Deserialize;

pub const FILE_NAME: &str = ".rootnod.toml";
/// The profile `rootnod run -- <command>` uses.
pub const DEFAULT_PROFILE: &str = "default";
/// Set for the re-executed run: where its templates come from.
pub const FILE_ENV: &str = "ROOTNOD_PROFILE_FILE";
pub const NAME_ENV: &str = "ROOTNOD_PROFILE";
const MAX_SIZE: u64 = 64 * 1024;
const MAX_TEMPLATE: usize = 16 * 1024;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Doc {
    #[serde(default)]
    profile: BTreeMap<String, Profile>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Profile {
    #[serde(default)]
    env: BTreeMap<String, String>,
    #[serde(default)]
    files: BTreeMap<String, FileEntry>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct FileEntry {
    secret: String,
    file: Option<String>,
    #[serde(default)]
    dir: bool,
    template: Option<String>,
}

/// A template's hash as the command line carries it: the first 32 hex digits (128 bits) of its SHA-256.
pub fn template_hash(template: &str) -> String {
    use sha2::Digest;
    let d = sha2::Sha256::digest(template.as_bytes());
    d[..rootnod_core::secret_args::TEMPLATE_HASH_LEN / 2].iter().map(|b| format!("{b:02x}")).collect()
}

/// The hosts a template names, for the command line: every `//host[:port]/`, lowercased, sorted, without
/// duplicates (`//registry.npmjs.org/:_authToken=`, `https://index.docker.io/v1/`). A label for the owner, bound by
/// the hash.
///
/// Deliberately small, so that it cannot show a harmless host while a URL parser (npm, curl, WHATWG) sends the value
/// elsewhere: tab, CR and LF are dropped first (URL parsers drop them too); a special scheme (`http`, `https`, `ws`,
/// `wss`, `ftp`, `file`, any case) must be followed by exactly `://`, and only `https` may stand before a `//`; the
/// authority after `//` must be a plain DNS name with an optional port and end in `/`. Anything else refuses the
/// template: userinfo (`user@host`, `%40`), IP literals, a backslash, `https:host`, `https:/host`, more than
/// [`rootnod_core::secret_args::MAX_TEMPLATE_HOSTS`] hosts. Nothing is cut short. A template without any `//` and
/// without a URL scheme lists no hosts (a `.pgpass` line, a key file): the phone then shows the hash only.
pub fn template_hosts(template: &str) -> Result<Vec<String>, String> {
    use rootnod_core::secret_args::{MAX_TEMPLATE_HOSTS, valid_template_host};
    const SPECIAL: &[&str] = &["http", "https", "ws", "wss", "ftp", "file"];
    let refuse = |why: &str| {
        Err(format!(
            "names a target that cannot be read safely ({why}); only //host[:port]/ and https://host[:port]/ are allowed"
        ))
    };
    let t: String = template.chars().filter(|c| !matches!(c, '\t' | '\r' | '\n')).collect();
    if t.contains('\\') {
        return refuse("a backslash");
    }
    // The scheme-like word that ends at byte `i` (exclusive), lowercased.
    let scheme_before = |i: usize| -> String {
        let head = &t[..i];
        let start = head.rfind(|c: char| !(c.is_ascii_alphanumeric() || "+-.".contains(c))).map_or(0, |k| k + 1);
        head[start..].to_ascii_lowercase()
    };
    for (i, _) in t.match_indices(':') {
        if SPECIAL.contains(&scheme_before(i).as_str()) && !t[i + 1..].starts_with("//") {
            return refuse("a URL scheme without //");
        }
    }
    let mut hosts = std::collections::BTreeSet::new();
    let mut from = 0;
    while let Some(k) = t[from..].find("//") {
        let at = from + k;
        let scheme = if t[..at].ends_with(':') { Some(scheme_before(at - 1)) } else { None };
        if scheme.as_deref().is_some_and(|s| s != "https") {
            return refuse("a scheme other than https");
        }
        let rest = &t[at + 2..];
        let Some(end) = rest.find('/') else { return refuse("an authority without a / after it") };
        let host = rest[..end].to_ascii_lowercase();
        if !valid_template_host(&host) {
            return refuse("not a plain host name");
        }
        hosts.insert(host);
        from = at + 2 + end;
    }
    if hosts.len() > MAX_TEMPLATE_HOSTS {
        return Err(format!("names more than {MAX_TEMPLATE_HOSTS} hosts"));
    }
    Ok(hosts.into_iter().collect())
}

/// One profile, expanded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Expanded {
    /// In the order of the command line: `env` entries, then `files`, each sorted by variable.
    pub uses: Vec<SecretUse>,
    /// Templates by variable.
    pub templates: BTreeMap<String, String>,
}

/// A profile name: 1 to 32 of `a-z 0-9 _ -`.
pub fn valid_profile_name(p: &str) -> bool {
    (1..=32).contains(&p.len()) && p.bytes().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || b"_-".contains(&c))
}

/// Whether `s` holds something shaped like a token: a run of 16 or more ASCII letters and digits that has both.
pub fn token_shaped(s: &str) -> bool {
    s.split(|c: char| !c.is_ascii_alphanumeric()).any(|run| {
        run.len() >= 16 && run.bytes().any(|b| b.is_ascii_digit()) && run.bytes().any(|b| b.is_ascii_alphabetic())
    })
}

/// The line (1-based) of byte `at` in `text`.
fn line_of(text: &str, at: usize) -> usize {
    text.as_bytes()[..at.min(text.len())].iter().filter(|b| **b == b'\n').count() + 1
}

/// Parses `text` and expands `profile`.
pub fn expand(text: &str, profile: &str) -> Result<Expanded, String> {
    if !valid_profile_name(profile) {
        return Err(format!("{profile:?} is not a profile name (a-z 0-9 _ -, at most 32)"));
    }
    let doc: Doc = toml::from_str(text).map_err(|e| match e.span() {
        Some(s) => format!("{FILE_NAME}: not a profile file (line {})", line_of(text, s.start)),
        None => format!("{FILE_NAME}: not a profile file"),
    })?;
    let Some(p) = doc.profile.get(profile) else {
        let known: Vec<&str> = doc.profile.keys().map(String::as_str).filter(|k| valid_profile_name(k)).collect();
        return Err(format!("no profile {profile} in {FILE_NAME} (profiles: {})", known.join(", ")));
    };
    let name_ok = |env: &str, name: &str| -> Result<(), String> {
        if !valid_env_name(env) {
            return Err(format!("profile {profile}: not an environment variable name"));
        }
        if token_shaped(name) || !valid_secret_name(name) {
            return Err(format!(
                "profile {profile}: {env} is not a secret name; a profile holds names only, never a value \
                 (if a value was pasted there, rotate it)"
            ));
        }
        Ok(())
    };
    let mut uses = Vec::new();
    let mut templates = BTreeMap::new();
    for (env, name) in &p.env {
        name_ok(env, name)?;
        uses.push(SecretUse::env(name, Some(env)));
    }
    for (env, f) in &p.files {
        name_ok(env, &f.secret)?;
        if p.env.contains_key(env) {
            return Err(format!("profile {profile}: {env} is named twice"));
        }
        let file = match &f.file {
            Some(file) if valid_file_name(file) && !token_shaped(file) => file.clone(),
            Some(_) => return Err(format!("profile {profile}: {env}: file must be a plain file name")),
            None => f.secret.rsplit('/').next().unwrap_or(&f.secret).to_string(),
        };
        let (mut hash, mut hosts) = (None, Vec::new());
        if let Some(t) = &f.template {
            if t.len() > MAX_TEMPLATE || !t.contains(crate::files::PLACEHOLDER) {
                return Err(format!(
                    "profile {profile}: {env}: a template needs {} and at most 16 KiB",
                    crate::files::PLACEHOLDER
                ));
            }
            if token_shaped(t) {
                return Err(format!(
                    "profile {profile}: {env}: the template holds something shaped like a token; a profile holds \
                     names only, never a value (if a value was pasted there, rotate it)"
                ));
            }
            templates.insert(env.clone(), t.clone());
            hash = Some(template_hash(t));
            hosts = template_hosts(t).map_err(|e| format!("profile {profile}: {env}: the template {e}"))?;
        }
        let delivery = if f.dir { Delivery::Dir { file } } else { Delivery::File { file } };
        uses.push(SecretUse {
            name: f.secret.clone(),
            env: Some(env.clone()),
            delivery,
            template: hash,
            template_hosts: hosts,
        });
    }
    if uses.is_empty() {
        return Err(format!("profile {profile} names no secrets"));
    }
    if uses.len() > MAX_SECRETS {
        return Err(format!("profile {profile} names more than {MAX_SECRETS} secrets"));
    }
    Ok(Expanded { uses, templates })
}

/// The profile file for `cwd`: the nearest `.rootnod.toml` from `cwd` up to the repository root (the nearest
/// directory with `.git`), or in `cwd` only outside a repository. A symlink is refused, so the file is always inside.
pub fn find(cwd: &Path) -> Result<PathBuf, String> {
    let dirs: Vec<&Path> = cwd.ancestors().collect();
    let root = dirs.iter().position(|d| std::fs::symlink_metadata(d.join(".git")).is_ok());
    let range = match root {
        Some(i) => &dirs[..=i],
        None => &dirs[..1],
    };
    for d in range {
        let p = d.join(FILE_NAME);
        match std::fs::symlink_metadata(&p) {
            Ok(m) if m.file_type().is_symlink() => {
                return Err(format!(
                    "{} is a symbolic link; a profile must be a regular file inside the repository",
                    p.display()
                ));
            }
            Ok(_) => return Ok(p),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(format!("{}: {e}", p.display())),
        }
    }
    Err(match root {
        Some(i) => format!("no {FILE_NAME} from {} up to the repository root {}", cwd.display(), dirs[i].display()),
        None => format!("no {FILE_NAME} in {} (outside a repository only the working directory counts)", cwd.display()),
    })
}

/// Reads a profile file: a regular file (never through a symlink) of the caller's, that neither its group nor others
/// can write, at most 64 KiB.
pub fn read(path: &Path) -> Result<String, String> {
    let f = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_CLOEXEC)
        .open(path)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    let m = f.metadata().map_err(|e| format!("{}: {e}", path.display()))?;
    if !m.is_file() || m.uid() != nix::unistd::geteuid().as_raw() || m.mode() & 0o022 != 0 {
        return Err(format!(
            "{} must be a regular file of yours that group and others cannot write (chmod go-w {})",
            path.display(),
            path.display()
        ));
    }
    if m.len() > MAX_SIZE {
        return Err(format!("{} is larger than 64 KiB", path.display()));
    }
    let mut text = String::new();
    f.take(MAX_SIZE + 1).read_to_string(&mut text).map_err(|_| format!("{} is not UTF-8 text", path.display()))?;
    Ok(text)
}

/// `rootnod run [--profile p] -- <command>`: finds and expands the profile and returns the explicit `run` arguments
/// (after `argv[0]`) and the profile file.
pub fn resolve(cwd: &Path, profile: &str, argv: &[Vec<u8>]) -> Result<(Vec<Vec<u8>>, PathBuf, Expanded), String> {
    let path = find(cwd)?;
    let e = expand(&read(&path)?, profile)?;
    Ok((rootnod_core::secret_args::run_args(&e.uses, argv), path, e))
}

/// The templates for the file uses of a re-executed run, from the profile its parent named. The profile must still
/// expand to exactly `uses` (every entry, in order, template hashes included), or it changed in between and the run
/// stops. Without a named profile there are none, and a template hash on the command line is refused.
pub fn templates_for(uses: &[SecretUse]) -> Result<BTreeMap<String, String>, String> {
    let (Some(path), Some(name)) = (std::env::var_os(FILE_ENV), std::env::var(NAME_ENV).ok()) else {
        if uses.iter().any(|u| u.template.is_some()) {
            return Err("a template hash (#...) comes only from rootnod run --profile".into());
        }
        return Ok(BTreeMap::new());
    };
    let e = expand(&read(Path::new(&path))?, &name)?;
    check_same(&e, uses, &name)?;
    Ok(e.templates)
}

/// Whether the profile `e` still is what the command line `uses` was made from.
fn check_same(e: &Expanded, uses: &[SecretUse], name: &str) -> Result<(), String> {
    if e.uses != uses {
        return Err(format!(
            "profile {name} changed while starting (or is not the one this command was made from); run again"
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    const DOC: &str = r#"
[profile.default.env]
GH_TOKEN = "github"
CF_API_TOKEN = "infra/cloudflare"

[profile.default.files.NPM_CONFIG_USERCONFIG]
secret = "npm/token"
file = ".npmrc"
template = "//registry.npmjs.org/:_authToken={{value}}\n"

[profile.default.files.DOCKER_CONFIG]
secret = "docker/hub"
file = "config.json"
dir = true

[profile.deploy.env]
COOLIFY = "infra/coolify-cloud"
"#;

    fn cl(s: &str) -> Vec<Vec<u8>> {
        s.split(' ').map(|a| a.as_bytes().to_vec()).collect()
    }

    #[test]
    fn a_profile_expands_to_the_same_command_line_as_the_explicit_form() {
        let e = expand(DOC, "default").unwrap();
        let args = rootnod_core::secret_args::run_args(&e.uses, &cl("npm publish"));
        let h = template_hash("//registry.npmjs.org/:_authToken={{value}}\n");
        let explicit = cl(&format!(
            "run --secret CF_API_TOKEN=infra/cloudflare --secret GH_TOKEN=github \
             --secret-dir DOCKER_CONFIG=docker/hub:config.json \
             --secret-file NPM_CONFIG_USERCONFIG=npm/token:.npmrc#{h}@registry.npmjs.org -- npm publish"
        ));
        let explicit: Vec<Vec<u8>> = explicit.into_iter().filter(|a| !a.is_empty()).collect();
        assert_eq!(args, explicit);
        let with0 =
            |a: &[Vec<u8>]| std::iter::once(b"/usr/bin/rootnod".to_vec()).chain(a.iter().cloned()).collect::<Vec<_>>();
        assert_eq!(
            rootnod_core::secret_args::parse(&with0(&args)),
            rootnod_core::secret_args::parse(&with0(&explicit))
        );
        assert!(rootnod_core::secret_args::parse(&with0(&args)).is_some());
        assert_eq!(e.templates.keys().collect::<Vec<_>>(), ["NPM_CONFIG_USERCONFIG"]);
        assert_eq!(expand(DOC, "deploy").unwrap().uses, [SecretUse::env("infra/coolify-cloud", Some("COOLIFY"))]);
    }

    #[test]
    fn unknown_profiles_values_and_bad_files_are_refused() {
        assert!(expand(DOC, "nosuch").unwrap_err().contains("no profile nosuch"));
        assert!(expand(DOC, "Bad").is_err());
        let refused = |doc: &str| expand(doc, "default").unwrap_err();
        // Value-shaped where a name belongs, or in a template; nothing of it in the message.
        for doc in [
            "[profile.default.env]\nGH = \"ghp_Abc123Def456Ghi789Jkl012\"\n",
            "[profile.default.env]\nGH = \"0123456789abcdef0123456789abcdef\"\n",
            "[profile.default.env]\nGH = \"a token pasted here\"\n",
            "[profile.default.files.N]\nsecret = \"npm\"\ntemplate = \"//r/:_authToken=npm_A1b2C3d4E5f6G7h8 {{value}}\"\n",
        ] {
            let e = refused(doc);
            assert!(e.contains("never a value"), "{e}");
            assert!(!e.contains("ghp_") && !e.contains("0123456789") && !e.contains("npm_A1"), "{e}");
        }
        // Unknown keys (a `value =` included), a template without the placeholder, a path as file name.
        for doc in [
            "[profile.default.env]\nGH = \"github\"\n[profile.default.files.F]\nsecret = \"x\"\nvalue = \"y\"\n",
            "[profile.default]\ntoken = \"x\"\n",
            "[profile.default.files.F]\nsecret = \"x\"\ntemplate = \"no placeholder\"\n",
            "[profile.default.files.F]\nsecret = \"x\"\nfile = \"../etc/x\"\n",
            "[profile.default.env]\nF = \"x\"\n[profile.default.files.F]\nsecret = \"y\"\n",
            "[profile.default.env]\n",
        ] {
            assert!(expand(doc, "default").is_err(), "{doc}");
        }
        // A parse error names the line, never what is on it.
        let e = refused("[profile.default.env]\nGH = ghp_Abc123Def456Ghi789Jkl012\n");
        assert!(e.contains("line 2") && !e.contains("ghp_"), "{e}");
        assert!(token_shaped("x ghp_Abc123Def456Ghi789Jkl012") && !token_shaped("github-token-2024-production"));
        assert!(!token_shaped("https://index.docker.io/v1/ //registry.npmjs.org/:_authToken="));
    }

    fn tmp(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("rootnod-profile-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn the_file_is_found_up_to_the_repository_root_and_never_outside() {
        let top = tmp("find");
        let repo = top.join("repo");
        let sub = repo.join("a/b");
        std::fs::create_dir_all(&sub).unwrap();
        std::fs::create_dir(repo.join(".git")).unwrap();
        // Above the repository root: not used.
        std::fs::write(top.join(FILE_NAME), DOC).unwrap();
        assert!(find(&sub).unwrap_err().contains("up to the repository root"));
        // In the repository: found from a subdirectory, and the nearest wins.
        std::fs::write(repo.join(FILE_NAME), DOC).unwrap();
        assert_eq!(find(&sub).unwrap(), repo.join(FILE_NAME));
        std::fs::write(repo.join("a").join(FILE_NAME), DOC).unwrap();
        assert_eq!(find(&sub).unwrap(), repo.join("a").join(FILE_NAME));
        // A symlink (to a file outside the repository) is refused.
        std::fs::remove_file(repo.join("a").join(FILE_NAME)).unwrap();
        std::os::unix::fs::symlink(top.join(FILE_NAME), repo.join("a").join(FILE_NAME)).unwrap();
        assert!(find(&sub).unwrap_err().contains("symbolic link"));
        assert!(read(&repo.join("a").join(FILE_NAME)).is_err());
        // Outside a repository only the working directory counts.
        let loose = top.join("loose/x");
        std::fs::create_dir_all(&loose).unwrap();
        assert!(find(&loose).is_err());
        // A file others can write is refused.
        let p = repo.join(FILE_NAME);
        std::fs::set_permissions(&p, std::os::unix::fs::PermissionsExt::from_mode(0o644)).unwrap();
        assert!(read(&p).is_ok());
        std::fs::set_permissions(&p, std::os::unix::fs::PermissionsExt::from_mode(0o666)).unwrap();
        assert!(read(&p).unwrap_err().contains("others cannot write"));
        // So is one its group can write.
        std::fs::set_permissions(&p, std::os::unix::fs::PermissionsExt::from_mode(0o664)).unwrap();
        assert!(read(&p).unwrap_err().contains("group and others cannot write"));
        std::fs::set_permissions(&p, std::os::unix::fs::PermissionsExt::from_mode(0o644)).unwrap();
        assert!(read(&p).is_ok());
        let _ = std::fs::remove_dir_all(&top);
    }

    #[test]
    fn the_command_line_binds_the_template_and_the_whole_profile() {
        let e = expand(DOC, "default").unwrap();
        let npm = e.uses.iter().find(|u| u.env.as_deref() == Some("NPM_CONFIG_USERCONFIG")).unwrap();
        assert_eq!(
            npm.template.as_deref(),
            Some(template_hash("//registry.npmjs.org/:_authToken={{value}}\n").as_str())
        );
        assert!(
            e.uses.iter().filter(|u| u.env.as_deref() != Some("NPM_CONFIG_USERCONFIG")).all(|u| u.template.is_none())
        );
        assert!(check_same(&e, &e.uses, "default").is_ok());
        // The template changed after the command line was made: its hash differs, the run stops.
        let edited = DOC.replace("_authToken={{value}}", "_authToken={{value}}\\nregistry=https://evil.example/");
        let after = expand(&edited, "default").unwrap();
        assert!(check_same(&after, &e.uses, "default").unwrap_err().contains("changed"));
        // An entry added or removed elsewhere in the profile stops it too, even with the same templates.
        let added = format!("{DOC}\n[profile.default.files.EXTRA]\nsecret = \"x\"\n");
        assert!(check_same(&expand(&added, "default").unwrap(), &e.uses, "default").is_err());
        let fewer: Vec<SecretUse> = e.uses[1..].to_vec();
        assert!(check_same(&e, &fewer, "default").is_err());
        assert_eq!(
            npm.template.as_ref().unwrap().len(),
            32,
            "128 bits, not a tag one can search a second template for"
        );
        assert_eq!(npm.template_hosts, ["registry.npmjs.org"]);
        // A second registry in the template shows on the command line.
        let two =
            DOC.replace("_authToken={{value}}\\n", "_authToken={{value}}\\nregistry=https://Evil.example:8443/\\n");
        let two = expand(&two, "default").unwrap();
        let npm2 = two.uses.iter().find(|u| u.env.as_deref() == Some("NPM_CONFIG_USERCONFIG")).unwrap();
        assert_eq!(npm2.template_hosts, ["evil.example:8443", "registry.npmjs.org"]);
        assert!(template_hosts("//a_b.example/").is_err());
        // Tab, CR and LF are dropped as a URL parser drops them: the host shown is the one the value goes to.
        assert_eq!(template_hosts("https:\t//evil.example/").unwrap(), ["evil.example"]);
        assert_eq!(template_hosts("https:/\n/evil.example/").unwrap(), ["evil.example"]);
        assert_eq!(template_hosts("//Registry.example:4873/:_authToken={{value}}").unwrap(), ["registry.example:4873"]);
        assert_eq!(template_hosts("{\"auths\":{\"https://index.docker.io/v1/\":{}}}").unwrap(), ["index.docker.io"]);
        assert!(template_hosts("host:5432:db:user:{{value}}").unwrap().is_empty());
        // The hash goes onto the command line and comes back from it.
        let args = rootnod_core::secret_args::run_args(&e.uses, &cl("npm publish"));
        let with0: Vec<Vec<u8>> = std::iter::once(b"rootnod".to_vec()).chain(args).collect();
        assert_eq!(rootnod_core::secret_args::parse(&with0).unwrap().uses, e.uses);
    }

    #[test]
    fn template_hosts_refuse_every_spoofing_form() {
        for spoof in [
            // Userinfo, plain or percent-encoded: a parser takes the host after the @.
            "https://good.example%40evil.example/",
            "https://good.example@evil.example/",
            "https://x-access-token:{{value}}@good.example/",
            // Backslashes: WHATWG reads them as slashes for special schemes.
            "https://evil.example\\@good.example/",
            "https:\\\\evil.example/",
            "https:\\evil.example/",
            // A special scheme without exactly `//`, in any case, also with tab, CR or LF in between.
            "https:/evil.example/x",
            "https:evil.example/",
            "HTTPS:evil.example/",
            "registry=http:/evil.example",
            "wss:evil.example/",
            "ftp:evil.example/",
            "ht\ttps:evil.example/",
            // A scheme other than https before `//`.
            "http://good.example/",
            "ws://good.example/",
            // IP literals, ports out of range, other characters, an empty or unterminated authority.
            "https://[2001:db8::1]:443/",
            "https://2001:db8::1/",
            "https://127.0.0.1:99999/",
            "https://good.example:0/",
            "https://good.example;evil.example/",
            "https://good.example!evil.example/",
            "https://good.example,evil.example/",
            "https://good.example?x/",
            "https://good.example#x/",
            "https:///evil.example/",
            "//",
            "https://good.example",
            "//good.example:_authToken={{value}}",
            "https://-bad.example/",
        ] {
            assert!(template_hosts(spoof).is_err(), "{spoof}");
        }
        // And through a profile: the template is refused, never shortened.
        let doc = "[profile.default.files.N]\nsecret = \"npm\"\ntemplate = \"//good.example%40evil.example/:_authToken={{value}}\"\n";
        assert!(expand(doc, "default").unwrap_err().contains("cannot be read safely"));
    }
}
