//! Native Messaging host manifests for `latch-browser-host` (`dev.latch.browser`).
//!
//! Chromium-family browsers (Chrome, Chromium, Brave, Edge) authorize callers through
//! `allowed_origins` (`chrome-extension://<id>/`, where `<id>` is 32 characters `a`-`p`).
//! Firefox authorizes callers through `allowed_extensions` (add-on IDs such as
//! `addon@example.org` or `{8-4-4-4-12 hex}`). Each manifest carries only the IDs its browser
//! can use, so `--browser all` never writes a Firefox add-on ID into a Chromium manifest or the
//! other way round.
//!
//! When `LATCH_ALLOWED_EXTENSION_ORIGINS` is unset, `latch-browser-host` relies on the browser
//! enforcing the manifest's allowlist, so these manifests are the only caller check.

use crate::browser_host::{BrowserHostError, NATIVE_HOST_NAME};
use serde::Serialize;
use std::io::{ErrorKind, Write};
use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};

/// File name of the installed manifest (`<host name>.json`).
pub const MANIFEST_FILE_NAME: &str = "dev.latch.browser.json";

/// A browser that loads per-user Native Messaging host manifests.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Browser {
    Chrome,
    Chromium,
    Brave,
    Edge,
    Firefox,
}

impl Browser {
    /// Every supported browser, in `--browser all` installation order.
    pub const ALL: [Self; 5] = [
        Self::Chrome,
        Self::Chromium,
        Self::Brave,
        Self::Edge,
        Self::Firefox,
    ];

    pub fn parse(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|b| b.name() == name)
    }

    pub const fn name(self) -> &'static str {
        match self {
            Self::Chrome => "chrome",
            Self::Chromium => "chromium",
            Self::Brave => "brave",
            Self::Edge => "edge",
            Self::Firefox => "firefox",
        }
    }

    const fn family(self) -> ExtensionFamily {
        match self {
            Self::Chrome | Self::Chromium | Self::Brave | Self::Edge => ExtensionFamily::Chromium,
            Self::Firefox => ExtensionFamily::Firefox,
        }
    }

    /// The per-user `NativeMessagingHosts` directory under `home`.
    pub fn manifest_dir(self, home: &Path, layout: ManifestLayout) -> PathBuf {
        match layout {
            ManifestLayout::Linux => home.join(match self {
                Self::Chrome => ".config/google-chrome/NativeMessagingHosts",
                Self::Chromium => ".config/chromium/NativeMessagingHosts",
                Self::Brave => ".config/BraveSoftware/Brave-Browser/NativeMessagingHosts",
                Self::Edge => ".config/microsoft-edge/NativeMessagingHosts",
                Self::Firefox => ".mozilla/native-messaging-hosts",
            }),
            ManifestLayout::MacOs => home.join("Library/Application Support").join(match self {
                Self::Chrome => "Google/Chrome/NativeMessagingHosts",
                Self::Chromium => "Chromium/NativeMessagingHosts",
                Self::Brave => "BraveSoftware/Brave-Browser/NativeMessagingHosts",
                Self::Edge => "Microsoft Edge/NativeMessagingHosts",
                Self::Firefox => "Mozilla/NativeMessagingHosts",
            }),
        }
    }
}

/// Which operating system's per-user manifest directories to use.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ManifestLayout {
    Linux,
    MacOs,
}

impl ManifestLayout {
    pub const fn current() -> Self {
        if cfg!(target_os = "macos") {
            Self::MacOs
        } else {
            Self::Linux
        }
    }
}

/// `--browser <name>` or `--browser all`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BrowserSelection {
    One(Browser),
    All,
}

impl BrowserSelection {
    pub fn parse(name: &str) -> Result<Self, BrowserHostError> {
        if name == "all" {
            return Ok(Self::All);
        }
        Browser::parse(name).map(Self::One).ok_or_else(|| {
            BrowserHostError::InvalidArgument(format!(
                "unsupported browser `{name}` (expected chrome, chromium, brave, edge, firefox, or all)"
            ))
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ExtensionFamily {
    Chromium,
    Firefox,
}

/// A validated extension identifier.
#[derive(Clone, Debug, PartialEq, Eq)]
enum ExtensionId {
    /// Bare 32-character `a`-`p` Chromium extension ID.
    Chromium(String),
    /// Firefox add-on ID (`name@domain` or `{uuid}`).
    Firefox(String),
}

impl ExtensionId {
    /// Accepts a Chromium ID (optionally as `chrome-extension://<id>/`) or a Firefox add-on ID.
    fn parse(raw: &str) -> Result<Self, BrowserHostError> {
        let trimmed = raw.trim();
        let chromium = trimmed
            .strip_prefix("chrome-extension://")
            .map(|rest| rest.strip_suffix('/').unwrap_or(rest))
            .unwrap_or(trimmed);
        if is_chromium_extension_id(chromium) {
            return Ok(Self::Chromium(chromium.to_owned()));
        }
        if is_firefox_addon_id(trimmed) {
            return Ok(Self::Firefox(trimmed.to_owned()));
        }
        Err(BrowserHostError::InvalidArgument(format!(
            "`{trimmed}` is neither a Chromium extension ID (32 characters a-p) nor a Firefox \
             add-on ID (`name@domain` or `{{uuid}}`)"
        )))
    }

    const fn family(&self) -> ExtensionFamily {
        match self {
            Self::Chromium(_) => ExtensionFamily::Chromium,
            Self::Firefox(_) => ExtensionFamily::Firefox,
        }
    }

    /// The manifest allowlist entry for this ID.
    fn allowlist_entry(&self) -> String {
        match self {
            Self::Chromium(id) => format!("chrome-extension://{id}/"),
            Self::Firefox(id) => id.clone(),
        }
    }
}

fn is_chromium_extension_id(id: &str) -> bool {
    id.len() == 32 && id.bytes().all(|b| (b'a'..=b'p').contains(&b))
}

/// Mozilla's add-on ID grammar: `{8-4-4-4-12 hex}` or `[A-Za-z0-9._-]*@[A-Za-z0-9._-]+`.
fn is_firefox_addon_id(id: &str) -> bool {
    if let Some(uuid) = id.strip_prefix('{').and_then(|s| s.strip_suffix('}')) {
        let groups: Vec<&str> = uuid.split('-').collect();
        return groups.len() == 5
            && groups
                .iter()
                .zip([8usize, 4, 4, 4, 12])
                .all(|(g, len)| g.len() == len && g.bytes().all(|b| b.is_ascii_hexdigit()));
    }
    let id_char = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-');
    match id.split_once('@') {
        Some((local, domain)) => {
            !domain.is_empty() && local.bytes().all(id_char) && domain.bytes().all(id_char)
        }
        None => false,
    }
}

#[derive(Serialize)]
struct NativeHostManifest {
    name: &'static str,
    description: &'static str,
    path: String,
    #[serde(rename = "type")]
    host_type: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    allowed_origins: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    allowed_extensions: Option<Vec<String>>,
}

fn parse_extension_ids(raw_ids: &[String]) -> Result<Vec<ExtensionId>, BrowserHostError> {
    if raw_ids.is_empty() {
        return Err(BrowserHostError::InvalidArgument(
            "at least one --extension-id <id> is required".to_owned(),
        ));
    }
    raw_ids.iter().map(|raw| ExtensionId::parse(raw)).collect()
}

fn require_absolute(binary_path: &Path) -> Result<String, BrowserHostError> {
    if !binary_path.is_absolute() {
        return Err(BrowserHostError::InvalidArgument(format!(
            "host executable path `{}` must be absolute",
            binary_path.display()
        )));
    }
    binary_path.to_str().map(str::to_owned).ok_or_else(|| {
        BrowserHostError::InvalidArgument("host executable path must be valid UTF-8".to_owned())
    })
}

fn render_manifest(
    browser: Browser,
    binary_path: &str,
    ids: &[&ExtensionId],
) -> Result<String, BrowserHostError> {
    let entries: Vec<String> = ids.iter().map(|id| id.allowlist_entry()).collect();
    let (allowed_origins, allowed_extensions) = match browser.family() {
        ExtensionFamily::Chromium => (Some(entries), None),
        ExtensionFamily::Firefox => (None, Some(entries)),
    };
    let manifest = NativeHostManifest {
        name: NATIVE_HOST_NAME,
        description: "Latch Native Messaging host",
        path: binary_path.to_owned(),
        host_type: "stdio",
        allowed_origins,
        allowed_extensions,
    };
    serde_json::to_string_pretty(&manifest)
        .map_err(|e| BrowserHostError::Framing(format!("manifest serialization failed: {e}")))
}

/// Builds the `dev.latch.browser` manifest JSON for one browser. Every extension ID must belong
/// to that browser's family, and `binary_path` must be absolute.
pub fn format_manifest(
    browser: Browser,
    binary_path: &Path,
    extension_ids: &[String],
) -> Result<String, BrowserHostError> {
    let path = require_absolute(binary_path)?;
    let ids = parse_extension_ids(extension_ids)?;
    if let Some(foreign) = ids.iter().find(|id| id.family() != browser.family()) {
        let expected = match browser.family() {
            ExtensionFamily::Chromium => "a Chromium extension ID (32 characters a-p)",
            ExtensionFamily::Firefox => "a Firefox add-on ID (`name@domain` or `{uuid}`)",
        };
        return Err(BrowserHostError::InvalidArgument(format!(
            "`{}` is not {expected}, which {} requires",
            foreign.allowlist_entry(),
            browser.name()
        )));
    }
    let refs: Vec<&ExtensionId> = ids.iter().collect();
    render_manifest(browser, &path, &refs)
}

/// One manifest to write (or remove) for `install-manifest`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ManifestTarget {
    pub browser: Browser,
    pub path: PathBuf,
    /// Manifest JSON; `None` for uninstall plans.
    pub json: Option<String>,
}

/// Plans manifest installation. For `all`, Chromium extension IDs go to every Chromium-family
/// browser and Firefox add-on IDs go to Firefox; families without IDs are skipped.
pub fn plan_install(
    selection: BrowserSelection,
    binary_path: &Path,
    extension_ids: &[String],
    home: &Path,
    layout: ManifestLayout,
) -> Result<Vec<ManifestTarget>, BrowserHostError> {
    let target = |browser: Browser, json: String| ManifestTarget {
        browser,
        path: browser.manifest_dir(home, layout).join(MANIFEST_FILE_NAME),
        json: Some(json),
    };
    match selection {
        BrowserSelection::One(browser) => Ok(vec![target(
            browser,
            format_manifest(browser, binary_path, extension_ids)?,
        )]),
        BrowserSelection::All => {
            let path = require_absolute(binary_path)?;
            let ids = parse_extension_ids(extension_ids)?;
            let mut targets = Vec::new();
            for browser in Browser::ALL {
                let family_ids: Vec<&ExtensionId> = ids
                    .iter()
                    .filter(|id| id.family() == browser.family())
                    .collect();
                if !family_ids.is_empty() {
                    targets.push(target(
                        browser,
                        render_manifest(browser, &path, &family_ids)?,
                    ));
                }
            }
            Ok(targets)
        }
    }
}

/// Plans manifest removal for the selected browsers.
pub fn plan_uninstall(
    selection: BrowserSelection,
    home: &Path,
    layout: ManifestLayout,
) -> Vec<ManifestTarget> {
    let browsers = match selection {
        BrowserSelection::One(browser) => vec![browser],
        BrowserSelection::All => Browser::ALL.to_vec(),
    };
    browsers
        .into_iter()
        .map(|browser| ManifestTarget {
            browser,
            path: browser.manifest_dir(home, layout).join(MANIFEST_FILE_NAME),
            json: None,
        })
        .collect()
}

/// Options for `latch-browser-host install-manifest`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InstallManifestArgs {
    pub browser: BrowserSelection,
    pub extension_ids: Vec<String>,
    pub binary_path: Option<PathBuf>,
    pub dry_run: bool,
    pub uninstall: bool,
}

/// Parses the arguments after `install-manifest`. Returns `None` for `--help`.
pub fn parse_install_manifest_args(
    args: &[String],
) -> Result<Option<InstallManifestArgs>, BrowserHostError> {
    let invalid = |msg: String| BrowserHostError::InvalidArgument(msg);
    let mut browser = None;
    let mut extension_ids = Vec::new();
    let mut binary_path = None;
    let mut dry_run = false;
    let mut uninstall = false;
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        let (name, inline) = match arg.split_once('=') {
            Some((name, value)) if name.starts_with("--") => (name, Some(value)),
            Some(_) | None => (arg.as_str(), None),
        };
        let mut value = || -> Result<&str, BrowserHostError> {
            let value = match inline {
                Some(value) => value,
                None => iter
                    .next()
                    .map(String::as_str)
                    .ok_or_else(|| invalid(format!("{name} requires a value")))?,
            };
            if value.trim().is_empty() {
                return Err(invalid(format!("{name} must not be empty")));
            }
            Ok(value)
        };
        match name {
            "--help" | "-h" => return Ok(None),
            "--browser" => browser = Some(BrowserSelection::parse(value()?)?),
            "--extension-id" => extension_ids.push(value()?.to_owned()),
            "--path" => binary_path = Some(PathBuf::from(value()?)),
            "--dry-run" | "--uninstall" if inline.is_some() => {
                return Err(invalid(format!("{name} does not take a value")));
            }
            "--dry-run" => dry_run = true,
            "--uninstall" => uninstall = true,
            other => return Err(invalid(format!("unexpected argument `{other}`"))),
        }
    }
    let browser = browser.ok_or_else(|| {
        invalid(
            "install-manifest requires --browser chrome|chromium|brave|edge|firefox|all".to_owned(),
        )
    })?;
    if !uninstall && extension_ids.is_empty() {
        return Err(invalid(
            "install-manifest requires at least one --extension-id <id>".to_owned(),
        ));
    }
    Ok(Some(InstallManifestArgs {
        browser,
        extension_ids,
        binary_path,
        dry_run,
        uninstall,
    }))
}

/// Replaces `path` atomically with `contents` (mode 0644), creating its directory.
fn write_manifest(path: &Path, contents: &str) -> Result<(), BrowserHostError> {
    let dir = path.parent().ok_or_else(|| {
        BrowserHostError::InvalidArgument(format!("invalid manifest path `{}`", path.display()))
    })?;
    std::fs::create_dir_all(dir)?;
    let tmp = dir.join(format!(".{MANIFEST_FILE_NAME}.tmp-{}", std::process::id()));
    let written = (|| -> std::io::Result<()> {
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o644)
            .open(&tmp)?;
        file.write_all(contents.as_bytes())?;
        file.write_all(b"\n")?;
        file.set_permissions(std::fs::Permissions::from_mode(0o644))?;
        file.sync_all()?;
        std::fs::rename(&tmp, path)
    })();
    if written.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    written.map_err(BrowserHostError::Io)
}

/// Runs `install-manifest`: installs, uninstalls, or (with `--dry-run`) only reports manifests
/// under `home`. `binary_path` is the host executable recorded in installed manifests.
pub fn run_install_manifest<W: Write>(
    args: &InstallManifestArgs,
    binary_path: &Path,
    home: &Path,
    layout: ManifestLayout,
    out: &mut W,
) -> Result<(), BrowserHostError> {
    if args.uninstall {
        for target in plan_uninstall(args.browser, home, layout) {
            let name = target.browser.name();
            let path = target.path.display();
            if args.dry_run {
                writeln!(out, "would remove {name} manifest {path}")?;
                continue;
            }
            match std::fs::remove_file(&target.path) {
                Ok(()) => writeln!(out, "removed {name} manifest {path}")?,
                Err(err) if err.kind() == ErrorKind::NotFound => {
                    writeln!(out, "{name} manifest not installed at {path}")?;
                }
                Err(err) => return Err(BrowserHostError::Io(err)),
            }
        }
        return Ok(());
    }

    let targets = plan_install(args.browser, binary_path, &args.extension_ids, home, layout)?;
    for target in targets {
        let name = target.browser.name();
        let path = target.path.display();
        let json = target.json.unwrap_or_default();
        if args.dry_run {
            writeln!(out, "would write {name} manifest {path}:\n{json}")?;
        } else {
            write_manifest(&target.path, &json)?;
            writeln!(out, "wrote {name} manifest {path}")?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_util::TestTempDir;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    const CHROME_ID: &str = "abcdefghijklmnopabcdefghijklmnop";
    const OTHER_CHROME_ID: &str = "ponmlkjihgfedcbaponmlkjihgfedcba";
    const FIREFOX_ID: &str = "deadbolt@example.org";
    const FIREFOX_UUID: &str = "{6f8b2a3c-1d4e-4f5a-9b7c-0d1e2f3a4b5c}";
    const HOST: &str = "/usr/local/bin/latch-browser-host";

    fn ids(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn chromium_family_manifests_use_allowed_origins() -> TestResult {
        for browser in [
            Browser::Chrome,
            Browser::Chromium,
            Browser::Brave,
            Browser::Edge,
        ] {
            let json = format_manifest(
                browser,
                Path::new(HOST),
                &ids(&[CHROME_ID, &format!("chrome-extension://{OTHER_CHROME_ID}/")]),
            )?;
            let parsed: serde_json::Value = serde_json::from_str(&json)?;
            assert_eq!(
                parsed,
                serde_json::json!({
                    "name": "dev.latch.browser",
                    "description": "Latch Native Messaging host",
                    "path": HOST,
                    "type": "stdio",
                    "allowed_origins": [
                        format!("chrome-extension://{CHROME_ID}/"),
                        format!("chrome-extension://{OTHER_CHROME_ID}/"),
                    ],
                })
            );
        }
        Ok(())
    }

    #[test]
    fn firefox_manifest_uses_allowed_extensions() -> TestResult {
        let json = format_manifest(
            Browser::Firefox,
            Path::new(HOST),
            &ids(&[FIREFOX_ID, FIREFOX_UUID]),
        )?;
        let parsed: serde_json::Value = serde_json::from_str(&json)?;
        assert_eq!(
            parsed,
            serde_json::json!({
                "name": "dev.latch.browser",
                "description": "Latch Native Messaging host",
                "path": HOST,
                "type": "stdio",
                "allowed_extensions": [FIREFOX_ID, FIREFOX_UUID],
            })
        );
        Ok(())
    }

    #[test]
    fn manifests_reject_relative_paths_and_cross_family_or_malformed_ids() {
        for relative in ["./relative", "relative/bin", "latch-browser-host", ""] {
            assert!(matches!(
                format_manifest(Browser::Chrome, Path::new(relative), &ids(&[CHROME_ID])),
                Err(BrowserHostError::InvalidArgument(msg)) if msg.contains("absolute")
            ));
        }
        assert!(format_manifest(Browser::Chrome, Path::new(HOST), &[]).is_err());
        assert!(format_manifest(Browser::Chrome, Path::new(HOST), &ids(&[FIREFOX_ID])).is_err());
        assert!(format_manifest(Browser::Firefox, Path::new(HOST), &ids(&[CHROME_ID])).is_err());
        for bad in [
            "abcdefghijklmnopabcdefghijklmnoq",
            "abcdefghijklmnop",
            "ABCDEFGHIJKLMNOPABCDEFGHIJKLMNOP",
            "chrome-extension://abc/def/",
            "not an id",
            "@",
            "addon@example.org/",
            "addon@",
            "{6f8b2a3c-1d4e-4f5a-9b7c}",
            "{zzzzzzzz-1d4e-4f5a-9b7c-0d1e2f3a4b5c}",
            "evil@exa mple.org",
        ] {
            assert!(
                format_manifest(Browser::Chrome, Path::new(HOST), &ids(&[bad])).is_err()
                    && format_manifest(Browser::Firefox, Path::new(HOST), &ids(&[bad])).is_err(),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn manifest_directories_match_upstream_per_user_locations() {
        let home = Path::new("/home/a");
        let linux: Vec<PathBuf> = Browser::ALL
            .iter()
            .map(|b| b.manifest_dir(home, ManifestLayout::Linux))
            .collect();
        assert_eq!(
            linux,
            [
                "/home/a/.config/google-chrome/NativeMessagingHosts",
                "/home/a/.config/chromium/NativeMessagingHosts",
                "/home/a/.config/BraveSoftware/Brave-Browser/NativeMessagingHosts",
                "/home/a/.config/microsoft-edge/NativeMessagingHosts",
                "/home/a/.mozilla/native-messaging-hosts",
            ]
            .map(PathBuf::from)
        );
        let mac = Path::new("/Users/a/Library/Application Support");
        let macos: Vec<PathBuf> = Browser::ALL
            .iter()
            .map(|b| b.manifest_dir(Path::new("/Users/a"), ManifestLayout::MacOs))
            .collect();
        assert_eq!(
            macos,
            [
                "Google/Chrome/NativeMessagingHosts",
                "Chromium/NativeMessagingHosts",
                "BraveSoftware/Brave-Browser/NativeMessagingHosts",
                "Microsoft Edge/NativeMessagingHosts",
                "Mozilla/NativeMessagingHosts",
            ]
            .map(|suffix| mac.join(suffix))
        );
    }

    #[test]
    fn install_all_routes_each_id_family_to_matching_browsers() -> TestResult {
        let home = Path::new("/home/a");
        let plan = plan_install(
            BrowserSelection::All,
            Path::new(HOST),
            &ids(&[CHROME_ID, FIREFOX_ID]),
            home,
            ManifestLayout::Linux,
        )?;
        assert_eq!(
            plan.iter().map(|t| t.browser).collect::<Vec<_>>(),
            Browser::ALL.to_vec()
        );
        for target in &plan {
            let parsed: serde_json::Value =
                serde_json::from_str(target.json.as_deref().ok_or("missing json")?)?;
            if target.browser == Browser::Firefox {
                assert_eq!(
                    parsed["allowed_extensions"],
                    serde_json::json!([FIREFOX_ID])
                );
                assert!(parsed.get("allowed_origins").is_none());
            } else {
                assert_eq!(
                    parsed["allowed_origins"],
                    serde_json::json!([format!("chrome-extension://{CHROME_ID}/")])
                );
                assert!(parsed.get("allowed_extensions").is_none());
            }
        }

        let chrome_only = plan_install(
            BrowserSelection::All,
            Path::new(HOST),
            &ids(&[CHROME_ID]),
            home,
            ManifestLayout::Linux,
        )?;
        assert_eq!(
            chrome_only.iter().map(|t| t.browser).collect::<Vec<_>>(),
            vec![
                Browser::Chrome,
                Browser::Chromium,
                Browser::Brave,
                Browser::Edge
            ]
        );
        let firefox_only = plan_install(
            BrowserSelection::All,
            Path::new(HOST),
            &ids(&[FIREFOX_UUID]),
            home,
            ManifestLayout::Linux,
        )?;
        assert_eq!(
            firefox_only.iter().map(|t| t.browser).collect::<Vec<_>>(),
            vec![Browser::Firefox]
        );
        assert!(
            plan_install(
                BrowserSelection::All,
                Path::new("./relative"),
                &ids(&[CHROME_ID]),
                home,
                ManifestLayout::Linux,
            )
            .is_err()
        );
        assert!(
            plan_install(
                BrowserSelection::All,
                Path::new(HOST),
                &ids(&[CHROME_ID, "bogus"]),
                home,
                ManifestLayout::Linux,
            )
            .is_err()
        );
        Ok(())
    }

    #[test]
    fn install_manifest_arg_parsing() -> TestResult {
        let parsed = parse_install_manifest_args(&ids(&[
            "--browser",
            "all",
            "--extension-id",
            CHROME_ID,
            "--extension-id=deadbolt@example.org",
            "--path",
            HOST,
            "--dry-run",
        ]))?
        .ok_or("expected args")?;
        assert_eq!(
            parsed,
            InstallManifestArgs {
                browser: BrowserSelection::All,
                extension_ids: ids(&[CHROME_ID, FIREFOX_ID]),
                binary_path: Some(PathBuf::from(HOST)),
                dry_run: true,
                uninstall: false,
            }
        );
        let uninstall = parse_install_manifest_args(&ids(&["--browser=firefox", "--uninstall"]))?
            .ok_or("expected args")?;
        assert_eq!(uninstall.browser, BrowserSelection::One(Browser::Firefox));
        assert!(uninstall.uninstall && uninstall.extension_ids.is_empty());
        assert_eq!(parse_install_manifest_args(&ids(&["--help"]))?, None);
        for bad in [
            vec![],
            vec!["--extension-id", CHROME_ID],
            vec!["--browser", "safari", "--extension-id", CHROME_ID],
            vec!["--browser", "chrome"],
            vec!["--browser", "chrome", "--extension-id"],
            vec![
                "--browser",
                "chrome",
                "--extension-id",
                CHROME_ID,
                "--dry-run=1",
            ],
            vec![
                "--browser",
                "chrome",
                "--extension-id",
                CHROME_ID,
                "--bogus",
            ],
        ] {
            assert!(parse_install_manifest_args(&ids(&bad)).is_err(), "{bad:?}");
        }
        Ok(())
    }

    #[test]
    fn dry_run_reports_without_touching_the_filesystem() -> TestResult {
        let home = TestTempDir::new("bm-dry")?;
        let args = InstallManifestArgs {
            browser: BrowserSelection::All,
            extension_ids: ids(&[CHROME_ID, FIREFOX_ID]),
            binary_path: None,
            dry_run: true,
            uninstall: false,
        };
        let mut out = Vec::new();
        run_install_manifest(
            &args,
            Path::new(HOST),
            home.path(),
            ManifestLayout::Linux,
            &mut out,
        )?;
        let report = String::from_utf8(out)?;
        assert_eq!(report.matches("would write ").count(), 5);
        assert!(report.contains(&format!(
            "would write firefox manifest {}/.mozilla/native-messaging-hosts/dev.latch.browser.json",
            home.path().display()
        )));
        assert!(report.contains("\"allowed_extensions\""));
        assert_eq!(std::fs::read_dir(home.path())?.count(), 0);

        let mut out = Vec::new();
        run_install_manifest(
            &InstallManifestArgs {
                uninstall: true,
                ..args
            },
            Path::new(HOST),
            home.path(),
            ManifestLayout::Linux,
            &mut out,
        )?;
        assert_eq!(String::from_utf8(out)?.matches("would remove ").count(), 5);
        Ok(())
    }

    #[test]
    fn install_and_uninstall_into_a_temporary_home() -> TestResult {
        let home = TestTempDir::new("bm-install")?;
        for layout in [ManifestLayout::Linux, ManifestLayout::MacOs] {
            let args = InstallManifestArgs {
                browser: BrowserSelection::All,
                extension_ids: ids(&[CHROME_ID, FIREFOX_ID]),
                binary_path: None,
                dry_run: false,
                uninstall: false,
            };
            let mut out = Vec::new();
            run_install_manifest(&args, Path::new(HOST), home.path(), layout, &mut out)?;
            assert_eq!(String::from_utf8(out)?.matches("wrote ").count(), 5);
            for browser in Browser::ALL {
                let dir = browser.manifest_dir(home.path(), layout);
                let path = dir.join(MANIFEST_FILE_NAME);
                let parsed: serde_json::Value =
                    serde_json::from_str(&std::fs::read_to_string(&path)?)?;
                assert_eq!(parsed["name"], "dev.latch.browser");
                assert_eq!(parsed["path"], HOST);
                assert_eq!(
                    std::fs::metadata(&path)?.permissions().mode() & 0o777,
                    0o644
                );
                // Only the manifest remains; no temporary files are left behind.
                assert_eq!(std::fs::read_dir(&dir)?.count(), 1);
            }

            // Reinstalling replaces the manifest in place.
            let reinstall = InstallManifestArgs {
                browser: BrowserSelection::One(Browser::Chrome),
                extension_ids: ids(&[OTHER_CHROME_ID]),
                ..args.clone()
            };
            run_install_manifest(
                &reinstall,
                Path::new("/opt/latch/bin/latch-browser-host"),
                home.path(),
                layout,
                &mut Vec::new(),
            )?;
            let chrome = Browser::Chrome
                .manifest_dir(home.path(), layout)
                .join(MANIFEST_FILE_NAME);
            let parsed: serde_json::Value =
                serde_json::from_str(&std::fs::read_to_string(&chrome)?)?;
            assert_eq!(parsed["path"], "/opt/latch/bin/latch-browser-host");
            assert_eq!(
                parsed["allowed_origins"],
                serde_json::json!([format!("chrome-extension://{OTHER_CHROME_ID}/")])
            );

            let mut out = Vec::new();
            run_install_manifest(
                &InstallManifestArgs {
                    browser: BrowserSelection::One(Browser::Firefox),
                    extension_ids: Vec::new(),
                    uninstall: true,
                    ..args.clone()
                },
                Path::new(HOST),
                home.path(),
                layout,
                &mut out,
            )?;
            assert!(String::from_utf8(out)?.contains("removed firefox manifest"));
            assert!(
                !Browser::Firefox
                    .manifest_dir(home.path(), layout)
                    .join(MANIFEST_FILE_NAME)
                    .exists()
            );
            assert!(chrome.exists());

            let mut out = Vec::new();
            run_install_manifest(
                &InstallManifestArgs {
                    uninstall: true,
                    ..args
                },
                Path::new(HOST),
                home.path(),
                layout,
                &mut out,
            )?;
            let report = String::from_utf8(out)?;
            assert_eq!(report.matches("removed ").count(), 4);
            assert!(report.contains("firefox manifest not installed"));
            for browser in Browser::ALL {
                assert!(
                    !browser
                        .manifest_dir(home.path(), layout)
                        .join(MANIFEST_FILE_NAME)
                        .exists()
                );
            }
        }
        Ok(())
    }
}
