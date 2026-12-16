//! Lightweight ecosystem helpers (`git-credential-latch`, `docker-credential-latch`,
//! `latch-browser-host`, `latch-approve-fido2`) speaking `latch-protocol` over Latch Unix
//! sockets and stdio NDJSON approval channels.

pub mod browser_host;
pub mod browser_manifest;
pub mod client;
pub mod docker;
pub mod fido2;
pub mod git;

#[cfg(test)]
pub(crate) mod test_util {
    use std::os::unix::fs::PermissionsExt as _;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU64, Ordering};

    static DIR_COUNTER: AtomicU64 = AtomicU64::new(0);

    /// Short-path temporary directory under `/tmp` so Unix socket paths stay well
    /// under macOS's 104-byte `sun_path` limit without extra crate dependencies.
    pub(crate) struct TestTempDir {
        path: PathBuf,
    }

    impl TestTempDir {
        pub(crate) fn new(prefix: &str) -> Result<Self, std::io::Error> {
            let seq = DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
            let pid = std::process::id();
            let path = PathBuf::from("/tmp").join(format!("lh-{prefix}-{pid}-{seq}"));
            let _ = std::fs::remove_dir_all(&path);
            std::fs::create_dir_all(&path)?;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700))?;
            Ok(Self { path })
        }

        pub(crate) fn path(&self) -> &Path {
            &self.path
        }
    }

    impl Drop for TestTempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }
}
