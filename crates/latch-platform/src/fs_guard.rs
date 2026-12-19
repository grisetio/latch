use crate::PlatformError;
use std::os::unix::fs::MetadataExt as _;
use std::path::Path;

pub fn verify_root_owned_dir(
    dir: &Path,
    allow_non_root_in_test: bool,
) -> Result<(), PlatformError> {
    let meta = std::fs::symlink_metadata(dir).map_err(|e| PlatformError::InsecurePath {
        path: dir.display().to_string(),
        reason: format!("cannot stat key directory: {e}"),
    })?;
    if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
        return Err(PlatformError::InsecurePath {
            path: dir.display().to_string(),
            reason: "path must be a real directory, not a symlink or file".to_owned(),
        });
    }
    let mode = meta.mode() & 0o7777;
    if mode & 0o022 != 0 {
        return Err(PlatformError::InsecurePath {
            path: dir.display().to_string(),
            reason: format!("directory mode {mode:04o} is group/world writable"),
        });
    }
    if !allow_non_root_in_test {
        if meta.uid() != 0 {
            return Err(PlatformError::InsecurePath {
                path: dir.display().to_string(),
                reason: format!(
                    "directory is owned by uid {}, expected root (0)",
                    meta.uid()
                ),
            });
        }
        for ancestor in dir.ancestors().skip(1) {
            if ancestor.as_os_str().is_empty() {
                break;
            }
            let ameta =
                std::fs::symlink_metadata(ancestor).map_err(|e| PlatformError::InsecurePath {
                    path: ancestor.display().to_string(),
                    reason: format!("cannot stat ancestor directory: {e}"),
                })?;
            let amode = ameta.mode() & 0o7777;
            if amode & 0o022 != 0 {
                return Err(PlatformError::InsecurePath {
                    path: ancestor.display().to_string(),
                    reason: format!("ancestor directory mode {amode:04o} is group/world writable"),
                });
            }
        }
    }

    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if !name_str.ends_with(".json") || name_str.starts_with('.') {
            continue;
        }
        let fmeta = std::fs::symlink_metadata(&path)?;
        if fmeta.file_type().is_symlink() || !fmeta.file_type().is_file() {
            return Err(PlatformError::InsecurePath {
                path: path.display().to_string(),
                reason: "enrolled key entry must be a regular file, not a symlink".to_owned(),
            });
        }
        let fmode = fmeta.mode() & 0o7777;
        if fmode & 0o022 != 0 {
            return Err(PlatformError::InsecurePath {
                path: path.display().to_string(),
                reason: format!("key file mode {fmode:04o} is group/world writable"),
            });
        }
        if !allow_non_root_in_test && fmeta.uid() != 0 {
            return Err(PlatformError::InsecurePath {
                path: path.display().to_string(),
                reason: format!("key file owned by uid {}, expected root (0)", fmeta.uid()),
            });
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt as _;

    #[test]
    fn enforces_permissions_symlink_and_root_check() -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        let key_dir = dir.path().join("keys");
        std::fs::create_dir(&key_dir)?;
        std::fs::set_permissions(&key_dir, std::fs::Permissions::from_mode(0o755))?;
        let key_file = key_dir.join("test.json");
        std::fs::write(&key_file, b"{}")?;
        std::fs::set_permissions(&key_file, std::fs::Permissions::from_mode(0o644))?;

        assert!(
            verify_root_owned_dir(&key_dir, true).is_ok(),
            "Test mode allows non-root ownership when permissions are tight"
        );

        if crate::current_uid() != 0 {
            assert!(verify_root_owned_dir(&key_dir, false).is_err());
        }

        std::fs::set_permissions(&key_file, std::fs::Permissions::from_mode(0o666))?;
        assert!(verify_root_owned_dir(&key_dir, true).is_err());
        std::fs::set_permissions(&key_file, std::fs::Permissions::from_mode(0o644))?;

        let link = dir.path().join("keys-link");
        std::os::unix::fs::symlink(&key_dir, &link)?;
        assert!(verify_root_owned_dir(&link, true).is_err());
        Ok(())
    }
}
