//! Unix domain socket peer identity (`LOCAL_PEERCRED`/`LOCAL_PEERPID`/`LOCAL_PEERTOKEN` on macOS,
//! `SO_PEERCRED` on Linux) and socket file permissions.

use crate::PlatformError;
use std::ffi::CString;
use std::io::{BufRead as _, IsTerminal as _, Write as _};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{FileTypeExt as _, MetadataExt as _, PermissionsExt as _, chown};
use std::os::unix::net::UnixListener as StdUnixListener;
use std::path::{Path, PathBuf};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeerIdentity {
    pub uid: u32,
    pub gid: u32,
    pub pid: Option<u32>,
    pub audit_token_bytes: Option<[u8; 32]>,
}

pub fn current_uid() -> u32 {
    #[expect(unsafe_code, reason = "geteuid is a trivial infallible POSIX getter")]
    let uid = unsafe { libc::geteuid() };
    uid
}

pub fn current_gid() -> u32 {
    #[expect(unsafe_code, reason = "getegid is a trivial infallible POSIX getter")]
    let gid = unsafe { libc::getegid() };
    gid
}

pub fn set_socket_permissions(path: &Path, mode: u32) -> Result<(), PlatformError> {
    let perms = std::fs::Permissions::from_mode(mode);
    std::fs::set_permissions(path, perms)?;
    Ok(())
}

/// Resolves a group name or numeric GID string to a POSIX `gid_t` (`u32`).
pub fn resolve_group_gid(group: &str) -> Result<u32, PlatformError> {
    let trimmed = group.trim();
    if trimmed.is_empty() {
        return Err(PlatformError::Unseal(
            "group name must not be empty".to_owned(),
        ));
    }
    if let Ok(gid) = trimmed.parse::<u32>() {
        return Ok(gid);
    }
    let c_name = CString::new(trimmed)
        .map_err(|_| PlatformError::Unseal("group name contains interior NUL".to_owned()))?;
    #[expect(
        unsafe_code,
        reason = "getgrnam_r resolves a POSIX group name safely into caller buffer"
    )]
    unsafe {
        let mut grp: libc::group = std::mem::zeroed();
        let mut buf = vec![0u8; 4096];
        let mut result: *mut libc::group = std::ptr::null_mut();
        let rc = libc::getgrnam_r(
            c_name.as_ptr(),
            &mut grp,
            buf.as_mut_ptr().cast::<libc::c_char>(),
            buf.len(),
            &mut result,
        );
        if rc != 0 {
            return Err(PlatformError::OsCall {
                op: "getgrnam_r",
                source: std::io::Error::from_raw_os_error(rc),
            });
        }
        if result.is_null() {
            return Err(PlatformError::Unseal(format!("unknown group `{trimmed}`")));
        }
        Ok(grp.gr_gid)
    }
}

/// Changes the group ownership of `path` to `gid` while leaving owner UID unchanged.
pub fn chown_socket_group(path: &Path, gid: u32) -> Result<(), PlatformError> {
    chown(path, None, Some(gid))?;
    Ok(())
}

/// Ensures `dir` exists with mode `0700` (private) or `0750` (when `group_gid` is set),
/// optionally chowning the directory's group as well.
pub fn ensure_socket_dir(dir: &Path, group_gid: Option<u32>) -> Result<(), PlatformError> {
    if !dir.exists() {
        std::fs::create_dir_all(dir)?;
    }
    let meta = std::fs::symlink_metadata(dir)?;
    if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
        return Err(PlatformError::InsecurePath {
            path: dir.display().to_string(),
            reason: "socket directory must be a real directory, not a symlink".to_owned(),
        });
    }
    if meta.uid() == current_uid() {
        let dir_mode = if group_gid.is_some() { 0o750 } else { 0o700 };
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(dir_mode))?;
        if let Some(gid) = group_gid {
            let _ = chown(dir, None, Some(gid));
        }
    }
    Ok(())
}

/// Binds a Unix domain listener without exposing default-umask permissions before `chmod`/`chown`.
/// Stages the socket inside a private `0700` subdirectory when path length permits, sets mode and
/// optional group ownership, then atomically renames the socket into place.
pub fn bind_unix_socket_secure(
    path: &Path,
    mode: u32,
    group_gid: Option<u32>,
) -> Result<StdUnixListener, PlatformError> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    ensure_socket_dir(parent, group_gid)?;

    if let Ok(meta) = std::fs::symlink_metadata(path)
        && (meta.file_type().is_socket() || meta.file_type().is_symlink())
    {
        let _ = std::fs::remove_file(path);
    }

    let rand_suffix = latch_crypto::random_bytes::<4>()
        .map(hex::encode)
        .unwrap_or_else(|_| format!("{}", std::process::id()));
    let stage_dir: PathBuf = parent.join(format!(".s{rand_suffix}"));
    let stage_sock = stage_dir.join("s");

    // macOS sun_path limit is 104 bytes; use staging dir whenever the staged path fits safely.
    if stage_sock.as_os_str().len() < 96 && std::fs::create_dir(&stage_dir).is_ok() {
        let _ = std::fs::set_permissions(&stage_dir, std::fs::Permissions::from_mode(0o700));
        let bind_res = StdUnixListener::bind(&stage_sock);
        match bind_res {
            Ok(listener) => {
                let setup_res = (|| -> Result<(), PlatformError> {
                    if let Some(gid) = group_gid {
                        chown_socket_group(&stage_sock, gid)?;
                    }
                    set_socket_permissions(&stage_sock, mode)?;
                    std::fs::rename(&stage_sock, path)?;
                    Ok(())
                })();
                let _ = std::fs::remove_dir_all(&stage_dir);
                setup_res?;
                listener.set_nonblocking(true)?;
                return Ok(listener);
            }
            Err(_) => {
                let _ = std::fs::remove_dir_all(&stage_dir);
            }
        }
    }

    let listener = StdUnixListener::bind(path)?;
    if let Some(gid) = group_gid {
        chown_socket_group(path, gid)?;
    }
    set_socket_permissions(path, mode)?;
    listener.set_nonblocking(true)?;
    Ok(listener)
}

/// Verifies that `path` is a real Unix socket (not a symlink) owned by `expected_uid`.
pub fn verify_socket_owner(path: &Path, expected_uid: u32) -> Result<(), PlatformError> {
    let meta = std::fs::symlink_metadata(path).map_err(|e| PlatformError::InsecurePath {
        path: path.display().to_string(),
        reason: format!("cannot stat socket: {e}"),
    })?;
    if meta.file_type().is_symlink() || !meta.file_type().is_socket() {
        return Err(PlatformError::InsecurePath {
            path: path.display().to_string(),
            reason: "target is not a real Unix socket".to_owned(),
        });
    }
    if meta.uid() != expected_uid {
        return Err(PlatformError::InsecurePath {
            path: path.display().to_string(),
            reason: format!(
                "socket is owned by uid {}, expected uid {expected_uid}",
                meta.uid()
            ),
        });
    }
    Ok(())
}

struct TermiosEchoGuard {
    fd: libc::c_int,
    original: libc::termios,
}

impl Drop for TermiosEchoGuard {
    fn drop(&mut self) {
        #[expect(
            unsafe_code,
            reason = "restores original terminal echo settings on drop"
        )]
        unsafe {
            let _ = libc::tcsetattr(self.fd, libc::TCSANOW, &self.original);
        }
    }
}

/// Reads a secret passphrase from stdin without echoing when attached to a TTY.
pub fn read_secret_line(prompt: &str) -> Result<String, PlatformError> {
    let stdin = std::io::stdin();
    let is_tty = stdin.is_terminal();
    let _guard = if is_tty {
        let mut stderr = std::io::stderr();
        let _ = write!(stderr, "{prompt}");
        let _ = stderr.flush();

        let fd = stdin.as_raw_fd();
        #[expect(
            unsafe_code,
            reason = "tcgetattr/tcsetattr disables TTY echo while reading a passphrase"
        )]
        let guard = unsafe {
            let mut orig: libc::termios = std::mem::zeroed();
            if libc::tcgetattr(fd, &mut orig) != 0 {
                return Err(PlatformError::OsCall {
                    op: "tcgetattr",
                    source: std::io::Error::last_os_error(),
                });
            }
            let mut no_echo = orig;
            no_echo.c_lflag &= !libc::ECHO;
            if libc::tcsetattr(fd, libc::TCSANOW, &no_echo) != 0 {
                return Err(PlatformError::OsCall {
                    op: "tcsetattr",
                    source: std::io::Error::last_os_error(),
                });
            }
            TermiosEchoGuard { fd, original: orig }
        };
        Some(guard)
    } else {
        None
    };

    let mut line = String::new();
    let mut handle = stdin.lock();
    handle.read_line(&mut line)?;
    if is_tty {
        let _ = writeln!(std::io::stderr());
    }
    while line.ends_with('\n') || line.ends_with('\r') {
        line.pop();
    }
    Ok(line)
}

/// Extracts OS-verified peer credentials from a connected Unix domain socket.
pub fn peer_identity(stream: &impl AsRawFd) -> Result<PeerIdentity, PlatformError> {
    peer_identity_raw(stream.as_raw_fd())
}

#[cfg(target_os = "macos")]
fn peer_identity_raw(fd: std::os::fd::RawFd) -> Result<PeerIdentity, PlatformError> {
    const SOL_LOCAL: libc::c_int = 0;
    const LOCAL_PEERCRED: libc::c_int = 0x001;
    const LOCAL_PEERPID: libc::c_int = 0x002;
    const LOCAL_PEERTOKEN: libc::c_int = 0x006;

    #[expect(
        unsafe_code,
        reason = "getsockopt(LOCAL_PEERCRED/LOCAL_PEERPID/LOCAL_PEERTOKEN) reads kernel-populated structs"
    )]
    unsafe {
        let mut cred: libc::xucred = std::mem::zeroed();
        let mut cred_len = std::mem::size_of::<libc::xucred>() as libc::socklen_t;
        let rc = libc::getsockopt(
            fd,
            SOL_LOCAL,
            LOCAL_PEERCRED,
            (&mut cred as *mut libc::xucred).cast::<libc::c_void>(),
            &mut cred_len,
        );
        if rc != 0 {
            return Err(PlatformError::OsCall {
                op: "getsockopt(LOCAL_PEERCRED)",
                source: std::io::Error::last_os_error(),
            });
        }
        let gid = if cred.cr_ngroups > 0 {
            cred.cr_groups[0]
        } else {
            0
        };

        let mut pid: libc::pid_t = 0;
        let mut pid_len = std::mem::size_of::<libc::pid_t>() as libc::socklen_t;
        let pid_rc = libc::getsockopt(
            fd,
            SOL_LOCAL,
            LOCAL_PEERPID,
            (&mut pid as *mut libc::pid_t).cast::<libc::c_void>(),
            &mut pid_len,
        );
        let pid_opt = if pid_rc == 0 {
            u32::try_from(pid).ok()
        } else {
            None
        };

        let mut audit_token = [0u8; 32];
        let mut token_len = audit_token.len() as libc::socklen_t;
        let tok_rc = libc::getsockopt(
            fd,
            SOL_LOCAL,
            LOCAL_PEERTOKEN,
            audit_token.as_mut_ptr().cast::<libc::c_void>(),
            &mut token_len,
        );
        let token_opt = if tok_rc == 0 && token_len as usize == audit_token.len() {
            Some(audit_token)
        } else {
            None
        };

        Ok(PeerIdentity {
            uid: cred.cr_uid,
            gid,
            pid: pid_opt,
            audit_token_bytes: token_opt,
        })
    }
}

#[cfg(target_os = "linux")]
fn peer_identity_raw(fd: std::os::fd::RawFd) -> Result<PeerIdentity, PlatformError> {
    #[expect(
        unsafe_code,
        reason = "getsockopt(SO_PEERCRED) reads kernel-populated libc::ucred struct"
    )]
    unsafe {
        let mut cred: libc::ucred = std::mem::zeroed();
        let mut cred_len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
        let rc = libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&mut cred as *mut libc::ucred).cast::<libc::c_void>(),
            &mut cred_len,
        );
        if rc != 0 {
            return Err(PlatformError::OsCall {
                op: "getsockopt(SO_PEERCRED)",
                source: std::io::Error::last_os_error(),
            });
        }
        Ok(PeerIdentity {
            uid: cred.uid,
            gid: cred.gid,
            pid: u32::try_from(cred.pid).ok(),
            audit_token_bytes: None,
        })
    }
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
fn peer_identity_raw(_fd: std::os::fd::RawFd) -> Result<PeerIdentity, PlatformError> {
    Err(PlatformError::OsCall {
        op: "peer_identity",
        source: std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "peer credentials unsupported on this OS",
        ),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::{UnixListener, UnixStream};

    #[test]
    fn extracts_peer_identity_over_unix_socket() -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        let sock = dir.path().join("peer.sock");
        let listener = UnixListener::bind(&sock)?;
        set_socket_permissions(&sock, 0o600)?;

        let _client = UnixStream::connect(&sock)?;
        let (server, _) = listener.accept()?;
        let ident = peer_identity(&server)?;

        assert_eq!(ident.uid, current_uid());
        assert_eq!(ident.pid, Some(std::process::id()));
        #[cfg(target_os = "macos")]
        assert!(ident.audit_token_bytes.is_some());
        Ok(())
    }

    #[test]
    fn secure_bind_sets_dir_and_socket_permissions_and_verifies_owner()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        let sub = dir.path().join("rt");
        let sock = sub.join("agent.sock");
        let listener = bind_unix_socket_secure(&sock, 0o600, None)?;
        listener.set_nonblocking(false)?;

        let dir_mode = std::fs::symlink_metadata(&sub)?.mode() & 0o777;
        assert_eq!(dir_mode, 0o700);
        let sock_mode = std::fs::symlink_metadata(&sock)?.mode() & 0o777;
        assert_eq!(sock_mode, 0o600);
        verify_socket_owner(&sock, current_uid())?;

        let _client = UnixStream::connect(&sock)?;
        let (server, _) = listener.accept()?;
        assert_eq!(peer_identity(&server)?.uid, current_uid());
        Ok(())
    }
}
