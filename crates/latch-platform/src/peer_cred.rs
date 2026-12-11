//! Unix domain socket peer identity (`LOCAL_PEERCRED`/`LOCAL_PEERPID`/`LOCAL_PEERTOKEN` on macOS,
//! `SO_PEERCRED` on Linux) and socket file permissions.

use crate::PlatformError;
use std::os::fd::AsRawFd;
use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;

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
}
