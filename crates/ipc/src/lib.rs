//! Framing and helpers shared by the app core and the native-messaging relay.
//!
//! Frames use the same layout as browser native messaging (a 4-byte length in
//! native byte order followed by UTF-8 JSON), so the relay can forward them
//! without re-encoding.

use std::io::{self, Read, Write};
use std::path::PathBuf;

/// Browsers accept at most 1 MiB from a native host, so the same cap applies on the socket.
pub const MAX_FRAME: u32 = 1024 * 1024;

#[cfg(unix)]
pub use std::os::unix::net::{UnixListener, UnixStream};
#[cfg(windows)]
pub use uds_windows::{UnixListener, UnixStream};

/// Location of the core's local socket. `OMNIVAULT_SOCKET` overrides it (tests).
/// Linux: `$XDG_RUNTIME_DIR/omnivault/core.sock`; Windows: `%LOCALAPPDATA%\OmniVault\core.sock` (a folder only the
/// user can access); other Unix systems: the temp directory.
pub fn socket_path() -> PathBuf {
    if let Some(p) = std::env::var_os("OMNIVAULT_SOCKET") {
        return PathBuf::from(p);
    }
    #[cfg(windows)]
    {
        let base = std::env::var_os("LOCALAPPDATA").map(PathBuf::from).unwrap_or_else(std::env::temp_dir);
        base.join("OmniVault").join("core.sock")
    }
    #[cfg(not(windows))]
    {
        let base = std::env::var_os("XDG_RUNTIME_DIR").map(PathBuf::from).unwrap_or_else(std::env::temp_dir);
        base.join("omnivault").join("core.sock")
    }
}

/// Creates the socket's folder so that only the current user can enter it (Unix: mode 0700; Windows: the folder
/// under the user's profile inherits an ACL that excludes other users).
pub fn create_private_dir(dir: &std::path::Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new().recursive(true).mode(0o700).create(dir)
    }
    #[cfg(not(unix))]
    {
        std::fs::create_dir_all(dir)
    }
}

/// Restricts the socket file itself where the platform supports modes.
pub fn restrict_socket(path: &std::path::Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        Ok(())
    }
}

/// Whether the process on the other end belongs to the current user. Linux checks `SO_PEERCRED`; elsewhere the private
/// folder is the only barrier so far (not yet verified per connection: Windows named-pipe/peer-SID check is open).
pub fn peer_is_current_user(stream: &UnixStream) -> bool {
    #[cfg(target_os = "linux")]
    {
        matches!(peer_uid(stream), Ok(uid) if uid == current_uid())
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = stream;
        true
    }
}

/// Reads one frame. `Ok(None)` means the peer closed the stream cleanly.
pub fn read_frame<R: Read>(r: &mut R) -> io::Result<Option<Vec<u8>>> {
    let mut len = [0u8; 4];
    match r.read_exact(&mut len) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e),
    }
    let n = u32::from_ne_bytes(len);
    if n > MAX_FRAME {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "frame too large"));
    }
    let mut buf = vec![0u8; n as usize];
    r.read_exact(&mut buf)?;
    Ok(Some(buf))
}

pub fn write_frame<W: Write>(w: &mut W, data: &[u8]) -> io::Result<()> {
    let n = u32::try_from(data.len())
        .ok()
        .filter(|n| *n <= MAX_FRAME)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "frame too large"))?;
    w.write_all(&n.to_ne_bytes())?;
    w.write_all(data)?;
    w.flush()
}

/// UID of the process on the other end of a Unix socket (Linux: `SO_PEERCRED`).
#[cfg(target_os = "linux")]
pub fn peer_uid(stream: &UnixStream) -> io::Result<u32> {
    use std::os::fd::AsRawFd;
    let mut cred = libc::ucred { pid: 0, uid: 0, gid: 0 };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: `cred` and `len` are valid for the duration of the call and `len` matches its size.
    let rc = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            &mut cred as *mut libc::ucred as *mut libc::c_void,
            &mut len,
        )
    };
    if rc == 0 {
        Ok(cred.uid)
    } else {
        Err(io::Error::last_os_error())
    }
}

#[cfg(target_os = "linux")]
pub fn current_uid() -> u32 {
    // SAFETY: geteuid has no preconditions.
    unsafe { libc::geteuid() }
}
