//! Framing and helpers shared by the app core and the native-messaging relay.
//!
//! Frames use the same layout as browser native messaging (a 4-byte length in
//! native byte order followed by UTF-8 JSON), so the relay can forward them
//! without re-encoding.

use std::io::{self, Read, Write};
#[cfg(unix)]
use std::path::PathBuf;
use std::time::Duration;

/// Browsers accept at most 1 MiB from a native host, so the same cap applies on the socket.
pub const MAX_FRAME: u32 = 1024 * 1024;

/// How long a peer may take for the rest of a frame it has begun, and for taking an answer.
const FRAME_TIME: Duration = Duration::from_secs(10);

/// A connection to the core: a Unix socket, on Windows a named pipe.
#[cfg(unix)]
pub type Stream = std::os::unix::net::UnixStream;
#[cfg(windows)]
mod pipe;
#[cfg(windows)]
pub use pipe::{connect, let_core_come_to_front, pipe_name, Listener, Stream};

/// Location of the core's local socket. `OMNIVAULT_SOCKET` overrides it (tests).
/// Linux: `$XDG_RUNTIME_DIR/omnivault/core.sock`, without that variable `~/.local/state/omnivault/core.sock`;
/// macOS: the per-user temp directory.
#[cfg(unix)]
pub fn socket_path() -> PathBuf {
    if let Some(p) = std::env::var_os("OMNIVAULT_SOCKET") {
        return PathBuf::from(p);
    }
    unix_socket_dir(std::env::var_os("XDG_RUNTIME_DIR"), std::env::var_os("HOME")).join("core.sock")
}

/// Never a predictable name in a shared `/tmp` as long as the user has a home directory.
#[cfg(unix)]
fn unix_socket_dir(runtime: Option<std::ffi::OsString>, home: Option<std::ffi::OsString>) -> PathBuf {
    let set = |v: Option<std::ffi::OsString>| v.filter(|v| !v.is_empty()).map(PathBuf::from);
    if let Some(dir) = set(runtime) {
        return dir.join("omnivault");
    }
    match set(home) {
        Some(home) if !cfg!(target_os = "macos") => home.join(".local/state/omnivault"),
        _ => std::env::temp_dir().join("omnivault"),
    }
}

/// Refuses a socket folder that another user owns or can write to: they could put their own socket there. A symbolic
/// link is refused too.
#[cfg(unix)]
fn check_private_dir(dir: &std::path::Path) -> io::Result<()> {
    use std::os::unix::fs::MetadataExt;
    let m = std::fs::symlink_metadata(dir)?;
    let denied = |why: &str| Err(io::Error::new(io::ErrorKind::PermissionDenied, format!("{}: {why}", dir.display())));
    if !m.is_dir() {
        return denied("not a directory");
    }
    if m.uid() != current_uid() {
        return denied("belongs to another user");
    }
    if m.mode() & 0o022 != 0 {
        return denied("writable by other users");
    }
    Ok(())
}

/// Connects to the core's socket, after checking that its folder and the process behind it belong to the current user.
#[cfg(unix)]
pub fn connect() -> io::Result<Stream> {
    let path = socket_path();
    if let Some(dir) = path.parent() {
        check_private_dir(dir)?;
    }
    let stream = Stream::connect(&path)?;
    check_peer(&stream)?;
    Ok(stream)
}

/// Needed on Windows only.
#[cfg(unix)]
pub fn let_core_come_to_front(_: &Stream) {}

/// Accepts connections of the current user only.
#[cfg(unix)]
pub struct Listener(std::os::unix::net::UnixListener);

#[cfg(unix)]
impl Listener {
    pub fn bind() -> io::Result<Listener> {
        use std::os::unix::fs::PermissionsExt;
        let path = socket_path();
        if let Some(dir) = path.parent() {
            create_private_dir(dir)?;
            check_private_dir(dir)?;
        }
        let _ = std::fs::remove_file(&path);
        let listener = std::os::unix::net::UnixListener::bind(&path)?;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
        Ok(Listener(listener))
    }

    pub fn accept(&mut self) -> io::Result<Stream> {
        let (stream, _) = self.0.accept()?;
        check_peer(&stream)?;
        Ok(stream)
    }
}

/// Creates a folder so that only the current user can enter it (Unix: mode 0700; Windows: the folder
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

#[cfg(unix)]
fn check_peer(stream: &Stream) -> io::Result<()> {
    if peer_uid(stream)? == current_uid() {
        return Ok(());
    }
    Err(io::Error::new(io::ErrorKind::PermissionDenied, "the other end belongs to another user"))
}

/// Whether a read ended only because nothing arrived in time, so that the connection can still be used.
pub fn is_idle(e: &io::Error) -> bool {
    matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut)
}

/// Reads one frame, waiting at most `idle` for it to begin (`is_idle`). A frame that has begun has to arrive without
/// long pauses; after that error the connection is of no use any more.
pub fn read_frame_within(s: &mut Stream, idle: Duration) -> io::Result<Option<Vec<u8>>> {
    s.set_read_timeout(Some(idle))?;
    let mut first = [0u8; 1];
    if s.read(&mut first)? == 0 {
        return Ok(None);
    }
    s.set_read_timeout(Some(FRAME_TIME))?;
    read_frame(&mut first.as_slice().chain(s)).map_err(|e| if is_idle(&e) { io::Error::new(io::ErrorKind::InvalidData, "the frame stopped") } else { e })
}

/// Writes one frame and gives up when the peer does not take it.
pub fn write_frame_within(s: &mut Stream, data: &[u8]) -> io::Result<()> {
    s.set_write_timeout(Some(FRAME_TIME))?;
    write_frame(s, data)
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

/// UID of the process on the other end (`getpeereid`; not yet tried on a Mac).
#[cfg(all(unix, not(target_os = "linux")))]
fn peer_uid(stream: &Stream) -> io::Result<u32> {
    use std::os::fd::AsRawFd;
    let (mut uid, mut gid) = (0, 0);
    // SAFETY: both pointers are valid for the duration of the call.
    match unsafe { libc::getpeereid(stream.as_raw_fd(), &mut uid, &mut gid) } {
        0 => Ok(uid),
        _ => Err(io::Error::last_os_error()),
    }
}

/// UID of the process on the other end (`SO_PEERCRED`).
#[cfg(target_os = "linux")]
fn peer_uid(stream: &Stream) -> io::Result<u32> {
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

#[cfg(unix)]
fn current_uid() -> u32 {
    // SAFETY: geteuid has no preconditions.
    unsafe { libc::geteuid() }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn temp(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("ov-ipc-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        d
    }

    #[test]
    fn accepts_the_folder_it_creates() {
        let d = temp("own");
        create_private_dir(&d).unwrap();
        check_private_dir(&d).unwrap();
        std::fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn refuses_a_prepared_folder() {
        let d = temp("open");
        std::fs::create_dir(&d).unwrap();
        for mode in [0o777, 0o770, 0o702] {
            std::fs::set_permissions(&d, std::fs::Permissions::from_mode(mode)).unwrap();
            create_private_dir(&d).unwrap(); // reports success for a folder that exists, whatever its mode
            assert_eq!(check_private_dir(&d).unwrap_err().kind(), io::ErrorKind::PermissionDenied, "{mode:o}");
        }
        std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o700)).unwrap();
        let link = temp("link");
        let _ = std::fs::remove_file(&link);
        std::os::unix::fs::symlink(&d, &link).unwrap();
        assert!(check_private_dir(&link).is_err());
        std::fs::remove_file(link).unwrap();
        std::fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn refuses_a_folder_of_another_user() {
        // "/" belongs to root; run as root, a folder is given to another user instead
        if current_uid() != 0 {
            assert!(check_private_dir(std::path::Path::new("/")).is_err());
            return;
        }
        let d = temp("foreign");
        create_private_dir(&d).unwrap();
        std::os::unix::fs::chown(&d, Some(65534), None).unwrap();
        assert!(check_private_dir(&d).unwrap_err().to_string().contains("another user"));
        std::fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn a_frame_has_to_arrive_in_time() {
        let (mut a, mut b) = Stream::pair().unwrap();
        write_frame(&mut a, b"{}").unwrap();
        assert_eq!(read_frame_within(&mut b, Duration::from_millis(50)).unwrap().unwrap(), b"{}");
        let waited = read_frame_within(&mut b, Duration::from_millis(50)).unwrap_err().kind();
        assert!(matches!(waited, io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut));
        drop(a);
        assert!(read_frame_within(&mut b, Duration::from_millis(50)).unwrap().is_none());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn socket_folder_without_a_runtime_dir_is_in_the_home_directory() {
        let dir = |r: Option<&str>, h: Option<&str>| unix_socket_dir(r.map(Into::into), h.map(Into::into));
        assert_eq!(dir(Some("/run/user/1"), Some("/home/a")), PathBuf::from("/run/user/1/omnivault"));
        assert_eq!(dir(None, Some("/home/a")), PathBuf::from("/home/a/.local/state/omnivault"));
        assert_eq!(dir(Some(""), Some("/home/a")), PathBuf::from("/home/a/.local/state/omnivault"));
    }
}
