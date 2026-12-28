//! Named pipe for Windows. Only the current user can open it, never over the network, and both ends check the user of
//! the other one. The process number is not used for that, because a program can make it show another process.

use std::ffi::c_void;
use std::io::{self, Read, Write};
use std::os::windows::io::{AsRawHandle, FromRawHandle, HandleOrInvalid, OwnedHandle};
use std::ptr::{null, null_mut};
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::{
    LocalFree, ERROR_BROKEN_PIPE, ERROR_IO_PENDING, ERROR_NO_DATA, ERROR_PIPE_BUSY, ERROR_PIPE_CONNECTED, ERROR_PIPE_NOT_CONNECTED, GENERIC_READ,
    GENERIC_WRITE, HANDLE, WAIT_OBJECT_0, WAIT_TIMEOUT,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, GetSecurityInfo, SDDL_REVISION_1, SE_KERNEL_OBJECT,
};
use windows_sys::Win32::Security::{
    EqualSid, GetTokenInformation, RevertToSelf, TokenUser, OWNER_SECURITY_INFORMATION, PSID, SECURITY_ATTRIBUTES, TOKEN_QUERY, TOKEN_USER,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, ReadFile, WriteFile, FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAG_OVERLAPPED, OPEN_EXISTING, PIPE_ACCESS_DUPLEX, SECURITY_IDENTIFICATION,
    SECURITY_SQOS_PRESENT,
};
use windows_sys::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, GetNamedPipeServerProcessId, ImpersonateNamedPipeClient, WaitNamedPipeW, PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE,
    PIPE_UNLIMITED_INSTANCES, PIPE_WAIT,
};
use windows_sys::Win32::System::Threading::{CreateEventW, GetCurrentProcess, GetCurrentThread, OpenProcessToken, OpenThreadToken, WaitForSingleObject, INFINITE};
use windows_sys::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};

const BUFFER: u32 = 64 * 1024;

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(Some(0)).collect()
}

fn code(e: &io::Error) -> u32 {
    e.raw_os_error().unwrap_or(0) as u32
}

fn check(ok: i32) -> io::Result<()> {
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn denied(why: &str) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, why)
}

/// Memory that Windows allocated with `LocalAlloc`.
struct Local(*mut c_void);

impl Drop for Local {
    fn drop(&mut self) {
        // SAFETY: the pointer came from a function that asks for LocalFree and is freed only here.
        unsafe { LocalFree(self.0) };
    }
}

/// The user of an access token, in the form Windows returns it. u64 keeps the structure aligned.
struct User(Vec<u64>);

impl User {
    fn of(token: &OwnedHandle) -> io::Result<User> {
        let mut len = 0;
        // SAFETY: the first call only asks for the size, the second one writes at most that many bytes.
        unsafe {
            GetTokenInformation(token.as_raw_handle() as HANDLE, TokenUser, null_mut(), 0, &mut len);
            let mut buf = vec![0u64; (len as usize).div_ceil(8).max(size_of::<TOKEN_USER>().div_ceil(8))];
            check(GetTokenInformation(token.as_raw_handle() as HANDLE, TokenUser, buf.as_mut_ptr().cast(), len, &mut len))?;
            Ok(User(buf))
        }
    }

    fn current() -> io::Result<User> {
        let mut token = null_mut();
        // SAFETY: `token` is valid for the call and owned afterwards.
        unsafe {
            check(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token))?;
            User::of(&OwnedHandle::from_raw_handle(token as _))
        }
    }

    fn sid(&self) -> PSID {
        // SAFETY: the buffer holds a TOKEN_USER, and its SID points into the same buffer.
        unsafe { (*self.0.as_ptr().cast::<TOKEN_USER>()).User.Sid }
    }

    fn is(&self, sid: PSID) -> bool {
        // SAFETY: both point to valid SIDs.
        !sid.is_null() && unsafe { EqualSid(self.sid(), sid) } != 0
    }

    fn text(&self) -> io::Result<String> {
        let mut p = null_mut();
        // SAFETY: on success `p` is a string that ends with zero and has to be freed.
        unsafe {
            check(ConvertSidToStringSidW(self.sid(), &mut p))?;
            let _free = Local(p.cast());
            let len = (0..).take_while(|&i| *p.add(i) != 0).count();
            Ok(String::from_utf16_lossy(std::slice::from_raw_parts(p, len)))
        }
    }
}

/// `\\.\pipe\OmniVault.<SID>`, so that several signed-in users do not get in each other's way. `OMNIVAULT_SOCKET`
/// overrides it (tests).
pub fn pipe_name() -> io::Result<String> {
    match std::env::var("OMNIVAULT_SOCKET") {
        Ok(name) => Ok(name),
        Err(_) => Ok(format!(r"\\.\pipe\OmniVault.{}", User::current()?.text()?)),
    }
}

/// One end of the pipe. Reading and writing wait for the peer with a time limit.
pub struct Stream {
    pipe: OwnedHandle,
    event: OwnedHandle,
    read_timeout: Option<Duration>,
    write_timeout: Option<Duration>,
    /// The core's end can check the user of the peer only after it has read something from it.
    unchecked: bool,
}

impl Stream {
    fn new(pipe: OwnedHandle, unchecked: bool) -> io::Result<Stream> {
        // SAFETY: no attributes and no name; the handle is owned afterwards.
        let event = unsafe { CreateEventW(null(), 1, 0, null()) };
        if event.is_null() {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: checked above.
        let event = unsafe { OwnedHandle::from_raw_handle(event as _) };
        Ok(Stream { pipe, event, read_timeout: None, write_timeout: None, unchecked })
    }

    pub fn set_read_timeout(&mut self, t: Option<Duration>) -> io::Result<()> {
        self.read_timeout = t;
        Ok(())
    }

    pub fn set_write_timeout(&mut self, t: Option<Duration>) -> io::Result<()> {
        self.write_timeout = t;
        Ok(())
    }

    fn handle(&self) -> HANDLE {
        self.pipe.as_raw_handle() as HANDLE
    }

    /// Runs one overlapped operation to its end or cancels it after `timeout`.
    fn run(&self, timeout: Option<Duration>, start: impl FnOnce(HANDLE, *mut OVERLAPPED) -> i32) -> io::Result<usize> {
        // SAFETY: zero is a valid OVERLAPPED.
        let mut o: OVERLAPPED = unsafe { std::mem::zeroed() };
        o.hEvent = self.event.as_raw_handle() as HANDLE;
        if start(self.handle(), &mut o) == 0 {
            let e = io::Error::last_os_error();
            if code(&e) != ERROR_IO_PENDING {
                return Err(e);
            }
        }
        let ms = timeout.map_or(INFINITE, |t| t.as_millis().clamp(1, u128::from(INFINITE - 1)) as u32);
        // SAFETY: `o` and the caller's buffer live until GetOverlappedResult has waited for the end of the operation,
        // also after it was cancelled.
        unsafe {
            let waited = WaitForSingleObject(o.hEvent, ms);
            if waited != WAIT_OBJECT_0 {
                CancelIoEx(self.handle(), &o);
            }
            let mut n = 0;
            let done = check(GetOverlappedResult(self.handle(), &o, &mut n, 1));
            match (waited, done) {
                // it may have finished just before it was cancelled
                (_, Ok(())) => Ok(n as usize),
                (WAIT_TIMEOUT, Err(_)) => Err(io::ErrorKind::TimedOut.into()),
                (_, Err(e)) => Err(e),
            }
        }
    }

    /// The core's end: the user behind the other end is asked from Windows by acting as that user for a moment.
    fn check_client(&self) -> io::Result<()> {
        let own = User::current()?;
        // SAFETY: the thread goes back to its own user before anything else happens. If that fails, the process must not
        // go on with a foreign identity.
        let token = unsafe {
            check(ImpersonateNamedPipeClient(self.handle()))?;
            let mut token = null_mut();
            let opened = check(OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, 1, &mut token));
            if RevertToSelf() == 0 {
                std::process::abort();
            }
            opened?;
            OwnedHandle::from_raw_handle(token as _)
        };
        if own.is(User::of(&token)?.sid()) {
            return Ok(());
        }
        Err(denied("the other end belongs to another user"))
    }

    /// The other end: the pipe has to belong to the current user, so nobody else could have created it.
    fn check_server(&self) -> io::Result<()> {
        let own = User::current()?;
        let (mut owner, mut descriptor) = (null_mut(), null_mut());
        // SAFETY: `owner` points into `descriptor`, which is freed after the comparison.
        unsafe {
            let e = GetSecurityInfo(self.handle(), SE_KERNEL_OBJECT, OWNER_SECURITY_INFORMATION, &mut owner, null_mut(), null_mut(), null_mut(), &mut descriptor);
            if e != 0 {
                return Err(io::Error::from_raw_os_error(e as i32));
            }
            let _free = Local(descriptor);
            if own.is(owner) {
                return Ok(());
            }
        }
        Err(denied("the pipe belongs to another user"))
    }
}

fn closed(e: &io::Error) -> bool {
    matches!(code(e), ERROR_BROKEN_PIPE | ERROR_NO_DATA | ERROR_PIPE_NOT_CONNECTED)
}

impl Read for Stream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let len = buf.len().min(BUFFER as usize) as u32;
        // SAFETY: `run` keeps the buffer borrowed until the operation has ended.
        let n = match self.run(self.read_timeout, |h, o| unsafe { ReadFile(h, buf.as_mut_ptr(), len, null_mut(), o) }) {
            Err(e) if closed(&e) => return Ok(0),
            r => r?,
        };
        if self.unchecked {
            self.check_client()?;
            self.unchecked = false;
        }
        Ok(n)
    }
}

impl Write for Stream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let len = buf.len().min(BUFFER as usize) as u32;
        // SAFETY: as above.
        self.run(self.write_timeout, |h, o| unsafe { WriteFile(h, buf.as_ptr(), len, null_mut(), o) })
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Opens the pipe of a running core and checks that it belongs to the current user.
pub fn connect() -> io::Result<Stream> {
    let name = wide(&pipe_name()?);
    let until = Instant::now() + Duration::from_secs(2);
    loop {
        // The core may learn who this is, but not act in this user's name (SECURITY_IDENTIFICATION).
        // SAFETY: `name` ends with zero.
        let h = unsafe {
            CreateFileW(name.as_ptr(), GENERIC_READ | GENERIC_WRITE, 0, null(), OPEN_EXISTING, FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION, null_mut())
        };
        let e = io::Error::last_os_error();
        // SAFETY: the handle is new and not used elsewhere.
        match OwnedHandle::try_from(unsafe { HandleOrInvalid::from_raw_handle(h as _) }) {
            Ok(pipe) => {
                let s = Stream::new(pipe, false)?;
                s.check_server()?;
                return Ok(s);
            }
            Err(_) => {
                if code(&e) != ERROR_PIPE_BUSY || Instant::now() > until {
                    return Err(e);
                }
                // SAFETY: as above.
                unsafe { WaitNamedPipeW(name.as_ptr(), 200) };
            }
        }
    }
}

/// Passes on the right to bring a window to the front. The process number only picks who gets it, nothing is trusted
/// because of it.
pub fn let_core_come_to_front(s: &Stream) {
    let mut pid = 0;
    // SAFETY: the pipe is open and `pid` outlives the call.
    unsafe {
        if GetNamedPipeServerProcessId(s.handle(), &mut pid) != 0 {
            windows_sys::Win32::UI::WindowsAndMessaging::AllowSetForegroundWindow(pid);
        }
    }
}

/// Accepts connections of the current user only. One free instance of the pipe is always waiting, so its name stays
/// taken for as long as the core runs.
pub struct Listener {
    name: Vec<u16>,
    descriptor: Local,
    next: Stream,
}

// SAFETY: the descriptor is only read, and only by the owner of the listener.
unsafe impl Send for Listener {}

impl Listener {
    /// Fails if any program already has a pipe of this name.
    pub fn bind() -> io::Result<Listener> {
        let sid = User::current()?.text()?;
        // owner and only entry: the current user; nobody over the network; no programs with less rights (sandboxes)
        let text = wide(&format!("O:{sid}D:P(D;;GA;;;NU)(A;;GA;;;{sid})S:(ML;;NWNR;;;ME)"));
        let mut p = null_mut();
        // SAFETY: `text` ends with zero; on success `p` has to be freed.
        check(unsafe { ConvertStringSecurityDescriptorToSecurityDescriptorW(text.as_ptr(), SDDL_REVISION_1, &mut p, null_mut()) })?;
        let (name, descriptor) = (wide(&pipe_name()?), Local(p));
        let next = instance(&name, &descriptor, FILE_FLAG_FIRST_PIPE_INSTANCE)?;
        Ok(Listener { name, descriptor, next })
    }

    pub fn accept(&mut self) -> io::Result<Stream> {
        // SAFETY: `run` keeps the OVERLAPPED until the operation has ended.
        match self.next.run(None, |h, o| unsafe { ConnectNamedPipe(h, o) }) {
            Err(e) if code(&e) != ERROR_PIPE_CONNECTED && !closed(&e) => return Err(e),
            _ => {}
        }
        // a peer that is gone already shows when the first frame is read
        let next = instance(&self.name, &self.descriptor, 0)?;
        Ok(std::mem::replace(&mut self.next, next))
    }
}

fn instance(name: &[u16], descriptor: &Local, first: u32) -> io::Result<Stream> {
    let attributes = SECURITY_ATTRIBUTES { nLength: size_of::<SECURITY_ATTRIBUTES>() as u32, lpSecurityDescriptor: descriptor.0, bInheritHandle: 0 };
    // SAFETY: `name` ends with zero and the attributes live during the call.
    let h = unsafe {
        CreateNamedPipeW(
            name.as_ptr(),
            PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | first,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
            PIPE_UNLIMITED_INSTANCES,
            BUFFER,
            BUFFER,
            0,
            &attributes,
        )
    };
    let e = io::Error::last_os_error();
    // SAFETY: the handle is new and not used elsewhere.
    let pipe = OwnedHandle::try_from(unsafe { HandleOrInvalid::from_raw_handle(h as _) }).map_err(|_| e)?;
    Stream::new(pipe, true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{read_frame_within, write_frame_within};

    #[test]
    fn only_one_listener_and_answers_in_time() {
        std::env::set_var("OMNIVAULT_SOCKET", format!(r"\\.\pipe\OmniVault.test.{}", std::process::id()));
        assert!(connect().is_err());
        let mut l = Listener::bind().unwrap();
        assert!(Listener::bind().is_err());
        let big = vec![7u8; 300_000];
        let sent = big.clone();
        let peers = std::thread::spawn(move || {
            for _ in 0..3 {
                let mut c = connect().unwrap();
                write_frame_within(&mut c, &sent).unwrap();
                assert_eq!(read_frame_within(&mut c, Duration::from_secs(5)).unwrap().unwrap(), b"ok");
                let waited = read_frame_within(&mut c, Duration::from_millis(50)).unwrap_err();
                assert_eq!(waited.kind(), io::ErrorKind::TimedOut);
            }
        });
        for _ in 0..3 {
            let mut s = l.accept().unwrap();
            assert_eq!(read_frame_within(&mut s, Duration::from_secs(5)).unwrap().unwrap(), big);
            assert!(!s.unchecked);
            write_frame_within(&mut s, b"ok").unwrap();
            assert!(read_frame_within(&mut s, Duration::from_secs(5)).unwrap().is_none());
        }
        peers.join().unwrap();
    }
}
