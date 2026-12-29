//! Auto-type: writes the login of an item as key events into another window, and only into one the user has confirmed.
//!
//! * The window that was active before OmniVault is remembered and shown (`desktop::watch`).
//! * A program has to be confirmed once for each item. Browsers, terminals and other programs whose contents say little
//!   about the program are asked about every time, and there the title may not change either.
//! * Before every single character the active window is compared with the confirmed one. Key events are delivered
//!   asynchronously, so a few characters can still end up elsewhere when the focus changes at that moment.
//! * `Enter` is typed only for items where the user switched it on.

use std::time::{Duration, Instant};

use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::items::{Act, Shared};
use crate::state::*;

const FILE: &str = "autotype.json";
const STOPPED: &str = "Stopped, because another window came to the front or the title changed. A few characters may already have been typed there.";
const NOT_STARTED: &str = "Nothing was typed, because the window is no longer the one you were shown. Please try again.";

/// A window of another program.
#[derive(Clone, Debug, PartialEq)]
pub struct Window {
    pub id: u64,
    /// Full path of the program; empty when the system does not tell.
    pub program: String,
    pub title: String,
}

impl Window {
    /// File name of the program without `.exe`.
    fn name(&self) -> String {
        let name = self.program.rsplit(['/', '\\']).next().unwrap_or("");
        let cut = name.len().saturating_sub(4);
        if name.is_char_boundary(cut) && name[cut..].eq_ignore_ascii_case(".exe") { name[..cut].into() } else { name.into() }
    }

    fn kind(&self) -> Kind {
        const BROWSERS: &[&str] = &[
            "firefox", "chrome", "chromium", "google-chrome", "msedge", "microsoft-edge", "brave", "opera", "vivaldi", "librewolf", "waterfox", "floorp", "zen", "palemoon", "iexplore",
            "arc", "thorium", "epiphany", "falkon", "konqueror", "qutebrowser", "midori", "tor-browser", "mullvad", "duckduckgo", "safari",
        ];
        // terminals, remote desktops and runtimes: the program alone does not say what the window belongs to
        const SHARED: &[&str] = &[
            "windowsterminal", "openconsole", "conhost", "cmd", "powershell", "pwsh", "putty", "kitty", "mintty", "gnome-terminal", "ptyxis", "kgx", "konsole", "xterm", "urxvt", "alacritty", "wezterm", "foot", "xfce4-terminal", "mate-terminal", "tilix",
            "mstsc", "msrdc", "remmina", "xfreerdp", "vncviewer", "vmware", "vmconnect", "virtualbox", "ssh", "applicationframehost", "java", "javaw", "python", "pythonw", "perl", "node", "gjs", "electron", "wine",
        ];
        let name = self.name().to_lowercase();
        // "firefox-esr" and "python3.12" count, "footage" is not "foot"
        let any = |list: &[&str]| list.iter().any(|x| name.strip_prefix(x).is_some_and(|rest| !rest.starts_with(char::is_alphabetic)));
        if any(BROWSERS) {
            Kind::Browser
        } else if name.is_empty() || any(SHARED) || self.program.starts_with("/app/") {
            Kind::Shared // also Flatpak: its paths are only unique inside each sandbox
        } else {
            Kind::Program
        }
    }

    fn json(&self) -> Value {
        json!({ "id": self.id, "program": self.program, "name": self.name(), "title": self.title,
            "kind": match self.kind() { Kind::Browser => "browser", Kind::Shared => "shared", Kind::Program => "program" } })
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Kind {
    Browser,
    Shared,
    Program,
}

/// Titles come from other programs: no control or direction characters, and not endlessly long.
fn clean_title(t: &str) -> String {
    t.chars().filter(|c| !c.is_control() && !matches!(*c, '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{feff}')).take(200).collect::<String>().trim().to_string()
}

// ----- what the user confirmed -----

/// Items are stored as hashes, because the ids of some account kinds contain names.
fn item_key(id: &str) -> String {
    Sha256::digest(id.as_bytes()).iter().map(|b| format!("{b:02x}")).collect()
}

fn programs(all: &Value, id: &str) -> Vec<String> {
    all[item_key(id)]["programs"].as_array().into_iter().flatten().filter_map(Value::as_str).map(String::from).collect()
}

fn presses_enter(all: &Value, id: &str) -> bool {
    all[item_key(id)]["enter"] == true
}

fn change(id: &str, f: impl FnOnce(&mut Vec<String>, &mut bool)) {
    let mut all = read_json(FILE);
    let (mut list, mut enter) = (programs(&all, id), presses_enter(&all, id));
    f(&mut list, &mut enter);
    if !all.is_object() {
        all = json!({});
    }
    let map = all.as_object_mut().unwrap();
    if list.is_empty() && !enter {
        map.remove(&item_key(id));
    } else {
        map.insert(item_key(id), json!({ "programs": list, "enter": enter }));
    }
    write_json(FILE, &all);
}

/// Where auto-type would write, and what is remembered for an item (without `id` only the window).
#[tauri::command(async)]
pub fn autotype_target(id: Option<String>) -> Value {
    let window = desktop::last_window();
    let all = read_json(FILE);
    let list = id.as_deref().map(|id| programs(&all, id)).unwrap_or_default();
    let known = window.as_ref().is_some_and(|w| w.kind() == Kind::Program && list.contains(&w.program));
    json!({ "supported": desktop::supported(), "window": window.map(|w| w.json()), "known": known, "enter": id.as_deref().is_some_and(|id| presses_enter(&all, id)), "programs": list })
}

/// Changes what is remembered for an item: whether Enter is typed at the end, or `forget` one program.
#[tauri::command(async)]
pub fn autotype_options(id: String, enter: Option<bool>, forget: Option<String>) {
    change(&id, |list, e| {
        *e = enter.unwrap_or(*e);
        list.retain(|p| Some(p) != forget.as_ref());
    });
}

// ----- typing -----

#[derive(Clone, Copy, Debug, PartialEq)]
enum Step {
    Char(char),
    Tab,
    Enter,
}

fn steps(user: &str, pass: &str, enter: bool) -> Result<Zeroizing<Vec<u8>>, String> {
    if user.is_empty() && pass.is_empty() {
        return Err("Nothing to type".into());
    }
    // a line break would be typed as Enter and could send a form or run a command
    if user.chars().chain(pass.chars()).any(char::is_control) {
        return Err("Not typed: the user name or password contains line breaks or control characters".into());
    }
    // text with the two control characters that cannot occur in it; one allocation, wiped afterwards
    let mut out = Zeroizing::new(Vec::with_capacity(user.len() + pass.len() + 2));
    out.extend_from_slice(user.as_bytes());
    if !user.is_empty() && !pass.is_empty() {
        out.push(b'\t');
    }
    out.extend_from_slice(pass.as_bytes());
    if enter {
        out.push(b'\n');
    }
    Ok(out)
}

/// Sends the steps one by one, each only while `same_window` holds.
fn send(text: &[u8], mut same_window: impl FnMut() -> bool, mut press: impl FnMut(Step) -> Result<(), String>) -> Result<(), String> {
    for (i, c) in std::str::from_utf8(text).map_err(e)?.chars().enumerate() {
        if !same_window() {
            return Err(if i == 0 { NOT_STARTED } else { STOPPED }.into());
        }
        press(match c {
            '\t' => Step::Tab,
            '\n' => Step::Enter,
            c => Step::Char(c),
        })?;
    }
    Ok(())
}

/// Types user name, Tab and password of an item into `window`, which must be the one from `autotype_target` the user was
/// shown. `confirmed` says that the user agreed just now; `remember` keeps that for this item and program. Without it,
/// only programs remembered earlier are accepted (`Err("confirm")`).
#[tauri::command]
pub async fn autotype(app: tauri::AppHandle, id: String, window: Value, confirmed: bool, remember: bool, vault: Shared<'_>, activity: Act<'_>) -> Result<(), String> {
    activity.touch();
    if !desktop::supported() {
        return Err("Auto-type does not work on this system, because it does not tell which window is active".into());
    }
    let (text, target) = {
        let mut g = vault.lock().unwrap();
        let u = unlocked(&mut g, &Target::Item(id.clone()))?;
        u.check_reprompt(&id)?;
        let target = window["id"].as_u64().and_then(desktop::window).ok_or(NOT_STARTED)?;
        let kind = target.kind();
        if window["program"] != target.program.as_str() || (kind != Kind::Program && window["title"] != target.title.as_str()) {
            return Err(NOT_STARTED.into());
        }
        let all = read_json(FILE);
        if !confirmed && (kind != Kind::Program || !programs(&all, &id).contains(&target.program)) {
            return Err("confirm".into());
        }
        let get = |p: &str| u.secret(&id, p).unwrap_or_else(|_| Zeroizing::new(String::new()));
        (steps(&get("login.username"), &get("login.password"), presses_enter(&all, &id))?, target)
    };
    if confirmed && remember && target.kind() == Kind::Program {
        change(&id, |list, _| {
            if !list.contains(&target.program) {
                list.push(target.program.clone());
            }
        });
    }
    // OmniVault stays where it is, behind the target; only a window called up from the tray or minimized goes back there
    desktop::activate(target.id);
    crate::send_home(&app);
    let done = tauri::async_runtime::spawn_blocking(move || write(&text, &target)).await.map_err(e)?;
    if done.is_err() {
        crate::show_main(&app); // the message is shown there
    }
    done
}

fn write(text: &[u8], target: &Window) -> Result<(), String> {
    use enigo::{Direction, Enigo, Key, Keyboard, Settings};
    let fixed_title = target.kind() != Kind::Program;
    let same = || desktop::active() == Some(target.id) && (!fixed_title || desktop::window(target.id).as_ref() == Some(target));
    let start = Instant::now();
    while !same() {
        if start.elapsed() > Duration::from_millis(1500) {
            return Err(NOT_STARTED.into());
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    // the program needs a moment to put the cursor back into its field
    std::thread::sleep(Duration::from_millis(300));
    let mut k = Enigo::new(&Settings::default()).map_err(|err| format!("keyboard not available: {err}"))?;
    let done = send(text, same, |s| {
        match s {
            Step::Char(c) => k.text(Zeroizing::new(c.to_string()).as_str()),
            Step::Tab => k.key(Key::Tab, Direction::Click),
            Step::Enter => k.key(Key::Return, Direction::Click),
        }
        .map_err(|err| format!("typing failed: {err}"))?;
        // lets the key arrive before the window is checked again
        std::thread::sleep(Duration::from_millis(5));
        Ok(())
    });
    // X11: characters missing on the keyboard get a key for as long as `k` lives, and programs look them up late
    std::thread::sleep(Duration::from_millis(if cfg!(target_os = "linux") { 300 } else { 0 }));
    done
}

/// Starts to follow the active window. Call it on the main thread.
pub fn watch() {
    desktop::watch();
}

#[cfg(windows)]
mod desktop {
    use super::{clean_title, Window};
    use std::sync::atomic::{AtomicU64, Ordering};
    use windows_sys::Win32::Foundation::{CloseHandle, HWND};
    use windows_sys::Win32::System::Threading::{GetCurrentProcessId, OpenProcess, QueryFullProcessImageNameW, PROCESS_QUERY_LIMITED_INFORMATION};
    use windows_sys::Win32::UI::Accessibility::{SetWinEventHook, HWINEVENTHOOK};
    use windows_sys::Win32::UI::WindowsAndMessaging::*;

    /// The last active window that belongs to another program.
    static LAST: AtomicU64 = AtomicU64::new(0);

    pub fn supported() -> bool {
        true
    }

    pub fn active() -> Option<u64> {
        // SAFETY: no arguments.
        let w = unsafe { GetForegroundWindow() };
        (!w.is_null()).then_some(w as usize as u64)
    }

    pub fn window(id: u64) -> Option<Window> {
        let h = id as usize as HWND;
        // SAFETY: the system checks the handle; the buffers are passed with their lengths and the process is closed again.
        unsafe {
            if IsWindow(h) == 0 || IsWindowVisible(h) == 0 {
                return None;
            }
            let mut pid = 0u32;
            GetWindowThreadProcessId(h, &mut pid);
            if pid == 0 || pid == GetCurrentProcessId() {
                return None;
            }
            let mut buf = [0u16; 1024];
            let n = GetWindowTextW(h, buf.as_mut_ptr(), buf.len() as i32).max(0) as usize;
            let title = clean_title(&String::from_utf16_lossy(&buf[..n]));
            let mut program = String::new();
            let p = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            if !p.is_null() {
                let mut len = buf.len() as u32;
                if QueryFullProcessImageNameW(p, 0, buf.as_mut_ptr(), &mut len) != 0 {
                    program = String::from_utf16_lossy(&buf[..len as usize]);
                }
                CloseHandle(p);
            }
            Some(Window { id, program, title })
        }
    }

    fn class(id: u64) -> String {
        let mut buf = [0u16; 128];
        // SAFETY: the buffer is passed with its length.
        let n = unsafe { GetClassNameW(id as usize as HWND, buf.as_mut_ptr(), buf.len() as i32) }.max(0) as usize;
        String::from_utf16_lossy(&buf[..n])
    }

    /// Taskbar, start menu, window switcher and Windows Hello come to the front only in passing.
    fn passing(w: &Window) -> bool {
        const PROGRAMS: &[&str] = &["searchhost", "searchapp", "startmenuexperiencehost", "shellexperiencehost", "shellhost", "lockapp", "credentialuibroker", "textinputhost"];
        let name = w.name().to_lowercase();
        w.title.is_empty() || PROGRAMS.contains(&name.as_str()) || (name == "explorer" && !matches!(class(w.id).as_str(), "CabinetWClass" | "#32770"))
    }

    fn remember(id: u64) {
        if window(id).is_some_and(|w| !passing(&w)) {
            LAST.store(id, Ordering::Relaxed);
            crate::left_open();
        }
    }

    unsafe extern "system" fn changed(_: HWINEVENTHOOK, _: u32, h: HWND, _: i32, _: i32, _: u32, _: u32) {
        remember(h as usize as u64);
    }

    pub fn watch() {
        if let Some(id) = active() {
            remember(id);
        }
        // SAFETY: the callback is a plain function that lives as long as the program; events arrive in this thread's message loop.
        unsafe { SetWinEventHook(EVENT_SYSTEM_FOREGROUND, EVENT_SYSTEM_FOREGROUND, std::ptr::null_mut(), Some(changed), 0, 0, WINEVENT_OUTOFCONTEXT | WINEVENT_SKIPOWNPROCESS) };
    }

    pub fn last_window() -> Option<Window> {
        window(LAST.load(Ordering::Relaxed))
    }

    pub fn activate(id: u64) {
        // SAFETY: the system checks the handle.
        unsafe { SetForegroundWindow(id as usize as HWND) };
    }
}

#[cfg(target_os = "linux")]
mod desktop {
    //! X11 with a window manager that follows EWMH. Wayland tells no program which window is active.
    use super::{clean_title, Window};
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::OnceLock;
    use x11rb::connection::Connection;
    use x11rb::protocol::res::{ClientIdMask, ClientIdSpec, ConnectionExt as _};
    use x11rb::protocol::xproto::{AtomEnum, ChangeWindowAttributesAux, ClientMessageEvent, ConnectionExt as _, EventMask};
    use x11rb::protocol::Event;
    use x11rb::rust_connection::RustConnection;

    x11rb::atom_manager! {
        Atoms: AtomsCookie {
            _NET_ACTIVE_WINDOW,
            _NET_WM_NAME,
            _NET_WM_WINDOW_TYPE,
            _NET_WM_WINDOW_TYPE_DOCK,
            _NET_WM_WINDOW_TYPE_DESKTOP,
            UTF8_STRING,
        }
    }

    struct X {
        c: RustConnection,
        root: u32,
        a: Atoms,
    }

    static LAST: AtomicU64 = AtomicU64::new(0);

    fn connect() -> Option<X> {
        if std::env::var_os("WAYLAND_DISPLAY").is_some_and(|v| !v.is_empty()) || std::env::var("XDG_SESSION_TYPE").is_ok_and(|v| v == "wayland") {
            return None;
        }
        let (c, screen) = x11rb::connect(None).ok()?;
        let root = c.setup().roots[screen].root;
        let a = Atoms::new(&c).ok()?.reply().ok()?;
        Some(X { c, root, a })
    }

    fn x() -> Option<&'static X> {
        static ONE: OnceLock<Option<X>> = OnceLock::new();
        ONE.get_or_init(connect).as_ref()
    }

    impl X {
        fn numbers(&self, window: u32, property: u32) -> Vec<u32> {
            self.c.get_property(false, window, property, AtomEnum::ANY, 0, 64).ok().and_then(|r| r.reply().ok()).and_then(|r| r.value32().map(|v| v.collect())).unwrap_or_default()
        }

        fn active(&self) -> Option<u32> {
            self.numbers(self.root, self.a._NET_ACTIVE_WINDOW).first().copied().filter(|w| *w != 0)
        }

        /// The process as the X server knows it; `_NET_WM_PID` is whatever the program claims.
        fn pid(&self, window: u32) -> Option<u32> {
            let spec = ClientIdSpec { client: window, mask: ClientIdMask::LOCAL_CLIENT_PID };
            self.c.res_query_client_ids(&[spec]).ok()?.reply().ok()?.ids.iter().find_map(|i| i.value.first().copied())
        }

        fn title(&self, window: u32) -> Option<String> {
            let get = |p: u32, ty: u32| self.c.get_property(false, window, p, ty, 0, 1024).ok()?.reply().ok().filter(|r| !r.value.is_empty()).map(|r| r.value);
            let text = get(self.a._NET_WM_NAME, self.a.UTF8_STRING).or_else(|| get(AtomEnum::WM_NAME.into(), AtomEnum::ANY.into())).unwrap_or_default();
            Some(clean_title(&String::from_utf8_lossy(&text)))
        }

        fn window(&self, id: u32) -> Option<Window> {
            self.c.get_window_attributes(id).ok()?.reply().ok()?; // it still exists
            let pid = self.pid(id);
            if pid == Some(std::process::id()) {
                return None;
            }
            let program = pid.and_then(|p| std::fs::read_link(format!("/proc/{p}/exe")).ok()).map(|p| p.display().to_string()).unwrap_or_default();
            Some(Window { id: id.into(), program, title: self.title(id)? })
        }

        fn remember(&self) {
            let Some(id) = self.active() else { return };
            let types = self.numbers(id, self.a._NET_WM_WINDOW_TYPE);
            let passing = types.contains(&self.a._NET_WM_WINDOW_TYPE_DOCK) || types.contains(&self.a._NET_WM_WINDOW_TYPE_DESKTOP);
            if !passing && self.window(id).is_some() {
                LAST.store(id.into(), Ordering::Relaxed);
                crate::left_open();
            }
        }
    }

    pub fn supported() -> bool {
        x().is_some()
    }

    pub fn active() -> Option<u64> {
        x()?.active().map(u64::from)
    }

    pub fn window(id: u64) -> Option<Window> {
        x()?.window(id.try_into().ok()?)
    }

    pub fn last_window() -> Option<Window> {
        window(LAST.load(Ordering::Relaxed)).filter(|w| w.id != 0)
    }

    pub fn watch() {
        std::thread::spawn(|| {
            // a connection of its own, because this one waits for events
            let Some(x) = connect() else { return };
            let listen = ChangeWindowAttributesAux::new().event_mask(EventMask::PROPERTY_CHANGE);
            if x.c.change_window_attributes(x.root, &listen).is_err() || x.c.flush().is_err() {
                return;
            }
            x.remember();
            while let Ok(event) = x.c.wait_for_event() {
                if matches!(event, Event::PropertyNotify(p) if p.atom == x.a._NET_ACTIVE_WINDOW) {
                    x.remember();
                }
            }
        });
    }

    pub fn activate(id: u64) {
        let Some(x) = x() else { return };
        // source 2: on behalf of the user, as a taskbar does
        let message = ClientMessageEvent::new(32, id as u32, x.a._NET_ACTIVE_WINDOW, [2, 0, 0, 0, 0]);
        let _ = x.c.send_event(false, x.root, EventMask::SUBSTRUCTURE_REDIRECT | EventMask::SUBSTRUCTURE_NOTIFY, message);
        let _ = x.c.flush();
    }
}

#[cfg(not(any(windows, target_os = "linux")))]
mod desktop {
    //! Not written for this system yet, so auto-type stays off.
    use super::Window;

    pub fn supported() -> bool {
        false
    }
    pub fn active() -> Option<u64> {
        None
    }
    pub fn window(_: u64) -> Option<Window> {
        None
    }
    pub fn last_window() -> Option<Window> {
        None
    }
    pub fn watch() {}
    pub fn activate(_: u64) {}
}

#[cfg(test)]
mod tests {
    use super::*;

    fn window(program: &str, title: &str) -> Window {
        Window { id: 7, program: program.into(), title: title.into() }
    }

    #[test]
    fn browsers_and_shared_programs_are_recognized() {
        for (path, name, kind) in [
            (r"C:\Program Files\Mozilla Firefox\firefox.exe", "firefox", Kind::Browser),
            (r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.EXE", "msedge", Kind::Browser),
            ("/usr/lib/firefox-esr/firefox-esr", "firefox-esr", Kind::Browser),
            ("/app/lib/firefox/firefox", "firefox", Kind::Browser),
            (r"C:\Program Files\WindowsApps\x\WindowsTerminal.exe", "WindowsTerminal", Kind::Shared),
            ("/usr/bin/python3.12", "python3.12", Kind::Shared),
            ("/app/bin/run", "run", Kind::Shared),
            ("", "", Kind::Shared),
            (r"C:\Program Files (x86)\Steam\steam.exe", "steam", Kind::Program),
            ("/usr/bin/footage", "footage", Kind::Program),
            ("/opt/größe/é", "é", Kind::Program),
        ] {
            let w = window(path, "");
            assert_eq!((w.name().as_str(), w.kind()), (name, kind), "{path}");
        }
    }

    #[test]
    fn titles_cannot_hide_text() {
        assert_eq!(clean_title(" Bank\u{202e}\u{200b}\n – Login "), "Bank – Login");
        assert_eq!(clean_title(&"x".repeat(5000)).len(), 200);
    }

    #[test]
    fn enter_only_when_asked_for() {
        assert_eq!(&**steps("me", "pw", false).unwrap(), b"me\tpw");
        assert_eq!(&**steps("me", "pw", true).unwrap(), b"me\tpw\n");
        assert_eq!(&**steps("", "pw", false).unwrap(), b"pw");
        assert_eq!(&**steps("me", "", false).unwrap(), b"me");
        assert!(steps("", "", true).is_err());
        assert!(steps("me\nrm -rf ~\n", "pw", false).is_err(), "a line break would be typed as Enter");
        assert!(steps("me", "p\tw", false).is_err());
    }

    #[test]
    fn typing_stops_as_soon_as_the_window_changes() {
        let mut typed = Vec::new();
        let mut checks = 0;
        let r = send(b"me\tsecret", || { checks += 1; checks <= 4 }, |s| { typed.push(s); Ok(()) });
        assert_eq!(r.unwrap_err(), STOPPED);
        assert_eq!(typed, [Step::Char('m'), Step::Char('e'), Step::Tab, Step::Char('s')]);
        assert_eq!(send(b"me", || false, |_| panic!("typed into the wrong window")).unwrap_err(), NOT_STARTED);
    }

    #[test]
    fn confirmations_belong_to_one_item_and_program() {
        let _g = crate::items::tests::config();
        let (a, b) = ("test:autotype-a", "test:autotype-b");
        change(a, |list, _| list.push("/opt/one".into()));
        change(a, |_, enter| *enter = true);
        let all = read_json(FILE);
        assert_eq!(programs(&all, a), ["/opt/one"]);
        assert!(presses_enter(&all, a));
        assert!(programs(&all, b).is_empty() && !presses_enter(&all, b));
        assert!(!all.to_string().contains("autotype-a"), "ids are not stored in the clear");
        autotype_options(a.into(), Some(false), Some("/opt/one".into()));
        assert!(read_json(FILE).get(item_key(a)).is_none());
    }
}
