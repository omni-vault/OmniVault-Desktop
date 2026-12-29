# OmniVault Desktop

Desktop companion of the [OmniVault browser extension](https://github.com/omni-vault/OmniVault): one window for several
password managers, resident in the tray, built with Tauri v2 and a Rust core. **Status: preview.** It works, but it has
not been reviewed by others yet; keep your other access to your vaults. The extension can be
connected with the app and fills in logins that you confirm in a window of the app.

## Accounts

Any number of accounts can be open at once. Their items are shown together or by account.

| Kind | How | Remarks |
|---|---|---|
| Bitwarden, Vaultwarden | server API | second factors: authenticator app, e-mail, YubiKey code, Duo, security key (see below); sign-in through an organization (SSO), API key, new-device code; organizations, attachments, Sends, emergency access (view); offline unlock (read-only). Accounts with encryption v2 are read-only. Not supported: accounts without a master password (Key Connector, trusted devices) |
| KeePass | `.kdbx` file | KDBX 4 read and write, older formats read-only; key files, history, attachments |
| pass, gopass | folder and GnuPG | GnuPG asks for the passphrase itself |
| HashiCorp Vault, OpenBao | server API | KV version 2; token or userpass |
| Passbolt | server API | v4 and v5 (encrypted metadata), second factor (authenticator app, YubiKey), sharing entries and folders with users and groups; the server's key is pinned |
| Psono | server API | second factor (authenticator app, YubiKey), shares; the server's signing key is pinned |
| 1Password | official program `op` | tested against a simulated program only |
| LastPass | official program `lpass` | tested against a simulated program only |
| Dashlane | official program `dcli` | read-only; tested against a simulated program only |

**Bitwarden sign-in.** Duo opens in a window of its own that has no access to the app and keeps no cookies. SSO opens in
the browser and answers on a local port (8065 to 8070); the master password is still needed to decrypt the vault.
Security keys are experimental: the exchange is tested with a key played in software, not with real hardware. Windows
shows its own dialog; on Linux and macOS keys that ask for a PIN do not work yet. Duo is tested against a simulated
service, SSO against Vaultwarden, encryption v2 against test vectors only.

What an account cannot store (for example custom fields) is written into the notes when items are copied into it.

## Features

- Search, folders, favorites, trash, account colors; select, move, copy, delete and restore several items
- Logins, cards, identities, notes and SSH keys with custom fields, password history, attachments, one-time codes
  (also read from a QR code picture)
- Copy or move items between accounts; mirror rules keep one-way copies of an account or folder up to date
- Generators for passwords, passphrases, PINs, user names and sample identities
- Password check: weak, reused, duplicate, without one-time code, http addresses; on request known breaches (Have I
  Been Pwned, only the first 5 characters of a SHA-1 leave the computer)
- Import: Bitwarden JSON (also encrypted), 1Password `.1pux`, Proton Pass (ZIP or PGP), KeePass `.kdbx` and XML, CSV.
  Export: Bitwarden JSON (plain or protected with a password), CSV
- Global shortcut (default `Ctrl+Shift+Space`) that shows the window, and hides it when it is in front
- Closing the window leaves the app in the tray, which it explains the first time; a setting makes closing quit it
- *Auto-type* types user name, `Tab` and password into the window that was active before OmniVault, after you have
  confirmed that window. OmniVault stays open behind it, or goes back to the tray if it was called up from there
  (Windows and X11, see [Security properties](#security-properties))
- Locks after idle time, with the screen, and after sleep; a PIN or, on Windows, *Windows Hello* can open the
  accounts again; Windows Hello on request also after a restart
- English, German, Spanish, French, Italian, Brazilian Portuguese, Japanese and simplified Chinese (all but German and
  English are machine translations; corrections are welcome)

Passkeys are shown, kept, copied and removed, but the app cannot sign in with them yet. Also not done: biometrics outside Windows,
macOS and Wayland variants, identity checks of the relay process on Windows, and packaging. Updates are built in but start with the first
release (see [Updates](#updates)).

## Files

Everything is in `~/.config/omnivault/` (Windows: `%APPDATA%\OmniVault`).

- `private.json`, encrypted and signed: security settings, server addresses, answers to security questions (allowed http
  servers, key derivations, checksums of programs, fingerprints of recipients), programs confirmed for auto-type, mirror
  rules, and which accounts a connected browser may use. See [Protected settings](#protected-settings).
- Readable, because it is needed before unlocking: other settings, the list of accounts without passwords, the time of
  the last look for updates and the newest version seen, a loaded update.
- Encrypted in their own way: offline snapshots of Bitwarden accounts, keys of connected browsers and, if set up, the
  keys for the PIN and Windows Hello.

### Protected settings

`private.json` is signed with a random key that is stored only encrypted with the keys of your Bitwarden accounts. A
second key, which can read the file but not sign it, is in the keychain of the system (Windows Credential Manager, Secret
Service on Linux), so that your settings apply from the start. On macOS the keychain is not used yet.

- Without a Bitwarden account the keychain holds the signing key. Without a usable keychain either, the file is not
  encrypted, and the settings say so.
- While the file cannot be read, strict settings apply: lock after 5 minutes, no copying, nothing counts as confirmed.
- If the file is missing or was changed, OmniVault shows the settings after unlocking and asks whether they are yours.
  It asks once after the update from a version that kept them readable, after a change of the encryption key of the
  Bitwarden account, and on another computer if there is no keychain entry and no Bitwarden account.
- Signing in to a saved Bitwarden account opens the offline copy first and connects only to the address in the protected
  file. Without a copy, or if it does not accept the password, OmniVault asks whether the address is right. Bitwarden's
  own servers need no question.
- Limits: this shows changes by other programs and by people with access to the files. It does not stop malicious
  software written against OmniVault in the same user account, which can read the keychain and put back an older file.

## Layout

| Path | Purpose |
|---|---|
| `crates/app` | Tauri app: tray, preloaded window, open accounts, commands for the window, IPC server |
| `crates/bitwarden` | Bitwarden protocol and encryption |
| `crates/providers` | All other account kinds, import, export, checks |
| `crates/passkey` | WebAuthn authenticator side (ES256, "none" attestation, Bitwarden Fido2Credential format) |
| `crates/ipc` | Frame format (identical to browser native messaging), local socket or Windows named pipe, same-user peer check |
| `crates/host` | Native-messaging relay: stdio to the core's socket; starts the app when the extension asks for its window |
| `crates/link` | Encrypted channel and pairing for the browser extension (Noise) |
| `crates/update` | Finds, checks and installs new versions |
| `ui` | Vanilla HTML/CSS/JS, no dependencies, strict CSP; texts in `i18n.js` (German) and `i18n-<code>.js` |
| `testvectors` | Shared passkey test vectors, generated from the extension's JavaScript implementation |

## Build and measure (Linux)

```sh
sudo apt install libwebkit2gtk-4.1-dev libgtk-3-dev libsoup-3.0-dev \
  libayatana-appindicator3-dev librsvg2-dev libssl-dev libudev-dev build-essential xdotool x11-utils scrot xvfb
cargo build --release -p omnivault-app -p omnivault-host --features omnivault-app/custom-protocol
python3 scripts/measure.py 5
```

Windows (from Linux): `cargo build --release --target x86_64-pc-windows-gnu -p omnivault-app --features omnivault-app/custom-protocol`

## Security properties

- Lists contain no secrets. An item's secrets reach the window only when it is opened; copying happens in the core.
- A Bitwarden or Vaultwarden server chooses how the master password is turned into a key. The app refuses settings
  outside these limits before it derives or sends anything, so that a compromised server cannot ask for a hash that is
  easy to guess:

  | Method | Setting | Minimum | Maximum |
  |---|---|---|---|
  | PBKDF2-SHA256 | iterations | 5,000 | 2,000,000 |
  | Argon2id | iterations | 2 | 10 |
  | Argon2id | memory | 16 MiB | 1,024 MiB |
  | Argon2id | parallelism | 1 | 16 |

  The minimum only stops extreme values and keeps old accounts working; it is not a recommendation. Bitwarden's default
  is 600,000 PBKDF2 iterations. An account below the minimum has to be raised in the web vault first. Offline snapshots
  are not checked, because unlocking them sends nothing to a server.
- The app stops and asks when something is new or has changed, and remembers the answer for exactly that value: a server
  address without encryption (http, except on this computer), a weaker key derivation than at the last sign-in, another
  or a changed external program (`gpg`, `git`, `op`, `lpass`, `dcli`), and new or changed keys of Passbolt recipients.
  Only the action that needs the answer waits; the app itself always starts.
- Values of Bitwarden accounts must carry a checksum, unless the account key itself is so old that it has none. Website
  addresses that do not match their stored checksum are left out.
- An export confirms every account in it with its own password, or with the PIN if it has none. After five wrong
  attempts everything is locked.
- Locking also closes open dialogs and clears the clipboard, generated passwords and half-finished sign-ins. A longest
  session (off by default) asks for the master passwords again, also with a PIN, Windows Hello or after a restart.
- The window is kept out of screenshots and shared screens on Windows and macOS (can be turned off; Linux has no such
  switch). Release builds keep their memory out of crash dumps, and on Linux away from debuggers of the same user.
- Offline copies of Bitwarden accounts can be deleted when they were not renewed for some days (off by default).
- On Linux the screen lock is noticed through `loginctl`. Where that does not work, the settings say so.
- Copying to the clipboard can be turned off completely (off by default). On Linux, text selected in an input field may
  still reach the X11 primary selection.
- Copied texts are marked so that Windows keeps them out of the clipboard history (Win+V) and does not synchronize them
  to other devices; on Linux they carry the hint that clipboard managers such as Klipper follow. Programs can ignore
  these marks, and can read the clipboard until it is cleared.
- Auto-type shows the target window and asks before it types into a program for the first time, separately for each item.
  For browsers, terminals, remote desktops and runtimes such as Java it asks every time, because there the program says
  little about what the window shows; a page can choose any title. Unknown browsers are treated as ordinary programs.
  The active window is compared before every character, and typing stops when it has changed. A few characters can still
  end up elsewhere if the focus changes at that moment, and the app cannot see which field is active. `Enter` is typed
  only for items where you switched it on, and entries with line breaks in user name or password are refused, because
  those would act as `Enter`. Off on Wayland and macOS, where the app cannot tell which window is active.
- Secrets in memory are wrapped in `Zeroizing` where the libraries allow it. Locking drops all open accounts.
- With a PIN, sessions are sealed in memory for a key pair whose private half is encrypted with the PIN (Argon2id). Five wrong attempts
  discard them. Nothing that opens a vault is stored on disk, except with the Windows Hello choice below.
- Windows Hello works in the same way, but the private half is encrypted with a key made from a signature that only
  Windows can create, with a key pair in the TPM (where there is one), after face, fingerprint or the Windows Hello PIN.
  It is not a yes-or-no question that another program could skip. Limits: whoever knows the Windows Hello PIN can open
  OmniVault, and malicious software in the same user account can show such a prompt itself. Confirm a prompt only after
  clicking in OmniVault; the app never opens one on its own, except right after signing in or for a protected item.
- *Also after a restart* (off by default) keeps the open accounts in `hello-session`, encrypted and authenticated with a key
  behind Windows Hello. Accounts whose session contains a master password (KeePass, Passbolt) are left out. *Use the master
  password* on the lock screen deletes the file, and so does turning the choice off.
- That choice needs a key in the TPM, because otherwise a copied disk would allow guessing the Windows Hello PIN. OmniVault
  asks Windows about the key itself (`NgcKeyImplType` of the Passport key storage provider, which Microsoft does not
  document) and shows the answer in the settings. If the answer is unclear, the choice cannot be turned on. If a later start
  finds a key protected by software only, OmniVault deletes the file and turns the choice off.
- Items that ask for the master password accept Windows Hello only for accounts where that was chosen after entering the
  master password. Exports do not accept it.
- The IPC socket directory is `0700`, the socket `0600`. The core and the relay also check that the directory belongs to the
  current user, that nobody else can write to it, and that the process on the other end has the same UID (macOS: untested).
- On Windows the core uses a named pipe that only the current user can open, never over the network. The core does not
  start its pipe when another program already took the name, and both ends check the user of the other one.
- The core keeps at most 16 connections and closes those that are silent for ten minutes or stop within a message.
- A browser is connected once with a six-digit code that has to be the same in the app and in the extension. The app accepts
  this only while it is unlocked, for two minutes and three attempts after *Connect a browser*. After that every connection
  is encrypted and both sides prove that they have the key of this pairing. A connected extension can ask whether OmniVault
  is locked, lock it, and ask for a login.
- **A login for the extension** always needs the app. The extension names the address of the page and of the frame with the
  form; OmniVault opens a window that shows the address, and the user picks the item and confirms. The extension is treated
  as if somebody else might control it: before the confirmation it learns nothing, and "refused", "nothing found" and "too
  late" are the same answer.
  - Only accounts that the user chose for this browser are offered (*Settings → Browsers → Accounts*, none at first).
  - Items for another address, forms embedded from another site and http pages for an https item come with a warning, and
    items without an address with a note. These are asked for every time.
  - The window can add the address of the page to such an item. After that there is no warning on this address any more, so
    this is never preselected, and not offered in forms of another site or, for an item with another address, over http.
  - Accounts of this browser that are still locked are named in the window. The question waits up to ten minutes while you
    sign in; the browser does not learn about it.
  - After a confirmation the same login goes to the same address of the same browser without another question until OmniVault
    is locked, as long as it is the only one that fits and has not changed. Items with a master password prompt always ask.
  - Refusing is preselected, Enter never confirms, and confirming works only after a moment. A double click confirms only a
    login that fits the page, and only if the window and its list were there for a moment before. There is one question at a time;
    it ends after two minutes. After two refusals in a row or eight questions in a minute the browser has to wait a minute.
  - What this cannot prevent: a page or an extension under somebody else's control can read a login that was confirmed for it,
    and an extension can name a wrong address. So compare the address in the window with the page you want to sign in to.
- While the window or the settings of a connected extension are open, OmniVault tells it by itself when it was unlocked or locked. This works
  for several browsers at the same time.
- The key of a pairing is stored in `browsers.json`, encrypted with the keys of the Bitwarden accounts that were open while
  pairing. Other kinds of accounts have no such key: with only those open, the browser is known until OmniVault is closed.
  This does not protect against malicious software that reads the memory of the app or the profile of the browser.
- Browsers may start the relay only for the published extension.
- Other programs of the same user can reach the socket, so it reveals nothing about a vault: it answers `ping` and `show`
  (opens the window). `list`, `hide` and `quit` work only with the demo vault used by the measurements.

- Updates are installed only as chosen by the person, and only when `update.json` of the release is signed with a key that is kept
  offline. The version number is part of what is signed, and a version older than one seen before is refused, so an old
  release cannot be passed off as a new one. See [Updates](#updates).

### Moving Windows Hello into the TPM

Windows Hello keeps its keys in software when it was set up before the TPM was turned on, new keys included. OmniVault then
says that the key is protected by software only. Windows has no documented way to move the keys; reports by
[Helge Klein](https://helgeklein.com/blog/checking-windows-hello-for-business-whfb-key-storage-tpm-hardware-or-software/)
and others describe deleting them and setting up Windows Hello again. The steps below worked on a computer with Windows 11 (build
26200). One of the reports had to repeat them, so look at the result in OmniVault afterwards.

**This deletes the Windows Hello PIN, face, fingerprint and, on current versions of Windows 11, all passkeys stored in
Windows** ([Microsoft](https://learn.microsoft.com/en-us/windows/security/identity-protection/hello-for-business/faq)).
Other programs that use Windows Hello have to be set up again. On a computer of an employer or school, ask the
administrators first.

1. Look at *Settings > Accounts > Passkeys* in Windows. For every account listed there, set up another way to sign in and
   try it.
2. Make sure that you know the password of your Windows account: lock the screen, choose *Sign-in options* and sign in with
   the password. If the password is not offered, turn off *For improved security, only allow Windows Hello sign-in for
   Microsoft accounts on this device* in *Settings > Accounts > Sign-in options*. Stop here if signing in with the
   password does not work.
3. In OmniVault, remove Windows Hello in the settings. Have your master passwords at hand.
4. Open a command prompt as yourself, not as administrator, and run `certutil -DeleteHelloContainer`.
5. Sign out, sign in with the password and set up the PIN, face and fingerprint again in the sign-in options.
6. Set up Windows Hello in OmniVault again. The settings show where the key is now.

Clearing the TPM is not part of this. It can lock you out of drives encrypted with BitLocker.

## Updates

At the first start the app asks how it should be updated; nothing is preselected, and before the answer it does not connect to
the update server. The settings can change the choice.

| Choice | What happens |
|---|---|
| Automatically in the background | asks once a day, loads and checks a new version silently, and installs it at the next start, or while the app rests locked in the tray without a window, a connected browser or an account that a PIN or Windows Hello can still open |
| Only tell me | asks once a day and shows a new version; it is installed after a click |
| Do not look for updates | never asks by itself; *Check now* still works |

The installer for Windows asks the same and passes the answer on: `omnivault-app --set-updates auto|notify|off` stores it for the
current user and ends.

Asking means loading `update.json` and `update.json.minisig` of the newest release from `github.com`, which forwards to
GitHub's file servers (`*.githubusercontent.com`). The requests carry the user agent `OmniVault-Desktop` without version or
system; GitHub sees the IP address. The app stores the time of the last check and the newest version seen (`updates.json`) and,
until it is installed, the loaded package (`update/`).

**Installing** replaces the app and the relay `omnivault-host` together. First the new app is started once to see that it runs
on this computer. Then the old files get a second name, and the new ones take their places, the app last and in one step. So an
app that starts is there at every moment. After a crash or a power failure in between, the next start puts the other files back
or keeps the finished update, so that all files belong to one version. Accounts and settings are not touched.

- After an installation for all users only an administrator can replace the files. The app loads the update, says that it is
  ready and lets Windows ask for the rights only after a click. A refusal changes nothing. With administrator rights the installed
  app checks signature, checksum and version again. If a power failure interrupts just this installation, the files match again
  after installing once more.
- On drives without hard links (FAT, exFAT) nothing is replaced; the app links to the download page.
- The updater of Tauri is not used: its signature covers the package but not the version number
  ([CVE-2026-95625](https://security-tracker.debian.org/tracker/CVE-2026-95625)).
- Limits: whoever can change the folder of the app can replace the app itself. Whoever controls the network or GitHub can hold
  updates back; the settings warn after 30 days without a successful check.
- Builds without a key in `crates/app/update-keys.txt` do not look for updates.

**Keys.** Made once with [minisign](https://jedisct1.github.io/minisign/), on a computer of the maintainer: `minisign -G -p
omnivault.pub -s omnivault.key`, and a second pair as a spare. Only the second lines of the two `.pub` files go into
`crates/app/update-keys.txt`. The `.key` files and their passwords never leave the maintainer; without both pairs installed
apps can no longer be updated.

**Release.** The version is in `Cargo.toml` and `crates/app/tauri.conf.json`.

1. Build and pack the program files: `OmniVault-<version>-windows-x86_64.zip`, `OmniVault-<version>-linux-x86_64.zip`, and make
   the [installer](#installer-for-windows) from the same files.
2. `node scripts/update-manifest.mjs <version> <folder> windows-x86_64=<zip> linux-x86_64=<zip>` writes `update.json`.
3. The maintainer compares version and checksums with the packages that were tested and signs: `minisign -S -s omnivault.key -m update.json`.
4. `cargo run -p omnivault-update --example verify -- <folder>` checks signature and packages.
5. Publish the packages, `update.json` and `update.json.minisig` as release `v<version>`, not as a pre-release. A faulty release
   is replaced by one with a higher number; withdrawing it does not help those who have seen it.

To try it, debug builds take another server and key from `OV_DEV_UPDATE_URL` and `OV_DEV_UPDATE_KEY`.

## Installer for Windows

`installer/omnivault.nsi` is built with [NSIS](https://nsis.sourceforge.io) 3 on Linux or Windows. `FILES` is a folder that
contains only `omnivault-app.exe`, `omnivault-host.exe` and, for builds with the GNU toolchain, `WebView2Loader.dll`:

    makensis -WX -DVERSION=1.2.3 -DFILES=/path/to/files -DOUT=/path/to/OmniVault-1.2.3-windows-x86_64-setup.exe installer/omnivault.nsi

It asks for whom OmniVault is installed and how it should be updated. Nothing is preselected at the first installation; later
ones keep the choices.

| | For all users | Only for me |
|---|---|---|
| Folder | `C:\Program Files\OmniVault` | `%LOCALAPPDATA%\Programs\OmniVault` |
| Administrator rights | for the installation and every update | never |
| Who can change the program | administrators | every program that the user starts, which can thereby reach the passwords |

- The folders are fixed, because Windows protects only its program folder from changes by other programs.
- The installer runs with the rights of the user. For all users a second run of it gets administrator rights and only copies
  files. After a refusal nothing has changed, and the page stays open.
- The app itself puts the files in place, in the same way as for an update. So an installation over an older version leaves an
  app that starts, also if it is cut off.
- Silent: `/S`, with `/CURRENTUSER` (default) or `/ALLUSERS`, and `/UPDATES=auto|notify|off`. Without `/UPDATES` the app asks at
  its first start. `/LANG=<number>` chooses the language.
- Uninstalling removes the program files and the entries for the current user's browsers. Accounts and settings in
  `%APPDATA%\OmniVault` stay.
- `scripts/installer-test.ps1` installs, replaces and removes OmniVault on a Windows without it, and photographs the pages. CI
  runs it; the question for administrator rights has to be tried by hand, because the machines of the CI do not ask.

## Tests

`cargo test --workspace` runs everything that needs no server. Tests against real servers are skipped unless their
variable is set; the scripts that start the servers are in the extension's repository under `test/`.

| Variable | Contents |
|---|---|
| `OV_VW_SEED` | output of `node scripts/seed-vaultwarden.mjs <extension checkout> http://127.0.0.1:8811` (`vaultwarden-server.sh`) |
| `OV_VW_SSO` | file written by `node scripts/sso-server.mjs <extension checkout> http://localhost:8814 <file>`, which keeps running as the identity provider; the Vaultwarden needs SSO switched on, see `.github/workflows/ci.yml` |
| `OV_BAO_SEED` | JSON file for a seeded OpenBao, see `crates/providers/tests/openbao.rs` |
| `OV_PSONO_SEED` | JSON file for a seeded Psono, see `crates/providers/tests/psono.rs` |
| `OV_PASSBOLT_SEED` | JSON file for a seeded Passbolt, see `crates/providers/tests/passbolt.rs` |
| `OV_EXTENSION` | extension checkout, for the simulated `op`, `lpass` and `dcli` |

`cargo deny check advisories bans sources` (configured in `deny.toml`) looks for known vulnerabilities and foreign sources in the
dependencies.

`node scripts/ui-texts.mjs` lists missing translations. `node scripts/ui-sizes.mjs <playwright package>` opens every view and
dialog in many window sizes and lists what is cut off, covered or out of reach. `cargo run -p omnivault-providers --example fixture -- demo.kdbx 40`
writes a database to try the window with; debug builds open accounts from `OV_DEV_ACCOUNTS` at start.
On Linux, debug builds imitate Windows Hello when `OV_DEV_HELLO` names a folder for its keys (a file `answer` in it with
`cancel` or `locked` plays the person). The real prompt can only be tried on Windows with Windows Hello set up.
A file `protection` with `software` or `unknown` plays another answer about the key.
Setting it up, locking, unlocking, cancelling and opening again after a restart were tried on Windows 11 (build 26200),
as was recognizing a key in software and in the TPM. Items that ask for the master password were not tried yet.

## Passkey test vectors

The extension (JavaScript) and this core (Rust) implement the same passkey logic. `testvectors/passkeys.json` is generated
from the extension's `src/lib/webauthn.js` and checked here:

```sh
cargo test -p omnivault-passkey                 # Rust against the vectors, writes testvectors/rust-assertions.json
node testvectors/verify-rust.mjs                # WebCrypto verifies the signatures Rust produced
node testvectors/verify-created.mjs <OmniVault checkout>   # the extension's code signs with a Rust-created passkey
node testvectors/generate.mjs <path to OmniVault checkout> > testvectors/passkeys.json   # regenerate (signatures differ per run)
```

## Native messaging

`scripts/install-native-host.py --host target/release/omnivault-host --chrome-id <ID>` registers the relay
(`org.omnivault.desktop`) for Firefox and Chromium browsers on Linux and macOS; `--uninstall` removes it.

## Benchmark

`cargo run --release -p omnivault-bitwarden --example bench -- seed.json pbkdf2 100,1000,5000` fills a throw-away
Vaultwarden account with a mixed vault (logins with TOTP and custom fields, cards, identities, notes, SSH keys, folders,
favorites, attachments) and measures sign-in, sync, decryption, offline unlock, search, item detail, report, export,
writes and attachments at each size. Use only a local test server and a throw-away account.

## Third-party data

The passphrase generator uses the EFF large word list (`crates/app/src/wordlist.txt`), © Electronic Frontier Foundation,
licensed under [CC BY 3.0 US](https://creativecommons.org/licenses/by/3.0/us/).

## License

MPL-2.0, see `LICENSE`.
