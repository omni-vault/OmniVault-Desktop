# OmniVault Desktop

Desktop companion of the [OmniVault browser extension](https://github.com/omni-vault/OmniVault): a tray-resident
Tauri v2 app with a Rust core. **Status: early prototype**, not usable yet. It measures whether the window can be
shown fast, proves the local IPC path between the extension and the core, and contains the passkey core.

## Layout

| Path | Purpose |
|---|---|
| `crates/ipc` | Frame format (identical to browser native messaging), socket path, same-user peer check |
| `crates/app` | Tauri app: tray, hidden preloaded window, in-memory demo vault, IPC server |
| `crates/host` | Native-messaging relay: stdio to the core's socket, with an operation allow-list |
| `ui` | Vanilla HTML/CSS/JS, no dependencies, strict CSP |
| `crates/passkey` | WebAuthn authenticator side (ES256, "none" attestation, Bitwarden Fido2Credential format) |
| `testvectors` | Shared passkey test vectors, generated from the extension's JavaScript implementation |
| `scripts/measure.py` | Functional checks and timings under Xvfb |

## Build and measure (Linux)

```sh
sudo apt install libwebkit2gtk-4.1-dev libgtk-3-dev libsoup-3.0-dev \
  libayatana-appindicator3-dev librsvg2-dev libssl-dev build-essential xdotool x11-utils scrot xvfb
cargo build --release -p omnivault-app -p omnivault-host --features omnivault-app/custom-protocol
python3 scripts/measure.py 5
```

## Security properties checked

- The list view and the `list` IPC operation return titles and user names only; secrets stay in the core.
- The socket directory is `0700`, the socket `0600`, and the core also checks `SO_PEERCRED` against its own UID.
- The relay forwards `ping`, `list`, `show` and `hide` only; `quit` and unknown operations are refused.
- Secrets in memory are wrapped in `Zeroizing`.

## Shortcuts and auto-type

- A global shortcut (default `Ctrl+Shift+Space`, changeable in Settings, empty = off) opens the window with the search box focused.
- *Auto-type* (button on a login, or `Enter` in the search box for the first match) hides the window and types
  user name, `Tab`, password and `Enter` into the window that had the focus before. It sends key events and does not use the clipboard.
  Works on Windows and X11; Wayland sessions usually block synthetic input.
- *Import / Export* handles Bitwarden JSON (all item types) and CSV (logins, notes); exports ask for the master password and are plain text.
- Columns can be resized by dragging their borders (double-click resets); each column scrolls on its own.

## Not done

Passkeys in the vault, biometrics and keychain unlock, a native master-password dialog, macOS and Wayland variants,
identity checks of the relay process on Windows, Send, import and export, other password managers,
breach checks, packaging.

## Passkey test vectors

The extension (JavaScript) and this core (Rust) implement the same passkey logic. `testvectors/passkeys.json` is generated
from the extension's `src/lib/webauthn.js` and checked here:

```sh
cargo test -p omnivault-passkey                 # Rust against the vectors, writes testvectors/rust-assertions.json
node testvectors/verify-rust.mjs                # WebCrypto verifies the signatures Rust produced
node testvectors/verify-created.mjs <OmniVault checkout>   # the extension's code signs with a Rust-created passkey
node testvectors/generate.mjs <path to OmniVault checkout> > testvectors/passkeys.json   # regenerate (signatures differ per run)
```

## License

MPL-2.0, see `LICENSE`.

## Bitwarden / Vaultwarden core

`crates/bitwarden` logs in (PBKDF2 or Argon2id), syncs and decrypts a vault (personal items, folders, item keys,
organization items). Lists contain no secrets; secrets are zeroized on drop. Accounts with a second factor or with
encryption v2 return a clear error. Integration tests run against a real Vaultwarden:

```sh
# in an OmniVault extension checkout: sh test/vaultwarden-server.sh start   (VW_PORT=8811)
node scripts/seed-vaultwarden.mjs <extension checkout> http://127.0.0.1:8811 > /tmp/seed.json
OV_VW_SEED=/tmp/seed.json cargo test -p omnivault-bitwarden
```

Without `OV_VW_SEED` the server tests are skipped. The second-factor test turns on an authenticator for a seeded account and may wait up to 31 s for the next code.

## Native messaging

`scripts/install-native-host.py --host target/release/omnivault-host --chrome-id <ID>` registers the relay
(`org.omnivault.desktop`) for Firefox and Chromium browsers on Linux and macOS; `--uninstall` removes it.

## Using the app

Start `omnivault-app`; it opens its window (switchable in Settings), stays in the tray when the window is closed
(also switchable: closing can quit instead), starts locked and asks for server, e-mail and master password
(and a verification code for accounts with a second factor). After the first sign-in an offline snapshot is kept in
`~/.config/omnivault/` (mode 0600; secrets stay encrypted), so the vault also unlocks without a network.
Copied secrets leave the clipboard after 30 s; the vault locks itself after 5 minutes without use
(`OV_AUTOLOCK_SECS`).

Several accounts (on one or more servers) can be unlocked at the same time: their items are shown together with the
account named under each entry, the sidebar filters by account, folders, reports, import and export work per account,
and each account has its own offline snapshot (`cache-<id>.json`) and can be locked or forgotten on its own. A single
account from an older version is picked up automatically.

Logins can be created, edited and moved to the trash (not when the vault was unlocked offline); a password generator
is built in. Other item types (notes, cards, identities) are listed and can be searched but not yet edited.

## Benchmark

`cargo run --release -p omnivault-bitwarden --example bench -- seed.json pbkdf2 100,1000,5000` fills a throw-away
Vaultwarden account with a mixed vault (logins with TOTP and custom fields, cards, identities, notes, SSH keys, folders,
favorites, attachments) and measures sign-in, sync, decryption, offline unlock, search, item detail, report, export,
writes and attachments at each size. Use only a local test server and a throw-away account.

## Third-party data

The passphrase generator uses the EFF short word list 2.0 (`crates/app/src/wordlist.txt`), © Electronic Frontier
Foundation, licensed under [CC BY 3.0 US](https://creativecommons.org/licenses/by/3.0/us/).
