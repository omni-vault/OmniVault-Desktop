#!/usr/bin/env python3
"""Registers the OmniVault desktop relay (`omnivault-host`) for native messaging in Firefox and Chromium browsers.

    python3 scripts/install-native-host.py --host target/release/omnivault-host --chrome-id <EXTENSION-ID>
    python3 scripts/install-native-host.py --uninstall

Linux and macOS only (manifest files). Windows needs registry keys and is not implemented yet.
Only browsers whose profile folder exists are touched. The host name is `org.omnivault.desktop`.
"""
import argparse, json, os, platform, sys

NAME = "org.omnivault.desktop"
FIREFOX_ID = "omnivault@royaltysoft.works"
HOME = os.path.expanduser("~")

if platform.system() == "Darwin":
    LIB = os.path.join(HOME, "Library/Application Support")
    FIREFOX = [os.path.join(LIB, "Mozilla/NativeMessagingHosts")]
    CHROME = [os.path.join(LIB, p, "NativeMessagingHosts") for p in
              ("Google/Chrome", "Chromium", "BraveSoftware/Brave-Browser", "Microsoft Edge")]
elif platform.system() == "Linux":
    FIREFOX = [os.path.join(HOME, ".mozilla/native-messaging-hosts")]
    CHROME = [os.path.join(HOME, ".config", p, "NativeMessagingHosts") for p in
              ("google-chrome", "chromium", "BraveSoftware/Brave-Browser", "microsoft-edge")]
else:
    sys.exit("This installer supports Linux and macOS only.")


def present(folder):
    # the browser's profile folder is the parent of NativeMessagingHosts (Firefox: ~/.mozilla)
    return os.path.isdir(os.path.dirname(folder))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", help="path of the omnivault-host binary")
    ap.add_argument("--chrome-id", action="append", default=[], help="extension ID (repeatable)")
    ap.add_argument("--uninstall", action="store_true")
    a = ap.parse_args()

    if a.uninstall:
        for d in FIREFOX + CHROME:
            p = os.path.join(d, NAME + ".json")
            if os.path.exists(p):
                os.remove(p)
                print("removed", p)
        return
    if not a.host or not os.access(a.host, os.X_OK):
        sys.exit("--host must point to the built omnivault-host binary")
    host = os.path.abspath(a.host)
    base = {"name": NAME, "description": "OmniVault desktop relay", "path": host, "type": "stdio"}
    wrote = 0
    for d in FIREFOX:
        if present(d):
            os.makedirs(d, exist_ok=True)
            json.dump({**base, "allowed_extensions": [FIREFOX_ID]}, open(os.path.join(d, NAME + ".json"), "w"), indent=2)
            print("registered for Firefox:", d); wrote += 1
    if a.chrome_id:
        for d in CHROME:
            if present(d):
                os.makedirs(d, exist_ok=True)
                json.dump({**base, "allowed_origins": [f"chrome-extension://{i}/" for i in a.chrome_id]},
                          open(os.path.join(d, NAME + ".json"), "w"), indent=2)
                print("registered for", d); wrote += 1
    elif any(present(d) for d in CHROME):
        print("Chromium browsers found but no --chrome-id given: skipped")
    if not wrote:
        print("no browser profile folder found; nothing registered")


main()
