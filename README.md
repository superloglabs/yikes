<p>
  <a href="https://yikes.sh"><img src="docs/images/logo.webp" alt="Yikes" width="132"></a>
</p>

Yikes is a free, open-source app that watches sensitive files on your Mac (keychain, SSH keys, browser sessions and cookies), and alerts you when a suspicious program is trying to read them.

<p>
  <img src="docs/images/prompt.png" alt="Yikes asks whether node, started by an npm install script, may read your Chrome cookies" width="712">
</p>

[yikes.sh](https://yikes.sh) · [Rules](rules.yaml) · [Superlog](https://superlog.sh)

## Why

In 2026, Binance was hacked through several developer laptops. NPM packages get infected by code that steals credentials from developer laptops.

Developers often:

- need to install tooling from **untrusted sources**
- have access to **sensitive systems** (infrastructure, databases)

## How

Yikes uses **Endpoint Security**, a C API that Apple provides to certain developers. macOS tells Yikes about programs that try to access sensitive files.

Yikes will show you a prompt allowing you to approve or deny this access.

## Get Yikes

Leave your email at [yikes.sh](https://yikes.sh/#get) to get notified when a signed build of Yikes is available.

## Rules

Every rule Yikes enforces is in [`rules.yaml`](rules.yaml), with why it exists and what each protected file gives an attacker.

- Default deny: only the programs a rule lists may touch its files. Anything else asks you first; by default the program is paused until you answer.
- Install scripts (npm, pnpm, yarn, bun) and programs started with a code-injection option (`ELECTRON_RUN_AS_NODE`, `NODE_OPTIONS=--require …`, `--inspect`, …) get no allowances at all.
- Homebrew and pyenv can only be changed by processes started by an approved `brew` or `pyenv` command.
- Protection has a master switch and one switch per protection. Turning on is instant; turning off asks for Touch ID.
- Your own decisions (**Always allow** an app, **Allow until it quits** for one process) are stored apart from the rules and ask for Touch ID.

To change the rules, edit `rules.yaml`, then run `scripts/generate-rules.rb`. It writes `Sources/YikesCore/RulesJSON.swift`, which the app and the extension are built from. `scripts/build-dev.sh` runs it too, and a test fails if the two differ.

## Build Yikes

Yikes is in research preview. We are waiting for Apple to approve our access to Endpoint Security, which is needed to ship a signed build.

In the meantime, leave us a star.

If you're a member of the Apple Developer Program, you can build a copy of Yikes yourself. A development build runs only on Macs registered to your team.

### 1. Requirements

- macOS 15 or later
- A paid [Apple Developer Program](https://developer.apple.com/programs/) membership
- Command Line Tools with Swift 6 (`xcode-select --install`). Xcode is not required.

### 2. Create a signing certificate

Skip this if `security find-identity -v -p codesigning` already lists an `Apple Development` identity.

1. Open Keychain Access → Keychain Access menu → Certificate Assistant → **Request a Certificate From a Certificate Authority**. Enter your email, choose **Saved to disk**, and save the `.certSigningRequest` file.
2. In the [developer console](https://developer.apple.com/account/resources/certificates/list), go to **Certificates** → **+** → **Apple Development**, and upload the request.
3. Download the certificate and double-click it to add it to your login keychain.

### 3. Register your Mac

1. Get your Mac's Provisioning UDID:

   ```sh
   system_profiler SPHardwareDataType | grep "Provisioning UDID"
   ```

2. In the developer console, go to **Devices** → **+**. Platform: **macOS**. Paste the UDID as the Device ID.

### 4. Register the two App IDs

Bundle IDs are unique across Apple, so use your own prefix. These steps use `com.example.Yikes`.

1. **Identifiers** → **+** → **App IDs** → **App**.
   - Bundle ID (explicit): `com.example.Yikes`
   - Capabilities: turn on **System Extension**.
2. **Identifiers** → **+** → **App IDs** → **App** again, for the extension.
   - Bundle ID (explicit): `com.example.Yikes.EndpointSecurity` (the app's ID followed by `.EndpointSecurity`)
   - Capabilities: turn on **Endpoint Security**.

### 5. Create two development provisioning profiles

1. **Profiles** → **+** → **macOS App Development**.
2. Choose the app ID `com.example.Yikes`, your Apple Development certificate and your Mac. Name it (e.g. `Yikes Dev App`), generate it and download it.
3. Repeat for `com.example.Yikes.EndpointSecurity` (e.g. `Yikes Dev Extension`).

If you add a Mac or a certificate later, edit both profiles to include it and download them again.

### 6. Point the code at your team

Your Team ID is under **Membership details** in the developer console. Set your Team ID and bundle IDs in two places:

- `Sources/YikesCore/ExtensionAPI.swift`: `teamID`, `appID` and `extensionID`. The extension only accepts connections from the app with this ID and team.
- `scripts/build-dev.sh`: `APP_ID` and `EXT_ID`. The Team ID is passed as `TEAM_ID` below.

### 7. Build and install

```sh
TEAM_ID=YOURTEAMID \
APP_PROFILE=~/Downloads/Yikes_Dev_App.provisionprofile \
EXT_PROFILE=~/Downloads/Yikes_Dev_Extension.provisionprofile \
scripts/build-dev.sh
```

The script checks that both profiles match your team, bundle IDs and Mac, and that they carry the System Extension and Endpoint Security entitlements. It then generates the rules, builds both targets in release mode, signs them, and installs `/Applications/Yikes.app`. macOS only activates system extensions from `/Applications`. If you have more than one Apple Development certificate, pick one with `SIGN_ID="Apple Development: Name (ID)"`.

### 8. First launch

1. Open Yikes from `/Applications`. It runs in the menu bar.
2. Turn protection on. macOS asks to allow the extension: go to System Settings → General → Login Items & Extensions → **Endpoint Security Extensions** and turn on Yikes.
3. Go to System Settings → Privacy & Security → **Full Disk Access** and turn on **Yikes Endpoint Security**.

The Yikes window lists these steps and opens the right System Settings page for each. To update, pull and run the build script again; macOS replaces the running extension with the new one.

## License

Yikes is released under the [MIT License](LICENSE).

---

Yikes is brought to you by [Superlog](https://superlog.sh).
