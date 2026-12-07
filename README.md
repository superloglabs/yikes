# Yikes

macOS menu bar app that blocks infostealers and developer-toolchain tampering. See `design.md` for the threat model.

## How it works

Yikes ships its own Endpoint Security system extension (`Sources/YikesExtension`). The rules are built in (`Sources/YikesCore/Catalog.swift`) and applied to every user's home folder. The app has one switch: protection on or off.

| Protection | What the extension does | Mode |
|---|---|---|
| Pasted install lures | Blocks `osascript` password dialogs, and shell commands that decode base64 payloads or strip quarantine | Block |
| Browser sessions & passwords | Only the browser itself (by Team ID) may read cookies, logins and wallet extensions | Block |
| Keychain files, SSH keys & cloud credentials, crypto wallets | Built-in shell tools (`cp`, `cat`, `ditto`, `zip`, `curl`, `sqlite3`, `osascript`, shells, …) are denied | Block |
| Shell & git config | Writes only by editors | Block |
| AI agent & MCP config, LaunchAgents, pyenv shims | Writes are recorded | Watch |

- Turning protection on is instant. Turning it off asks for Touch ID.
- When something legitimate is blocked, the alert offers **Always allow** (a developer-signed app, permanently) and **Allow this process** (one running process, until it quits). Both ask for Touch ID. Allowed apps are listed per protection in the Yikes window, where you can remove them.
- The app controls the extension over XPC. The extension only accepts connections from `sh.yikes.Yikes` signed by team HD5775RQJH. State and the event log live in `/Library/Application Support/Yikes/`, owned by root.

## Build and run

Needs an Apple Development certificate and two development provisioning profiles (app: System Extension; extension: Endpoint Security). Xcode is not required.

```sh
APP_PROFILE=path/to/app.provisionprofile EXT_PROFILE=path/to/ext.provisionprofile scripts/build-dev.sh
```

This builds, signs and installs `/Applications/Yikes.app`. Open it, turn protection on, then allow the extension and give it Full Disk Access when asked.

Tests (with only the Command Line Tools installed, the testing plugin path has to be passed):

```sh
swift test -Xswiftc -plugin-path -Xswiftc /Library/Developer/CommandLineTools/usr/lib/swift/host/plugins/testing
```

Debug helper: `YIKES_SNAPSHOT=out.png .build/debug/Yikes` renders the menu to a PNG.
