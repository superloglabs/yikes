# Yikes

macOS menu bar app that blocks infostealers and developer-toolchain tampering. See `design.md` for the threat model.

## How it works

Yikes ships its own Endpoint Security system extension (`Sources/YikesExtension`). The rules are built in (`Sources/YikesCore/Catalog.swift`) and applied to every user's home folder. The app has one switch: protection on or off.

Every rule blocks. See `design.md` for the full description of each protection.

| Protection | What the extension does |
|---|---|
| Pasted install lures | Blocks `osascript` password dialogs, and shell commands that decode base64 payloads or strip quarantine |
| Package install scripts | Anything started by an npm/pnpm/yarn/bun install script (`preinstall`, `install`, `postinstall`, `prepare`) can't read keychain files, SSH keys, cloud/npm credentials, wallets or browser cookies, can't change pyenv's scripts, and can't run `npm publish`, `npm token` and similar |
| Browser sessions & passwords | Only the browser itself (by Team ID) may read cookies, logins and wallet extensions |
| Keychain files, SSH keys & cloud credentials, crypto wallets | Built-in shell tools (`cp`, `cat`, `ditto`, `zip`, `curl`, `sqlite3`, `osascript`, shells, …) are denied |
| Shell & git config | Writes only by editors |
| Toolchain shims (pyenv) | Shell tools and install scripts can't write pyenv's scripts |

Install scripts are recognised by the `npm_lifecycle_event` variable package managers set for them. The extension marks the first process started with it and every process that process forks or execs, so clearing the environment or detaching doesn't drop the mark. The package manager itself is not marked, so `npm install` and `npm publish` you run yourself still read `~/.npmrc`.

- Turning protection on is instant. Turning it off asks for Touch ID.
- When something legitimate is blocked, the alert offers **Always allow** (a developer-signed app, permanently) and **Allow this process** (one running process, until it quits). Both ask for Touch ID. Allowed apps are listed per protection in the Yikes window, where you can remove them.
- The extension runs two Endpoint Security clients: one for file events on protected paths only, and one for every fork, exec and exit, which tracks install scripts and checks every exec.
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
