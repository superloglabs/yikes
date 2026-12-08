<p>
  <a href="https://yikes.sh"><img src="docs/images/logo.webp" alt="Yikes" width="132"></a>
</p>

Yikes is a free, open-source app that watches sensitive files on your Mac (keychain, SSH keys, browser sessions and cookies), and alerts you when a suspicious program is trying to read them.

<p>
  <img src="docs/images/prompt.png" alt="Yikes asks whether node, started by an npm install script, may read your Chrome cookies" width="712">
</p>

[yikes.sh](https://yikes.sh) · [Rules](rules.yaml) · [Design](docs/design.md) · [Superlog](https://superlog.sh)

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

## Build Yikes

Yikes is in research preview. We are waiting for Apple to approve our access to Endpoint Security.

In the meantime, leave us a star.

If you're a member of the Apple Developer Program, you can build a copy of Yikes yourself. You need an Apple Development certificate and two development provisioning profiles (app: System Extension; extension: Endpoint Security). Xcode is not required.

```sh
APP_PROFILE=path/to/app.provisionprofile EXT_PROFILE=path/to/ext.provisionprofile scripts/build-dev.sh
```

This builds, signs and installs `/Applications/Yikes.app`. Open it, turn protection on, then allow the extension and give it Full Disk Access when asked.

## Rules

Every rule Yikes enforces is in [`rules.yaml`](rules.yaml), with why it exists and what each protected file gives an attacker. [`docs/design.md`](docs/design.md) explains how the rules are applied.

- Default deny: only the programs a rule lists may touch its files. Anything else asks you first; by default the program is paused until you answer.
- Install scripts (npm, pnpm, yarn, bun) and programs started with a code-injection option (`ELECTRON_RUN_AS_NODE`, `NODE_OPTIONS=--require …`, `--inspect`, …) get no allowances at all.
- Homebrew and pyenv can only be changed by processes started by an approved `brew` or `pyenv` command.
- Protection has a master switch and one switch per protection. Turning on is instant; turning off asks for Touch ID.
- Your own decisions (**Always allow** an app, **Allow until it quits** for one process) are stored apart from the rules and ask for Touch ID.

To change the rules, edit `rules.yaml`, then run `scripts/generate-rules.rb`. It writes `Sources/YikesCore/RulesJSON.swift`, which the app and the extension are built from. `scripts/build-dev.sh` runs it too, and a test fails if the two differ.

## Development

| Path | What it is |
| --- | --- |
| `Sources/Yikes` | The menu bar app |
| `Sources/YikesExtension` | The Endpoint Security system extension |
| `Sources/YikesCore` | Rule engine, policy and the XPC API, shared by both |
| `Tests/YikesCoreTests` | Tests |
| `scripts/` | Build and rule generation |

The extension runs two Endpoint Security clients: one for file events on protected paths only, and one for every fork, exec and exit, which tracks install scripts and approved commands and checks every program start.

The app controls the extension over XPC. The extension only accepts connections from `sh.yikes.Yikes` signed by team HD5775RQJH. State and the event log live in `/Library/Application Support/Yikes/`, owned by root.

Tests (with only the Command Line Tools installed, the testing plugin path has to be passed):

```sh
swift test -Xswiftc -plugin-path -Xswiftc /Library/Developer/CommandLineTools/usr/lib/swift/host/plugins/testing
```

Debug helper: `YIKES_SNAPSHOT=out.png .build/debug/Yikes` renders the menu to a PNG.

---

Yikes is brought to you by [Superlog](https://superlog.sh).
