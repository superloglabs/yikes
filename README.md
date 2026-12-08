# Yikes

macOS menu bar app that blocks infostealers and developer-toolchain tampering. See `design.md` for the threat model.

## How it works

Yikes ships its own Endpoint Security system extension (`Sources/YikesExtension`). Every rule is listed in [`rules.yaml`](rules.yaml), with why it exists and what each protected file gives an attacker. `design.md` explains how the rules are applied.

- Default deny: only the programs a rule lists may touch its files. Anything else asks you first; by default the program is paused until you answer.
- Install scripts (npm, pnpm, yarn, bun) and programs started with a code-injection option (`ELECTRON_RUN_AS_NODE`, `NODE_OPTIONS=--require …`, `--inspect`, …) get no allowances at all.
- Homebrew and pyenv can only be changed by processes started by an approved `brew` or `pyenv` command.
- Protection has a master switch and one switch per protection. Turning on is instant; turning off asks for Touch ID.
- Your own decisions (**Always allow** an app, **Allow until it quits** for one process) are stored apart from the rules and ask for Touch ID.
- The extension runs two Endpoint Security clients: one for file events on protected paths only, and one for every fork, exec and exit, which tracks install scripts and approved commands and checks every program start.
- The app controls the extension over XPC. The extension only accepts connections from `sh.yikes.Yikes` signed by team HD5775RQJH. State and the event log live in `/Library/Application Support/Yikes/`, owned by root.

### Changing the rules

Edit `rules.yaml`, then run `scripts/generate-rules.rb`. It writes `Sources/YikesCore/RulesJSON.swift`, which the app and the extension are built from; `scripts/build-dev.sh` runs it too, and a test fails if the two differ.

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
