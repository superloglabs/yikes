# Yikes

Yikes is a macOS app that protects browser sessions, local credentials, shell config and pyenv against infostealers and supply-chain attacks.

---

## Problem

Developer laptops have recently been targets of very powerful attacks (see Binance 2026 hacks):

1. **Malvertising / ClickFix Infostealers (e.g., Fake Homebrew → MacSync Stealer)**
   - Developer pastes a spoofed `curl | sh` or `base64 -d | zsh` install command from a poisoned search ad or website.
   - Payload strips `com.apple.quarantine`, optionally pops a fake `osascript` password dialog (`display dialog ... with hidden answer`), and steals browser cookies/wallets (bypassing MFA), `login.keychain-db`, `~/.ssh`, `~/.aws`, and `~/.kube` in seconds.
2. **Untrusted Repo / Toolchain Hijacks (e.g., Fake Interview Repo → `pyenv` Swap)**
   - Developer clones and runs an external repository (`setup.sh`, `npm postinstall`, `pip install`, or `.vscode/tasks.json`).
   - Script silently overwrites trusted developer binaries/shims or persistence files (`/opt/homebrew/Cellar/pyenv/.../libexec/pyenv`, `~/.zshenv`, `~/.gitconfig`, `~/.ssh/config`, `~/.cursor/mcp.json`, `~/Library/LaunchAgents`) with a custom 0-day implant.

Big companies have expensive solutions to protect devices, but there seems to be no easy-to-install solution for indie devs / small teams.

---

## How Yikes works

Yikes is two programs:

- **Yikes.app**: a menu bar app. It shows status, alerts and history, and sends commands to the extension.
- **Yikes Endpoint Security extension**: a system extension inside the app bundle. It runs as root, sees file and process events through Apple's Endpoint Security API, and allows or refuses each one.

The rules are built in. The user can only:

1. turn protection on or off,
2. permanently allow a developer-signed app for a protection ("Always allow"),
3. let one running process through until it quits ("Allow this process").

Every rule blocks. There is no "record only" mode. A refused file access fails with `Operation not permitted` (EPERM). A refused exec is killed before the new program starts. Every refusal is written to the event log and shown as an alert, except the one quiet case described under [Package install scripts](#2-package-install-scripts).

### Where the rules come from

`Sources/YikesCore/Catalog.swift` builds the rules for one home folder. The extension builds them for every user folder in `/Users` that has a `Library` folder and merges the results. It rebuilds them:

- at start,
- when the app changes state (on/off, allowed apps),
- every 5 minutes, to pick up new users and newly installed browsers and editors.

Decisions are made by `Sources/YikesCore/Decider.swift` and `Evaluator.swift`. These are pure functions over the rules, so they are unit tested without the kernel.

### Recognising programs

Programs are identified by code signature, not by path or name. A rule lists programs as matchers built from:

- **team ID**: the developer's Apple team, e.g. `EQHXZ8M8AV` for Google;
- **signing ID**: e.g. `com.apple.cat`;
- **platform binary**: signed by Apple as part of macOS;
- **binary path**: a last resort for programs with only an ad-hoc signature.

Apple's shell tools are matched as "platform binary + signing ID". A copy of `/bin/cat` re-signed by someone else does not match.

### Rule types

Each protection has one or more rules. A rule has a list of paths, an access type (read and write, or write only) and one of three kinds:

| Kind | Meaning |
|---|---|
| Only allowed | Only the listed programs may access the paths. Everything else is refused. |
| Denied | The listed programs may not access the paths. Everything else is allowed. |
| Denied to install scripts | Any process started by a package install script may not access the paths, whatever program it is. |

Paths are absolute, may contain `*` within one path component, and may cover everything under a folder. Dotfiles are also listed under their symlink target, because Endpoint Security reports resolved paths.

Protections can also have **exec rules**: conditions on a program's arguments, checked when it is about to start.

### The "shell tools" list

Several protections deny a fixed list of Apple programs that stealer scripts use to read, pack and send files. These are on every Mac, so a pasted script can always count on them:

`cp`, `mv`, `cat`, `ditto`, `zip`, `tar`, `sqlite3`, `curl`, `base64`, `openssl`, `scp`, `rsync`, `perl`, `xxd`, `hdiutil`, `dd`, `nc`, `osascript`, `zsh`, `bash`, `sh`, `dash`, `head`, `strings`, `find`.

The shells are on the list because a shell can read a file with no other program, e.g. `t=$(<~/.npmrc)`. Without them, a script could get around the list by changing one line.

---

## Protections

| # | Protection | Watches | Blocks |
|---|---|---|---|
| 1 | Pasted install lures | Program starts | Fake password dialogs, base64-decoded payloads, quarantine removal |
| 2 | Package install scripts | Credentials, browser data; program starts | Any read by an npm/pnpm/yarn/bun install script; publishing from one |
| 3 | Browser sessions & passwords | Cookies, saved logins, wallet extensions | Anything except the browser itself and Time Machine |
| 4 | Keychain files | `~/Library/Keychains` | The shell tools |
| 5 | SSH keys & cloud credentials | SSH private keys, cloud and registry credentials | The shell tools |
| 6 | Crypto wallets | Desktop wallet folders | The shell tools |
| 7 | Shell & git config | Writes to shell, git and SSH config | Anything except editors |
| 8 | Toolchain shims | Writes to pyenv's scripts | The shell tools and install scripts |

The order matters. When several protections cover the same file, the first one that refuses gives the reason shown in the alert. "Package install scripts" comes before the other credential protections so the alert names the package.

### 1. Pasted install lures

Exec rules that only apply to Apple's own binaries:

- **`osascript`** whose arguments contain `hidden answer`, or `display dialog` together with `password`. Message: "Blocked a script asking for your password".
- **`sh`, `zsh`, `bash`, `dash`** whose arguments contain `hidden answer`, `com.apple.quarantine`, `base64 -d`, `base64 -D`, `base64 --decode` or `base64 -di`. Message: "This command decodes a hidden payload or disables Gatekeeper". This covers `curl … | base64 -d | sh` style commands when they are passed to a shell with `-c`.
- **`xattr`** with `-d com.apple.quarantine`, or with `-c` (clear all attributes). Message: "Removing quarantine disables Gatekeeper checks for this file".

These rules match the command text only. They don't look at the file the command acts on.

### 2. Package install scripts

npm supply-chain attacks run code in a package's install script. That code runs as `node`, `sh` or any binary the package ships. The same `node` binary also runs npm itself, so the program alone can't tell them apart. Yikes recognises install scripts by where they started instead.

**Marking.** Package managers start lifecycle scripts with `npm_lifecycle_event` and related variables in the environment. npm, pnpm, yarn (classic and Berry) and bun all do this. When a program starts with `npm_lifecycle_event` set to one of these values, the extension marks it as an install script:

`preinstall`, `install`, `postinstall`, `prepare`, `preprepare`, `postprepare`, `prepublish`, `dependencies`.

Scripts the user starts (`npm run build`, `npm test`) and `npm publish`'s own scripts are not marked. Release scripts legitimately publish, and the user started them.

The mark records:

- the event, e.g. `postinstall`;
- the package, from `npm_package_name`;
- the package manager, from the first word of `npm_config_user_agent`.

**Inheritance.** Everything a marked process forks or starts is marked too. The mark stays even if the process clears its environment, or detaches and gets reparented to launchd. A new install script further down the tree replaces the mark, so alerts name the nearest package. The package manager process itself is never marked: only the children it starts for scripts are.

**What marked processes can't do:**

- Read or write SSH private keys, cloud and registry credentials, `~/.npmrc`, `~/Library/Keychains`, wallet folders, or browser cookies, logins and wallet extensions. The full path list is the union of protections 3–6.
- Write to pyenv's scripts (protection 8).
- Run npm, pnpm, yarn or bun with any of these commands: `publish`, `unpublish`, `deprecate`, `dist-tag`, `owner`, `access`, `token`, `adduser`, `add-user`, `login`. This works however the package manager is started: `npm publish`, `node …/npm-cli.js publish`, `/usr/bin/env node …/bin/npm publish`, `node .yarn/releases/yarn-4.x.cjs npm publish`, `bun publish`. The command can appear anywhere after the package manager, so flags like `--loglevel silent` can't hide it.

The alert's "Why" says e.g. "Started by the postinstall script of evil-pkg (npm)".

**The quiet case.** Some packages' install scripts run `npm install` as a fallback when their platform-specific binary package is missing. Examples: esbuild, workerd, @swc/core. That nested npm is marked, and it reads `~/.npmrc` while loading its config. Yikes refuses the read without an alert when both of these are true:

- the file is `~/.npmrc`;
- the process is the package manager itself, meaning its first three arguments include an `npm`, `npm-cli.js`, `pnpm`, `yarn` or `bun` executable.

npm handles an unreadable config file by ignoring it, so public-registry installs still work. Any other program reading `~/.npmrc` from an install script still alerts. So does the same npm reading any other protected file.

**How tracking works in the extension.**

- A second Endpoint Security client receives fork, exit and exec events for every process on the Mac.
- On exec, it reads only the environment variables that start with `npm_`, decides the mark for the new program, records it, and then answers. File events from the new program therefore already see the mark.
- Processes are identified by pid plus pid version, so a reused pid isn't mistaken for an old process.
- If a file event arrives from a fork that hasn't been recorded yet, the parent's mark is used. The parent's pid version is checked when macOS provides it.
- Entries are removed on exit. Every 5 minutes, entries for processes that no longer exist are dropped.
- Tracking runs even while protection is off, so processes started before it was switched on are still known.

### 3. Browser sessions & passwords

For each installed browser (Chrome, Brave, Edge, Arc, Vivaldi, Firefox), only that browser (matched by its team ID) and Time Machine may read or write:

- Chromium browsers: `Cookies`, `Login Data`, `Web Data`, `Network/Cookies` in every profile, and `Local Extension Settings/` (where wallet extensions like MetaMask and Phantom keep their vaults).
- Firefox: `cookies.sqlite`, `logins.json`, `key4.db` in every profile.

A browser that isn't installed, or whose signature can't be read, has no rule.

### 4. Keychain files

The shell tools can't read or write anything under `~/Library/Keychains` (e.g. copying `login.keychain-db`). Keychain access through Apple's Security framework is not affected: it goes through `securityd`, which isn't on the list.

### 5. SSH keys & cloud credentials

The shell tools can't read or write:

- `~/.ssh/id_rsa`, `id_ecdsa`, `id_ed25519`, `id_dsa`, `id_ecdsa_sk`, `id_ed25519_sk`
- `~/.aws/credentials`, `~/.aws/sso/cache/`
- `~/.config/gcloud/`, `~/.azure/`
- `~/.kube/config`, `~/.docker/config.json`
- `~/.netrc`, `~/.git-credentials`, `~/.config/gh/hosts.yml`, `~/.config/hub`
- `~/.npmrc`, `~/.pypirc`

`ssh`, `git`, `aws`, `gcloud`, `kubectl`, `docker`, `gh`, `npm` and other tools that read their own credentials are not on the list, so they work normally.

### 6. Crypto wallets

The shell tools can't read or write: Exodus, Atomic, Ledger Live, Electrum (`~/Library/Application Support/Electrum` and `~/.electrum`), `Bitcoin/wallets`, Guarda, Coinomi.

### 7. Shell & git config

Writes only. Only editors may change:

`~/.zshenv`, `.zprofile`, `.zshrc`, `.zlogin`, `.zlogout`, `.bashrc`, `.bash_profile`, `.profile`, `~/.config/fish/config.fish`, `~/.gitconfig`, `~/.config/git/config`, `~/.ssh/config`, `~/.ssh/authorized_keys`, `~/.ssh/rc`, `~/.curlrc`, `~/.config/pip/pip.conf`.

Editors are:

- VS Code, Cursor, Zed, Sublime Text, BBEdit, Nova and Windsurf, by team ID, when installed;
- Apple's `vim`, `nano` and TextEdit;
- the Command Line Tools `git`, so `git config --global` works.

Other apps can be added with "Always allow".

### 8. Toolchain shims

Writes only, to:

- `~/.pyenv/libexec/` and `~/.pyenv/bin/`
- `/opt/homebrew/Cellar/pyenv/*/libexec/` and `/usr/local/Cellar/pyenv/*/libexec/`, when pyenv is installed with Homebrew.

Two rules apply: the shell tools can't write there, and install scripts can't write there. This covers a setup script doing `cp implant …/libexec/pyenv` or `cat > …`, and a postinstall script that rewrites the file.

Writers outside these two rules are allowed. That is what keeps `brew upgrade pyenv` (Homebrew's Ruby) and `pyenv update` (git) working. Reads are never blocked, because pyenv runs these scripts on every `python` call, including from install scripts.

---

## Alerts and exceptions

### Alert

When something is refused, a floating panel shows:

- a headline, e.g. "Yikes stopped zsh from reading .npmrc" or "Yikes stopped sh from running";
- the protection;
- the file (file blocks only);
- the program path;
- who signed it ("Apple system binary", the developer's name, or "unsigned (ad-hoc)");
- "Started by": up to five parent process names;
- the full command (exec blocks only);
- "Why": the rule's reason.

Repeated blocks of the same program under the same protection are merged into one alert ("Blocked N times in a row"). Further alerts queue behind the current one. Only events from after the app started produce alerts; older log lines show up in history only.

### "Always allow"

- Shown only when the protection has an allowlist (browsers, shell & git config) and the program is developer-signed (has a team ID and isn't an Apple platform binary).
- The app stores a matcher (team ID + signing ID) and adds it to that protection's allowlist.
- Allowed apps are listed on the protection's page and can be removed there.

It is never offered for:

- Apple's tools: every script can run them, including a stealer;
- unsigned programs: there's no identity to allow;
- deny-list protections: they block specific tools and have no list to add to;
- install scripts: every package can ship one.

### "Allow this process"

- For file blocks only, and only while the blocked process is still running.
- It lets that exact process (pid + pid version) through that one protection until it exits.
- Short-lived processes (a shell that started and exited) can't use it, and a new process with the same program is blocked again.

### Authentication

| Action | Asks for |
|---|---|
| Turn protection on | Nothing |
| Turn protection off | Touch ID or login password |
| Always allow / Allow this process | Touch ID or login password |
| Remove an allowed app | Nothing (it makes protection stricter) |

This stops a script from switching Yikes off by clicking the menu.

---

## App

### Menu bar

- The icon shows a shield; it changes to a warning shield when there are blocks the user hasn't seen.
- The menu shows the on/off switch, any unfinished setup steps, errors, and the last 25 blocks.

### Main window

- **Overview**: on/off, setup steps, last 20 blocks.
- **One page per protection**:
  - what the rule does and the program list (allowed in green, denied in red);
  - protected files (first 10);
  - apps the user allowed (allowlist protections only);
  - "Simulate an attack";
  - "Blocked programs": each program blocked under this protection, with signer, reason, last file, count and last time. It offers "Always allow" where allowed.

### Simulate an attack

Each protection has a harmless test the user can run from the app:

| Protection | Test |
|---|---|
| Install lures | Runs `osascript` with a fake password dialog. Blocked means it never appears. |
| Package install scripts | Runs `wc -c` on a protected file with `npm_lifecycle_event=postinstall` set. `wc` isn't a shell tool, so only this protection can stop it. |
| Keychain, SSH keys & cloud credentials | `cat` of the first protected file that exists, output to `/dev/null`. |
| Shell & git config, pyenv | `sh -c ': >> file'`: opens for appending, writes nothing. |
| Browsers, crypto wallets | A `cat` command to copy and run in a terminal. macOS doesn't let Yikes itself look inside another app's folder in `~/Library/Application Support`. |

### Setup steps

The app checks, and walks the user through, four steps:

1. The app is a signed build that contains the extension.
2. It runs from `/Applications` (macOS only activates system extensions from there).
3. The extension is approved in System Settings → General → Login Items & Extensions.
4. The extension has Full Disk Access.

---

## Extension internals

### Endpoint Security clients

| Client | Events | Scope |
|---|---|---|
| Files | open, create, rename, unlink, truncate, link, clone, exchangedata (all as permission requests) | Only events whose target is under a protected folder. When protection is off, nothing is delivered. |
| Processes | fork, exit (notifications); exec (permission request) | Every process on the Mac. Checks exec rules and tracks install scripts. |

- Both clients ignore the extension's own process.
- Answers are never cached by the kernel, so rule changes and "Allow this process" take effect immediately.
- An exec's arguments are only read when an exec rule could apply: the program is one of the Apple binaries the lure rules name, or the process is an install script. Environment variables are scanned for the `npm_` prefix without copying the rest.

### Files on disk

All in `/Library/Application Support/Yikes/`, owned by root:

- `state.json`: protection on/off and the allowed apps per protection.
- `native-events.jsonl`: one JSON line per block. Rotated to `native-events.jsonl.1` at 8 MB. The app tails this file.

"Allow this process" entries and install-script marks are kept in memory only.

### App ↔ extension

- XPC over the mach service `HD5775RQJH.sh.yikes.Yikes.EndpointSecurity.xpc`.
- The extension only accepts connections from `sh.yikes.Yikes` signed by team `HD5775RQJH`. The app only talks to `sh.yikes.Yikes.EndpointSecurity` from the same team.
- Methods: get state, set on/off, allow app, remove app, allow process. Calls time out after 3 seconds.

---

## Known false positives

| What | Protection | Effect |
|---|---|---|
| nvm, loaded from `.zprofile`/`.zshrc`, checks `~/.npmrc` for a `prefix=` line using a shell redirect, so `zsh` opens the file | SSH keys & cloud credentials | An alert on every new login shell (two if nvm is loaded twice). nvm keeps working. |
| `@toolbox-sdk/server` (Google's MCP Toolbox) runs `xattr -d com.apple.quarantine` on its binary every time it starts | Pasted install lures | An alert per start. The binary has no quarantine attribute, the launcher ignores the failure, and the server starts. |
| An install script that runs `git` over SSH | Package install scripts | Reading the SSH key is refused, so the clone fails. |

## Not covered

- **Other programs reading credentials.** `node`, `python`, `ruby` and compiled binaries can read SSH keys, cloud credentials, keychain files and wallets, unless they were started by a package install script. Browser files are the exception: they have an allowlist.
- **Tokens in environment variables** (`NPM_TOKEN`, `NODE_AUTH_TOKEN`, …) are handed to install scripts without any file read.
- **Escaping the install-script mark.** An install script can get an unmarked process to do the work: a LaunchAgent, `open`, or `osascript` telling Terminal to run a command. Those processes are started by launchd or another app, not by the script.
- **Other setup scripts.** `pip install`, `setup.sh` and `.vscode/tasks.json` get no special tracking. They are only limited by the shell-tools rules.
- **Login persistence and AI agent / MCP config** (`~/Library/LaunchAgents`, `~/.claude/settings.json`, `~/.cursor/mcp.json`, …) are not protected.
- **Other toolchains.** Only pyenv's scripts are protected. Within them, programs other than the shell tools and install scripts can still write.
- **Other ways to remove quarantine.** The lure rules match command text. Removing the attribute through another program (e.g. Python) isn't caught.
