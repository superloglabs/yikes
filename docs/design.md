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

- **Yikes.app**: It shows status, alerts and history, and sends commands to the extension.
- **Yikes Endpoint Security extension**: a system extension inside the app bundle. It runs as root, sees file and process events through Apple's Endpoint Security API, and allows or refuses each one.

The rules are built in. The user can only:

1. turn all or some rules on or off,
2. permanently allow an app to break the rule ("Always allow"),
3. let one running process through until it quits ("Allow this process").

Every rule blocks. By default a failing rule pauses execution (there are two options for that). Every refusal is written to the event log and shown, except [quiet refusals](#quiet-refusals).

### Rules and user decisions

These are two separate parts:

- **Rules** are fixed and listed in one file, [`rules.yaml`](rules.yaml), with a comment on why each exists. It is the file to read, discuss and show users; each protected path has a `risk` line (what an attacker gets) and each protection a `why`, both shown in the app. `scripts/generate-rules.rb` embeds it into the app and the extension (`Sources/YikesCore/RulesJSON.swift`); a test fails if the two differ. Nothing about the rules depends on what is installed. The only rule state is on/off: a master switch and one switch per protection.
- **User decisions** are stored per Mac: apps allowed to break a protection's rules, and processes allowed until they quit. The extension checks them after a rule refuses something. They never change the rules.

Rule paths starting with `~/` mean "in every user's home folder". The extension lists the home folders in `/Users` once when it starts. It needs real folder names because Endpoint Security only delivers events for the folders Yikes asks for. A user account created later is covered after the next restart.

When a switch changes, the extension takes the protections that are on and indexes their paths.

### Recognising programs

Programs are identified by code signature, not by path or name. A rule lists programs as matchers built from:

- **team ID**: the developer's Apple team, e.g. `EQHXZ8M8AV` for Google;
- **signing ID**: e.g. `com.apple.cat`;
- **platform binary**: signed by Apple as part of macOS;
- **binary path**: a last resort for programs with only an ad-hoc signature.

### Default deny

Every protection that guards files is default deny: only the programs on its list may touch the files, plus the apps the user allowed.
Apple's own programs are on a list only by name (signing ID), like any other program. Time Machine is on every list. A program goes on a list only after checking it can't be made to run outside code: no `disable-library-validation`, `allow-dyld-environment-variables` or `get-task-allow` entitlement (a test checks this).

### No allowances

Two kinds of process get no allowances at all, neither the built-in lists nor the user's decisions:

- **Install scripts** (see [Package install scripts](#2-package-install-scripts)).
- **Processes started with a code-injection option**: the environment variables `ELECTRON_RUN_AS_NODE`, `DYLD_INSERT_LIBRARIES`, `DYLD_LIBRARY_PATH`, `DYLD_FRAMEWORK_PATH`, `NODE_OPTIONS` when it loads code (`--require`, `--import`, `--loader`, `--inspect`; a memory limit is fine), or the arguments `--inspect…`, `--remote-debugging-port…`. These make an allowed program run someone else's code, e.g. `ELECTRON_RUN_AS_NODE=1 /Applications/Slack.app/Contents/MacOS/Slack -e "…"` runs any JavaScript as Slack. Yikes sees them when the process starts, including when started through `open --env`.

### Quiet refusals

Some refusals are expected and harmless, and asking would be worse: a question pauses the program. These are refused without an alert or a question, and only kept in history:

- a shell (`zsh`, `bash`, `sh`, `dash`) reading `~/.npmrc`: nvm checks the file from your shell on every new shell;
- npm reading `~/.npmrc` from an install script (see [Package install scripts](#2-package-install-scripts));
- Spotlight (`mds`, `mdworker_shared`) opening browser or wallet files to index them.

### Rule types

Each protection has one or more rules. A rule has a list of paths, an access type (read and write, or write only) and one of two kinds:

| Kind | Meaning |
|---|---|
| Only allowed | Only the listed programs may access the paths. Everything else is refused. |
| Denied to install scripts | Any process started by a package install script may not access the paths, whatever program it is. User decisions never override this. |

Paths are absolute or start with `~/`, may contain `*` within one path component, and may cover everything under a folder. When the extension indexes a path outside `~/Library`, it also adds the path's symlink target, because Endpoint Security reports resolved paths (e.g. a `.zshrc` that links into a dotfiles repo).

Protections can also have **exec rules**: conditions on a program's arguments, checked when it is about to start.

---

## Protections

| # | Protection | Files | Allowed besides Time Machine and the user's allowed apps |
|---|---|---|---|
| 1 | Pasted install lures | – (program starts) | – |
| 2 | Package install scripts | Everything 3–11 protect; program starts | Nothing: no built-in program and no user decision applies |
| 3 | Browser sessions & passwords | Cookies, saved logins, wallet extensions | The browser itself |
| 4 | Keychain files | `~/Library/Keychains` | Named Apple programs (`securityd`, `secd`, `security`, Keychain Access, …) and any notarized third-party app |
| 5 | SSH keys | `~/.ssh/id_*` | `ssh`, `ssh-add`, `ssh-agent` |
| 6 | Cloud credentials | AWS, Google Cloud, Azure | Nothing |
| 7 | Containers | Kubernetes, Docker | Docker |
| 8 | Git & package registries | git, GitHub, npm, PyPI credentials | Command Line Tools `git`, `gh` |
| 9 | Crypto wallets | Desktop wallet folders | Nothing |
| 10 | Shell & git config | Shell, git and SSH config (writes only) | Nothing: every write asks |
| 11 | Toolchain | Homebrew and pyenv (writes only) | Processes started by an approved `brew` or `pyenv` command |

The order matters. When several protections cover the same file, the first one that refuses gives the reason shown in the alert. "Package install scripts" comes before the other credential protections so the alert names the package.

### 1. Pasted install lures

Exec rules that only apply to Apple's own binaries:

- **`osascript`** whose arguments contain `hidden answer`, or `display dialog` together with `password`. Message: "Blocked a script asking for your password".
- **`xattr`** with `-d com.apple.quarantine`, or with `-c` (clear all attributes), and only when the file actually has the quarantine flag. Message: "Removing quarantine disables Gatekeeper checks for this file". pnpm and some MCP launchers remove the flag from files that don't have it, as a precaution, many times a day.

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

- Touch anything protections 3–11 protect, even through a program those protections allow. Otherwise allowing `node` for your own work would let every package's script read the same files, and a script could run `git credential fill` to make the allowed `git` print a stored password. The access is refused without a question.
- Run npm, pnpm, yarn or bun with any of these commands: `publish`, `unpublish`, `deprecate`, `dist-tag`, `owner`, `access`, `token`, `adduser`, `add-user`, `login`. This works however the package manager is started: `npm publish`, `node …/npm-cli.js publish`, `/usr/bin/env node …/bin/npm publish`, `node .yarn/releases/yarn-4.x.cjs npm publish`, `bun publish`. The command can appear anywhere after the package manager, so flags like `--loglevel silent` can't hide it.

Blocking publishing is needed even with the token file locked: once you allow `npm` to read it, a script could run `npm publish` and npm would use the token itself.

The alert's "Why" says e.g. "Started by the postinstall script of evil-pkg (npm)".

**The quiet case.** Some packages' install scripts run `npm install` as a fallback when their platform-specific binary package is missing. Examples: esbuild, workerd, @swc/core. That nested npm is marked, and it reads `~/.npmrc` while loading its config. Yikes refuses the read without an alert when both of these are true:

- the file is `~/.npmrc`;
- the process is the package manager itself, meaning its first three arguments include an `npm`, `npm-cli.js`, `pnpm`, `yarn` or `bun` executable.

npm handles an unreadable config file by ignoring it, so public-registry installs still work. Any other program reading `~/.npmrc` from an install script still alerts. So does the same npm reading any other protected file.

**How tracking works in the extension.**

- A second Endpoint Security client receives fork, exit and exec events for every process on the Mac.
- On exec, it reads only the environment variables that start with `npm_`, decides the mark for the new program, records it, and then answers. File events from the new program therefore already see the mark.
- Processes are identified by pid plus pid version, so a reused pid isn't mistaken for an old process.
- If a file event arrives from a fork that hasn't been recorded yet, the parent's mark is used. The parent's pid version is checked when macOS provides it. If the parent isn't recorded either (`pyenv-rehash` writes from `$( ( … ) )`, two forks deep, right away), the nearest recorded ancestor's install-script mark and approvals are used: those pass down through every fork and exec anyway.
- Entries are removed when the process exits.
- Tracking runs even while protection is off, so processes started before it was switched on are still known.

### 3. Browser sessions & passwords

For each browser (Chrome, Brave, Edge, Arc, Vivaldi, Firefox), only that browser (matched by its team ID) and Time Machine may read or write:

- Chromium browsers: `Cookies`, `Login Data`, `Web Data`, `Network/Cookies` in every profile, and `Local Extension Settings/` (where wallet extensions like MetaMask and Phantom keep their vaults).
- Firefox: `cookies.sqlite`, `logins.json`, `key4.db` in every profile.

Rules for browsers that aren't installed simply never match anything. Spotlight opening these files is refused quietly.

### 4. Keychain files

`~/Library/Keychains` (e.g. `login.keychain-db`, which a stealer copies and decrypts with your login password, often phished through a fake dialog).

macOS already limits what an app gets from the keychain: each saved password lists the apps allowed to read it, and asking for another app's password brings up macOS's own prompt. What macOS doesn't stop is copying the file itself. With your login password, often phished through a fake dialog, a copy decrypts offline and the per-app check never runs.

Apps that use the keychain open this file themselves, and logging showed that the way they open it can't be told apart from a copy: Chrome, Notion, Slack, Conductor's helper and `cat` all open it read-only and close it unchanged, with no memory mapping or locks. So the rule is about who opens it:

- **Named Apple programs:** Time Machine, `securityd`, `secd`, `security`, Keychain Access, and the Apple programs seen in the logs (`networkserviceproxy`, `sharingd`, `accountsd`, a Safari helper, AddressBook sync, the Weather widget, `identityservicesd`, `callservicesd`, `ScopedBookmarkAgent`, the iCloud notification agent, `XPCKeychainSandboxCheck`, `assistantd`). Each was checked for ways to load outside code.
- **Any real third-party app:** signed by a developer (not Apple), notarized by Apple, inside an app bundle, and not an interpreter (`node`, `python`, `ruby`, `java`, `perl`, `php`, `bun`, `deno`). The extension checks notarization from the signature on disk and remembers it per code hash. The app's location isn't checked: Chrome sometimes runs from a temporary copy of itself in `/private/var/folders`.
- **Everything else asks:** shell tools (`cp`, `cat`, `ditto`, …), unsigned or ad-hoc programs, interpreters, Apple's script runners, install scripts, and programs started with a code-injection option.

`security` prints a stored password without a prompt when the keychain item trusts it; `gh` stores its token that way. So `security find-generic-password`/`find-internet-password` with `-w` or `-g`, and `security dump-keychain`, are refused (asked) unless started by `gh`, `git-credential-osxkeychain` or Docker's credential helper, which fetch their own tokens, or by Claude Code for its own `Claude Code-credentials` entry.

Claude Code runs it as `sh -c "security find-generic-password …"`. macOS's `sh` hands over to `bash` in place and `bash` runs the command in place, so the program that starts `security` is `bash`. When a shell is started with `-c`, Yikes keeps who started it and the command; an exemption counts for the shell's starter only when the whole command begins with the blocked program. Shells Claude Code starts for its Bash tool begin with its own wrapper (`source …`), so commands the agent runs don't get the exemption. Forks of the shell don't carry it either.

What stays open:

- a stealer that is itself a notarized app with a real developer signature (AMOS has shipped such builds);
- an app that loads plugins: a malicious VS Code extension runs inside VS Code;
- copies of the keychain outside this folder, e.g. in Time Machine backups (readable with Full Disk Access);
- you approving a stealer when asked, or typing your password into a fake dialog that isn't AppleScript.

### 5. SSH keys

`~/.ssh/id_rsa`, `id_ecdsa`, `id_ed25519`, `id_dsa`, `id_ecdsa_sk`, `id_ed25519_sk`.

Allowed: Time Machine, and Apple's `ssh`, `ssh-add` and `ssh-agent`, matched as "Apple platform binary + signing ID". They can't be replaced (sealed system volume) or made to run other code (hardened runtime, no library loading). `ssh-keygen` is left out: it can load any library (`ssh-keygen -D evil.dylib`). `git` over SSH works because git runs `ssh`. `scp` and `sftp` also run `ssh` to log in, but they can't read a key file in order to send it. GUI git clients and IDEs with their own SSH implementation (Tower, Fork, JetBrains) need approval.

### 6. Cloud credentials

`~/.aws/credentials`, `~/.aws/sso/cache/`, `~/.azure/`, and in `~/.config/gcloud/` the files with tokens and keys: `credentials.db`, `access_tokens.db`, `application_default_credentials.json`, `legacy_credentials/`. The rest of that folder (`active_config`, `configurations/`) names the account and project; AI tools read it to find a Vertex AI setup.

Listing a protected folder (`rg`, `ls`, Finder) isn't refused: it shows only file names. Opening the files inside is.

Allowed: Time Machine only. `aws` and `gcloud` are Python programs (or Homebrew builds), and terraform, pulumi and the SDKs are many different programs, so each is approved by the user.

### 7. Containers

`~/.kube/config`, `~/.docker/config.json`.

Allowed: Time Machine, Docker (team `9BNSXJN65R`, which signs Docker Desktop and its `docker` CLI), and Homebrew's `docker` for `~/.docker/config.json` only (by path: `/opt/homebrew` is locked by protection 11). `kubectl`, helm, k9s and Lens need approval.

### 8. Git & package registries

`~/.netrc`, `~/.git-credentials`, `~/.config/gh/hosts.yml`, `~/.config/hub`, `~/.npmrc`, `~/.pypirc`.

Allowed: Time Machine, the Command Line Tools `git` (signing ID `com.apple.git`, team `59GAB85EFG`), which reads `~/.git-credentials` and `~/.netrc`, and `gh` (GitHub's build, team `VEKTX9H2N7`, or Homebrew's, by path: `/opt/homebrew` is locked by protection 11). `npm` (which runs as `node`) and `twine` need approval.

`gh` hands out access by design, so these commands are refused (asked): `gh auth token`, `gh auth status --show-token`, `gh ssh-key add`, `gh gpg-key add`, `gh extension install`.

nvm's check of `~/.npmrc` from your shell is refused quietly (see [Quiet refusals](#quiet-refusals)).

### 9. Crypto wallets

Exodus, Atomic, Ledger Live, Electrum (`~/Library/Application Support/Electrum` and `~/.electrum`), `Bitcoin/wallets`, Guarda, Coinomi.

Allowed: Time Machine only. The wallet apps themselves are not built in yet (their team IDs need collecting), so each asks for approval on first launch. Spotlight is refused quietly.

### 10. Shell & git config

Writes only. Every write gets a question, whichever program makes it, editors included:

`~/.zshenv`, `.zprofile`, `.zshrc`, `.zlogin`, `.zlogout`, `.bashrc`, `.bash_profile`, `.profile`, `~/.config/fish/config.fish`, `~/.gitconfig`, `~/.config/git/config`, `~/.ssh/config`, `~/.ssh/authorized_keys`, `~/.ssh/rc`, `~/.curlrc`, `~/.config/pip/pip.conf`.

An allowlist of editors doesn't hold: a script can make any editor write for it (`open -n --env ELECTRON_RUN_AS_NODE=1 -a "Visual Studio Code" --args -e "…"`, `vim -es`, `git config --global`). "Always allow" isn't offered here for the same reason; "Allow until it quits" in the question is.

### 11. Toolchain

Writes only. A setup script that changes Homebrew or pyenv runs its code every time you use them.

Locked:

- Homebrew: everything under `/opt/homebrew` (on Intel Macs `/usr/local/Homebrew`, `/usr/local/Cellar`, `/usr/local/bin`), including brew's own code, taps and every installed program; and the settings files brew reads at start, `~/.homebrew/brew.env`, `/opt/homebrew/etc/homebrew/brew.env` and `/etc/homebrew/brew.env`.
- pyenv: `~/.pyenv/libexec/`, `bin/`, `plugins/`, `shims/`, and the interpreters `~/.pyenv/versions/*/bin/python*`.

Every write there asks, except from processes started by an approved command. Those are marked the same way as install scripts, and everything they start inherits the mark.

**Approved `brew` commands:** `update`, `upgrade`, `install <name>`, `reinstall`, `uninstall`, `cleanup`, `autoremove`, `link`, `unlink`. Yikes marks only a direct start of `/opt/homebrew/bin/brew` (which is locked) with one of these, and only when:

- no argument is a tap formula (`user/tap/name`), a file path or a URL;
- every `HOMEBREW_*` variable is on a harmless list (`HOMEBREW_NO_ANALYTICS`, `HOMEBREW_NO_AUTO_UPDATE`, `HOMEBREW_NO_ENV_HINTS`, …). Others change where brew gets its code (`HOMEBREW_RUBY_PATH`, `HOMEBREW_API_DOMAIN`, `HOMEBREW_BOTTLE_DOMAIN`, `HOMEBREW_BREW_GIT_REMOTE`).

Not approved, so writes ask: `brew ruby`, `brew sh`, `brew irb`, `brew debugger` (they run any code with brew's Ruby), `brew tap`, `brew bundle exec`.

Brew itself blocks the other ways to inject code: it runs with `bash -p` (ignores `BASH_ENV`), clears the environment except a short list and `HOMEBREW_*` (dropping `RUBYOPT`, `DYLD_*`), resets `PATH`, and checks downloads against Homebrew's signed API.

**Approved `pyenv` commands:** `install`, `uninstall`, `rehash`, `update`. Not approved: `pyenv exec` and the shims, i.e. every `python` you run, so a Python program can't rewrite the interpreter.

**Open:**

- A same-user process can attach a debugger to brew's Ruby (not hardened) while `brew upgrade` runs and make it run code. Silent with developer mode on (`DevToolsSecurity -enable`), an admin prompt otherwise. Endpoint Security reports attaches (`AUTH_GET_TASK`), so this can be closed later.
- Code in formulas runs inside approved brew: Homebrew's maintainers are trusted.
- Python's `site-packages`: a `.pth` or `sitecustomize.py` file there runs on every Python start, and pip writes them.
- Reads are never blocked: these programs run on every `brew`, `pyenv` and `python` call.

---

## Alerts and exceptions

### Alert

When something is refused without a question (see [When something is blocked](#when-something-is-blocked)), a floating panel shows:

- a headline, e.g. "Yikes stopped zsh from reading .npmrc" or "Yikes stopped sh from running";
- the protection;
- the file (file blocks only);
- the program path;
- who signed it ("Apple system binary", the developer's name, or "unsigned (ad-hoc)");
- "Started by": up to five parent process names;
- the full command (exec blocks only);
- "Why": the rule's reason.

Repeated blocks of the same program under the same protection are merged into one alert ("Blocked N times in a row"). Further alerts queue behind the current one. Only events from after the app started produce alerts; older log lines show up in history only.

### When something is blocked

Yikes asks before refusing. The program is paused (`SIGSTOP`) and the request is let through; the question has no time limit, and the program stays paused until you answer. Deny kills it (`SIGKILL`): it already has the file open, so killing it is the only way to stop it from reading.

The program is refused at once only for [quiet refusals](#quiet-refusals) and programs you chose "Deny forever" for.

Details:

- **Pausing.** The extension sends `SIGSTOP` before it lets the request through. The call completes in the kernel, and the process stops before it runs any of its own code again. Allow sends `SIGCONT`. Before signalling later, the extension checks the process's start time, so a reused pid is never hit.
- **Everything is paused the same way**, Apple's own background services included. Pausing one that's on no list can freeze whatever depends on it until you answer.
- **Shells notice a paused child.** A command started from an interactive terminal shows as "suspended" while paused. After Allow it continues in the background.
- **The question** shows the program (its macOS icon: the app's, or the "exec" icon for command-line tools), the app it came from ("node from Conductor"), a "Not signed" chip for programs without a developer or Apple signature, the file or command, and what's at stake (the path's `risk`). Four answers:
  - **Deny** (esc): the paused program is quit.
  - **Deny forever** (⌘esc): refused this time and from now on without asking, for this program and protection. Apple's tools are matched by signing ID, apps by team, everything else by path. Stricter, so no Touch ID; removing it from the protection page asks for Touch ID.
  - **Allow once** (↩): Touch ID; lets this process through that protection until it quits.
  - **Allow forever** (⌘↩): Touch ID; adds the program to "Always allow". Shown only where "Always allow" is offered.
- **One question per process.** Further blocks from a process that is already being asked about, under the same protection, wait for the same answer.
- **Who gets asked.** The Yikes app of the user who runs the process; for processes run as root, the user at the screen. Several users logged in at once isn't supported. Yikes registers itself to start at login; if its app isn't connected, the extension starts it in that user's session and asks once it connects (waiting up to 30 seconds). If nobody can be asked, the paused program is killed, the block is logged, and the app shows it as an alert if it's running by then.
- Blocks the user was asked about are logged as refused only if the answer was Deny or there was no answer. They don't produce a second alert.
- [Quiet refusals](#quiet-refusals) are never asked about.

### "Always allow"

- Lets a program break one protection's rules. It is a user decision, stored apart from the rules: the extension checks it after a rule refuses something.
- Offered for:
  - developer-signed programs (a team ID and not an Apple platform binary), stored as team ID + signing ID;
  - Homebrew programs (ad-hoc signed, under `/opt/homebrew/Cellar` or `/usr/local/Cellar`), stored as a path with the version folder as a wildcard (`/opt/homebrew/Cellar/kubernetes-cli/*/bin/kubectl`), so it survives upgrades.
- When the program is an interpreter (`node`, `python`, `ruby`, `java`), the alert warns that every script it runs gets the same access.
- Allowed apps are listed on the protection's page and can be removed there.
- Never applies to install scripts or to processes started with a code-injection option (see [No allowances](#no-allowances)).

It is never offered for:

- Apple's tools: every script can run them, including a stealer;
- other unsigned programs: there's no identity to allow;
- install scripts: they run as `node` or `sh`, and every package can ship one.

### "Allow this process"

- For file blocks only, and only while the blocked process is still running.
- It lets that exact process (pid + pid version) through that one protection until it exits.
- Short-lived processes (a shell that started and exited) can't use it, and a new process with the same program is blocked again.

### Authentication

| Action | Asks for |
|---|---|
| Turn protection, or one protection, on | Nothing |
| Turn protection, or one protection, off | Touch ID or login password |
| Always allow / Allow this process / Allow in a question | Touch ID or login password |
| Deny / Deny forever in a question | Nothing |
| Stop always denying an app | Touch ID or login password |
| Remove an allowed app | Nothing (it makes protection stricter) |

This stops a script from switching Yikes off by clicking the menu.

---

## App


### Setup steps

The app checks, and walks the user through, four steps:

1. The app is a signed build that contains the extension.
2. It runs from `/Applications` (macOS only activates system extensions from there).
3. The extension is approved in System Settings → General → Login Items & Extensions.
4. The extension has Full Disk Access.

---