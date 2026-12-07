# Yikes

Yikes is a macOS app that locks down down browser sessions, local credentials, and developer toolchains (`/opt/homebrew`, `pyenv`, shell configs, AI/MCP hooks) against infostealers and supply-chain attacks.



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

