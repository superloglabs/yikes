// Generated from rules.yaml by scripts/generate-rules.rb. Don't edit.
// swiftlint:disable all

let rulesJSON = #"""
{
  "version": 1,
  "programs": {
    "time_machine": [
      {
        "apple": "com.apple.backupd",
        "name": "Time Machine"
      }
    ],
    "shells": [
      {
        "apple": "com.apple.zsh",
        "name": "zsh"
      },
      {
        "apple": "com.apple.bash",
        "name": "bash"
      },
      {
        "apple": "com.apple.sh",
        "name": "sh"
      },
      {
        "apple": "com.apple.dash",
        "name": "dash"
      }
    ],
    "spotlight": [
      {
        "apple": "com.apple.mds",
        "name": "Spotlight"
      },
      {
        "apple": "com.apple.mdworker_shared",
        "name": "Spotlight"
      }
    ],
    "notarized_apps": [
      {
        "notarized_app": true,
        "name": "Notarized apps"
      }
    ],
    "command_line_tools_git": [
      {
        "team": "59GAB85EFG",
        "signing_id": "com.apple.git",
        "name": "git"
      }
    ],
    "gh": [
      {
        "team": "VEKTX9H2N7",
        "signing_id": "gh",
        "name": "gh"
      },
      {
        "path": "/opt/homebrew/Cellar/gh/*/bin/gh",
        "name": "gh"
      }
    ]
  },
  "general": {
    "no_allowances": {
      "install_scripts": {
        "env": {
          "npm_lifecycle_event": [
            "preinstall",
            "install",
            "postinstall",
            "prepare",
            "preprepare",
            "postprepare",
            "prepublish",
            "dependencies"
          ]
        }
      },
      "code_injection": {
        "env": [
          "ELECTRON_RUN_AS_NODE",
          "BUN_BE_BUN",
          "DYLD_INSERT_LIBRARIES",
          "DYLD_LIBRARY_PATH",
          "DYLD_FRAMEWORK_PATH"
        ],
        "env_contains": {
          "NODE_OPTIONS": [
            "--require",
            "-r ",
            "--import",
            "--loader",
            "--experimental-loader",
            "--inspect"
          ]
        },
        "args": [
          "--inspect*",
          "--remote-debugging-port*"
        ]
      }
    }
  },
  "protections": [
    {
      "id": "lures",
      "title": "Pasted install lures",
      "why": "Fake pages ask you to paste a command into Terminal (\"ClickFix\"). These rules stop two things such commands do: ask for your password in a fake dialog, and switch off Gatekeeper for the program they downloaded.",
      "exec_rules": [
        {
          "programs": [
            {
              "apple": "com.apple.osascript",
              "name": "osascript"
            }
          ],
          "when": {
            "any": [
              {
                "arg_contains": [
                  "hidden answer"
                ]
              },
              {
                "all": [
                  {
                    "arg_contains": [
                      "display dialog"
                    ]
                  },
                  {
                    "arg_contains": [
                      "password",
                      "Password",
                      "PASSWORD"
                    ]
                  }
                ]
              }
            ]
          },
          "message": "Blocked a script asking for your password"
        },
        {
          "programs": [
            {
              "apple": "com.apple.xattr",
              "name": "xattr"
            }
          ],
          "when": {
            "all": [
              {
                "target_file_has_xattr": "com.apple.quarantine"
              },
              {
                "any": [
                  {
                    "all": [
                      {
                        "arg_contains": [
                          "com.apple.quarantine"
                        ]
                      },
                      {
                        "flag_contains": {
                          "prefix": "-",
                          "chars": [
                            "d"
                          ]
                        }
                      }
                    ]
                  },
                  {
                    "flag_contains": {
                      "prefix": "-",
                      "chars": [
                        "c"
                      ]
                    }
                  }
                ]
              }
            ]
          },
          "message": "Removing quarantine disables Gatekeeper checks for this file"
        }
      ]
    },
    {
      "id": "packageScripts",
      "title": "Package install scripts",
      "why": "Packages run scripts when you install them, with your permissions. A malicious one steals tokens and keys, or publishes infected versions of your own packages. Scripts started this way can't touch anything Yikes protects, even through programs you allowed.",
      "file_rules": [
        {
          "paths": [
            {
              "path": "~/.npmrc",
              "risk": "Your npm token: publish packages as you"
            }
          ],
          "access": "read_write",
          "quiet": [
            "package_manager_itself"
          ]
        }
      ],
      "exec_rules": [
        {
          "programs": "any",
          "only_for": "install_scripts",
          "when": {
            "package_manager_command": [
              "publish",
              "unpublish",
              "deprecate",
              "dist-tag",
              "owner",
              "access",
              "token",
              "adduser",
              "add-user",
              "login"
            ]
          },
          "message": "An install script tried to publish a package or change registry access"
        }
      ]
    },
    {
      "id": "browsers",
      "title": "Browser sessions & passwords",
      "why": "Session cookies let a stealer log in as you, past two-factor login. Only the browser itself needs these files.",
      "file_rules": [
        {
          "paths": [
            {
              "path": "~/Library/Application Support/Google/Chrome/*/Cookies",
              "risk": "Logged-in sessions: be you on every site, past 2FA"
            },
            {
              "path": "~/Library/Application Support/Google/Chrome/*/Network/Cookies",
              "risk": "Logged-in sessions: be you on every site, past 2FA"
            },
            {
              "path": "~/Library/Application Support/Google/Chrome/*/Login Data",
              "risk": "Saved passwords"
            },
            {
              "path": "~/Library/Application Support/Google/Chrome/*/Web Data",
              "risk": "Saved cards and autofill data"
            },
            {
              "path": "~/Library/Application Support/Google/Chrome/*/Local Extension Settings/",
              "risk": "Wallet extension vaults (MetaMask, Phantom, …)"
            }
          ],
          "access": "read_write",
          "allow": [
            {
              "team": "EQHXZ8M8AV",
              "name": "Chrome"
            },
            "time_machine"
          ],
          "quiet": [
            "spotlight"
          ]
        },
        {
          "paths": [
            {
              "path": "~/Library/Application Support/BraveSoftware/Brave-Browser/*/Cookies",
              "risk": "Logged-in sessions: be you on every site, past 2FA"
            },
            {
              "path": "~/Library/Application Support/BraveSoftware/Brave-Browser/*/Network/Cookies",
              "risk": "Logged-in sessions: be you on every site, past 2FA"
            },
            {
              "path": "~/Library/Application Support/BraveSoftware/Brave-Browser/*/Login Data",
              "risk": "Saved passwords"
            },
            {
              "path": "~/Library/Application Support/BraveSoftware/Brave-Browser/*/Web Data",
              "risk": "Saved cards and autofill data"
            },
            {
              "path": "~/Library/Application Support/BraveSoftware/Brave-Browser/*/Local Extension Settings/",
              "risk": "Wallet extension vaults (MetaMask, Phantom, …)"
            }
          ],
          "access": "read_write",
          "allow": [
            {
              "team": "KL8N8XSYF4",
              "name": "Brave"
            },
            "time_machine"
          ],
          "quiet": [
            "spotlight"
          ]
        },
        {
          "paths": [
            {
              "path": "~/Library/Application Support/Microsoft Edge/*/Cookies",
              "risk": "Logged-in sessions: be you on every site, past 2FA"
            },
            {
              "path": "~/Library/Application Support/Microsoft Edge/*/Network/Cookies",
              "risk": "Logged-in sessions: be you on every site, past 2FA"
            },
            {
              "path": "~/Library/Application Support/Microsoft Edge/*/Login Data",
              "risk": "Saved passwords"
            },
            {
              "path": "~/Library/Application Support/Microsoft Edge/*/Web Data",
              "risk": "Saved cards and autofill data"
            },
            {
              "path": "~/Library/Application Support/Microsoft Edge/*/Local Extension Settings/",
              "risk": "Wallet extension vaults (MetaMask, Phantom, …)"
            }
          ],
          "access": "read_write",
          "allow": [
            {
              "team": "UBF8T346G9",
              "name": "Edge"
            },
            "time_machine"
          ],
          "quiet": [
            "spotlight"
          ]
        },
        {
          "paths": [
            {
              "path": "~/Library/Application Support/Arc/User Data/*/Cookies",
              "risk": "Logged-in sessions: be you on every site, past 2FA"
            },
            {
              "path": "~/Library/Application Support/Arc/User Data/*/Network/Cookies",
              "risk": "Logged-in sessions: be you on every site, past 2FA"
            },
            {
              "path": "~/Library/Application Support/Arc/User Data/*/Login Data",
              "risk": "Saved passwords"
            },
            {
              "path": "~/Library/Application Support/Arc/User Data/*/Web Data",
              "risk": "Saved cards and autofill data"
            },
            {
              "path": "~/Library/Application Support/Arc/User Data/*/Local Extension Settings/",
              "risk": "Wallet extension vaults (MetaMask, Phantom, …)"
            }
          ],
          "access": "read_write",
          "allow": [
            {
              "team": "S6N382Y83G",
              "name": "Arc"
            },
            "time_machine"
          ],
          "quiet": [
            "spotlight"
          ]
        },
        {
          "paths": [
            {
              "path": "~/Library/Application Support/Vivaldi/*/Cookies",
              "risk": "Logged-in sessions: be you on every site, past 2FA"
            },
            {
              "path": "~/Library/Application Support/Vivaldi/*/Network/Cookies",
              "risk": "Logged-in sessions: be you on every site, past 2FA"
            },
            {
              "path": "~/Library/Application Support/Vivaldi/*/Login Data",
              "risk": "Saved passwords"
            },
            {
              "path": "~/Library/Application Support/Vivaldi/*/Web Data",
              "risk": "Saved cards and autofill data"
            },
            {
              "path": "~/Library/Application Support/Vivaldi/*/Local Extension Settings/",
              "risk": "Wallet extension vaults (MetaMask, Phantom, …)"
            }
          ],
          "access": "read_write",
          "allow": [
            {
              "team": "4XF3XNRN6Y",
              "name": "Vivaldi"
            },
            "time_machine"
          ],
          "quiet": [
            "spotlight"
          ]
        },
        {
          "paths": [
            {
              "path": "~/Library/Application Support/Firefox/Profiles/*/cookies.sqlite",
              "risk": "Logged-in sessions: be you on every site, past 2FA"
            },
            {
              "path": "~/Library/Application Support/Firefox/Profiles/*/logins.json",
              "risk": "Saved passwords (encrypted with key4.db)"
            },
            {
              "path": "~/Library/Application Support/Firefox/Profiles/*/key4.db",
              "risk": "The key that decrypts saved passwords"
            }
          ],
          "access": "read_write",
          "allow": [
            {
              "team": "43AQ936H96",
              "name": "Firefox"
            },
            "time_machine"
          ],
          "quiet": [
            "spotlight"
          ]
        }
      ]
    },
    {
      "id": "keychain",
      "title": "Keychain files",
      "why": "Your keychain holds the passwords and tokens apps save. Stealers copy the file and unlock it with your login password, often asked for in a fake dialog. Real apps may open it: macOS only lets each one decrypt its own entries. Shell tools, scripts and unsigned programs, what stealers copy it with, are asked about.",
      "file_rules": [
        {
          "paths": [
            {
              "path": "~/Library/Keychains/",
              "risk": "Every saved password and token, once your login password is known"
            }
          ],
          "access": "read_write",
          "allow": [
            "time_machine",
            {
              "apple": "com.apple.securityd",
              "name": "securityd"
            },
            {
              "apple": "com.apple.secd",
              "name": "secd"
            },
            {
              "apple": "com.apple.security",
              "name": "security"
            },
            {
              "apple": "com.apple.keychainaccess",
              "name": "Keychain Access"
            },
            {
              "apple": "com.apple.networkserviceproxy",
              "name": "networkserviceproxy"
            },
            {
              "apple": "com.apple.sharingd",
              "name": "sharingd"
            },
            {
              "apple": "com.apple.accountsd",
              "name": "accountsd"
            },
            {
              "apple": "com.apple.SafariPlatformSupport.Helper",
              "name": "Safari helper"
            },
            {
              "apple": "com.apple.AddressBookSourceSync",
              "name": "Contacts sync"
            },
            {
              "apple": "com.apple.weather.widget",
              "name": "Weather widget"
            },
            {
              "apple": "com.apple.iCloudHelper",
              "name": "iCloud helper"
            },
            {
              "apple": "com.apple.identityservicesd",
              "name": "identityservicesd"
            },
            {
              "apple": "com.apple.TelephonyUtilities",
              "name": "callservicesd"
            },
            {
              "apple": "com.apple.ScopedBookmarkAgent",
              "name": "ScopedBookmarkAgent"
            },
            {
              "apple": "com.apple.iCloudNotificationAgent",
              "name": "iCloud notifications"
            },
            {
              "apple": "com.apple.security.XPCKeychainSandboxCheck",
              "name": "Keychain sandbox check"
            },
            {
              "apple": "com.apple.assistantd",
              "name": "Siri"
            },
            {
              "apple": "com.apple.security.codesign",
              "name": "codesign"
            },
            "notarized_apps",
            {
              "team": "Q6L2SF6YDW",
              "signing_id": "com.anthropic.claude-code",
              "name": "Claude Code"
            }
          ]
        }
      ],
      "exec_rules": [
        {
          "programs": [
            {
              "apple": "com.apple.security",
              "name": "security"
            }
          ],
          "when": {
            "any": [
              {
                "all": [
                  {
                    "arg_contains": [
                      "find-generic-password",
                      "find-internet-password"
                    ]
                  },
                  {
                    "arg_equals": [
                      "-w",
                      "-g"
                    ]
                  }
                ]
              },
              {
                "arg_contains": [
                  "dump-keychain"
                ]
              }
            ]
          },
          "unless": [
            {
              "parent": "gh"
            },
            {
              "parent": "command_line_tools_git"
            },
            {
              "parent": {
                "team": "9BNSXJN65R",
                "name": "Docker"
              }
            },
            {
              "parent": {
                "team": "Q6L2SF6YDW",
                "signing_id": "com.anthropic.claude-code",
                "name": "Claude Code"
              },
              "when": {
                "arg_starts_with": [
                  "Claude Code"
                ]
              }
            }
          ],
          "message": "A program asked the keychain to print a stored password"
        }
      ]
    },
    {
      "id": "sshKeys",
      "title": "SSH keys",
      "why": "A stolen SSH key opens every server and git host that trusts it. Only Apple's ssh tools read it; ssh-keygen is left out because it can load any library.",
      "file_rules": [
        {
          "paths": [
            {
              "path": "~/.ssh/id_rsa",
              "risk": "Log in to your servers and push to your repositories"
            },
            {
              "path": "~/.ssh/id_ecdsa",
              "risk": "Log in to your servers and push to your repositories"
            },
            {
              "path": "~/.ssh/id_ed25519",
              "risk": "Log in to your servers and push to your repositories"
            },
            {
              "path": "~/.ssh/id_dsa",
              "risk": "Log in to your servers and push to your repositories"
            },
            {
              "path": "~/.ssh/id_ecdsa_sk",
              "risk": "Log in to your servers and push to your repositories"
            },
            {
              "path": "~/.ssh/id_ed25519_sk",
              "risk": "Log in to your servers and push to your repositories"
            }
          ],
          "access": "read_write",
          "allow": [
            "time_machine",
            {
              "apple": "com.apple.ssh",
              "name": "ssh"
            },
            {
              "apple": "com.apple.ssh-add",
              "name": "ssh-add"
            },
            {
              "apple": "com.apple.ssh-agent",
              "name": "ssh-agent"
            }
          ]
        }
      ]
    },
    {
      "id": "cloud",
      "title": "Cloud credentials",
      "why": "Cloud keys reach production. aws, gcloud, terraform and the SDKs are many different programs, so you approve each one the first time it reads these files.",
      "file_rules": [
        {
          "paths": [
            {
              "path": "~/.aws/credentials",
              "risk": "Your AWS accounts"
            },
            {
              "path": "~/.aws/sso/cache/",
              "risk": "Your AWS accounts, for the length of the SSO session"
            },
            {
              "path": "~/.config/gcloud/credentials.db",
              "risk": "Your Google Cloud projects"
            },
            {
              "path": "~/.config/gcloud/access_tokens.db",
              "risk": "Your Google Cloud projects, for an hour"
            },
            {
              "path": "~/.config/gcloud/application_default_credentials.json",
              "risk": "Your Google Cloud projects, through every SDK"
            },
            {
              "path": "~/.config/gcloud/legacy_credentials/",
              "risk": "Your Google Cloud projects"
            },
            {
              "path": "~/.azure/",
              "risk": "Your Azure subscriptions"
            }
          ],
          "access": "read_write",
          "allow": [
            "time_machine"
          ]
        }
      ]
    },
    {
      "id": "containers",
      "title": "Containers",
      "why": "Kubernetes config reaches your clusters; Docker config holds your registry logins.",
      "file_rules": [
        {
          "paths": [
            {
              "path": "~/.kube/config",
              "risk": "Your Kubernetes clusters"
            },
            {
              "path": "~/.docker/config.json",
              "risk": "Your container registry logins"
            }
          ],
          "access": "read_write",
          "allow": [
            "time_machine",
            {
              "team": "9BNSXJN65R",
              "name": "Docker"
            },
            {
              "path": "/opt/homebrew/Cellar/docker/*/bin/docker",
              "name": "docker",
              "only_paths": [
                "~/.docker/config.json"
              ]
            },
            {
              "path": "/usr/local/Cellar/docker/*/bin/docker",
              "name": "docker",
              "only_paths": [
                "~/.docker/config.json"
              ]
            }
          ]
        }
      ]
    },
    {
      "id": "registries",
      "title": "Git & package registries",
      "why": "Tokens to push code and publish packages. A stolen npm or GitHub token is how supply-chain worms spread.",
      "file_rules": [
        {
          "paths": [
            {
              "path": "~/.netrc",
              "risk": "Passwords for hosts git and curl log in to"
            },
            {
              "path": "~/.git-credentials",
              "risk": "Your git hosting passwords and tokens"
            },
            {
              "path": "~/.config/gh/hosts.yml",
              "risk": "Your GitHub account"
            },
            {
              "path": "~/.config/hub",
              "risk": "Your GitHub token"
            },
            {
              "path": "~/.npmrc",
              "risk": "Your npm token: publish packages as you"
            },
            {
              "path": "~/.pypirc",
              "risk": "Your PyPI token: publish packages as you"
            }
          ],
          "access": "read_write",
          "allow": [
            "time_machine",
            "command_line_tools_git",
            "gh",
            "package_managers_you_run"
          ],
          "quiet": [
            "shells"
          ]
        }
      ],
      "exec_rules": [
        {
          "programs": [
            "gh"
          ],
          "when": {
            "any": [
              {
                "args_start": [
                  "auth",
                  "token"
                ]
              },
              {
                "all": [
                  {
                    "args_start": [
                      "auth",
                      "status"
                    ]
                  },
                  {
                    "arg_equals": [
                      "-t",
                      "--show-token"
                    ]
                  }
                ]
              },
              {
                "args_start": [
                  "ssh-key",
                  "add"
                ]
              },
              {
                "args_start": [
                  "gpg-key",
                  "add"
                ]
              },
              {
                "args_start": [
                  "extension",
                  "install"
                ]
              }
            ]
          },
          "message": "gh was asked to reveal your token or give a new key access to your account"
        }
      ]
    },
    {
      "id": "wallets",
      "title": "Crypto wallets",
      "why": "Wallet files hold the keys to your funds. Each wallet app asks the first time it opens them; their signatures aren't built in yet.",
      "file_rules": [
        {
          "paths": [
            {
              "path": "~/Library/Application Support/Exodus/",
              "risk": "Your Exodus wallet"
            },
            {
              "path": "~/Library/Application Support/atomic/",
              "risk": "Your Atomic wallet"
            },
            {
              "path": "~/Library/Application Support/Ledger Live/",
              "risk": "Your Ledger Live accounts"
            },
            {
              "path": "~/Library/Application Support/Electrum/",
              "risk": "Your Electrum wallet"
            },
            {
              "path": "~/.electrum/",
              "risk": "Your Electrum wallet"
            },
            {
              "path": "~/Library/Application Support/Bitcoin/wallets/",
              "risk": "Your Bitcoin Core wallet"
            },
            {
              "path": "~/Library/Application Support/Guarda/",
              "risk": "Your Guarda wallet"
            },
            {
              "path": "~/Library/Application Support/Coinomi/",
              "risk": "Your Coinomi wallet"
            },
            {
              "path": "~/Library/Nano/wallets.ldb",
              "risk": "Your Nano node wallet"
            }
          ],
          "access": "read_write",
          "allow": [
            "time_machine"
          ],
          "quiet": [
            "spotlight"
          ]
        }
      ]
    },
    {
      "id": "dotfiles",
      "title": "Shell & git config",
      "why": "A line added here runs on every new shell or every git command, forever. Every change asks, even from your editor: a script can make any editor write for it.",
      "always_allow_offered": false,
      "file_rules": [
        {
          "paths": [
            {
              "path": "~/.zshenv",
              "risk": "Runs in every zsh, scripts included"
            },
            {
              "path": "~/.zprofile",
              "risk": "Runs in every login shell"
            },
            {
              "path": "~/.zshrc",
              "risk": "Runs in every terminal"
            },
            {
              "path": "~/.zlogin",
              "risk": "Runs in every login shell"
            },
            {
              "path": "~/.zlogout",
              "risk": "Runs when a login shell exits"
            },
            {
              "path": "~/.bashrc",
              "risk": "Runs in every bash"
            },
            {
              "path": "~/.bash_profile",
              "risk": "Runs in every bash login shell"
            },
            {
              "path": "~/.profile",
              "risk": "Runs in login shells"
            },
            {
              "path": "~/.config/fish/config.fish",
              "risk": "Runs in every fish shell"
            },
            {
              "path": "~/.gitconfig",
              "risk": "Can make every git command run a program"
            },
            {
              "path": "~/.config/git/config",
              "risk": "Can make every git command run a program"
            },
            {
              "path": "~/.ssh/config",
              "risk": "Can make every ssh connection run a program or go through another host"
            },
            {
              "path": "~/.ssh/authorized_keys",
              "risk": "Lets someone else log in to this Mac over SSH"
            },
            {
              "path": "~/.ssh/rc",
              "risk": "Runs on every SSH login to this Mac"
            },
            {
              "path": "~/.curlrc",
              "risk": "Changes every curl download, e.g. through another server"
            },
            {
              "path": "~/.config/pip/pip.conf",
              "risk": "Can make pip install packages from another server"
            }
          ],
          "access": "write_only",
          "allow": [

          ]
        }
      ]
    },
    {
      "id": "toolchain",
      "title": "Toolchain",
      "why": "A changed brew, pyenv or python runs an attacker's code every time you use it. Only brew and pyenv themselves may change them, when you run an update or install.",
      "file_rules": [
        {
          "paths": [
            {
              "path": "/opt/homebrew/",
              "risk": "Every program installed with Homebrew, and brew itself"
            },
            {
              "path": "/usr/local/Homebrew/",
              "risk": "brew itself (Intel Macs)"
            },
            {
              "path": "/usr/local/Cellar/",
              "risk": "Every program installed with Homebrew (Intel Macs)"
            },
            {
              "path": "~/.homebrew/brew.env",
              "risk": "Makes brew run another Ruby or download from another server"
            },
            {
              "path": "/opt/homebrew/etc/homebrew/brew.env",
              "risk": "Makes brew run another Ruby or download from another server"
            },
            {
              "path": "/etc/homebrew/brew.env",
              "risk": "Makes brew run another Ruby or download from another server"
            },
            {
              "path": "~/.pyenv/libexec/",
              "risk": "pyenv itself, which runs on every python call"
            },
            {
              "path": "~/.pyenv/bin/",
              "risk": "pyenv itself, which runs on every python call"
            },
            {
              "path": "~/.pyenv/plugins/",
              "risk": "pyenv plugins, which run inside pyenv"
            },
            {
              "path": "~/.pyenv/pyenv.d/",
              "risk": "pyenv hooks, which run on every python call"
            },
            {
              "path": "~/.pyenv/shims/",
              "risk": "What runs when you type python, pip, …"
            },
            {
              "path": "~/.pyenv/versions/*/bin/python*",
              "risk": "Your Python interpreters"
            },
            {
              "path": "/usr/local/bin/",
              "risk": "Programs found before Apple's own in PATH"
            }
          ],
          "access": "write_only",
          "allow": [
            "approved_brew",
            "approved_pyenv",
            "approved_pyenv_rehash",
            {
              "team": "9BNSXJN65R",
              "name": "Docker",
              "only_paths": [
                "/usr/local/bin/docker",
                "/usr/local/bin/docker-*",
                "/usr/local/bin/kubectl",
                "/usr/local/bin/kubectl.docker",
                "/usr/local/bin/hub-tool",
                "/usr/local/bin/cagent"
              ]
            }
          ]
        }
      ],
      "approved_commands": {
        "approved_brew": {
          "programs": [
            {
              "path": "/opt/homebrew/bin/brew",
              "name": "brew"
            },
            {
              "path": "/usr/local/Homebrew/bin/brew",
              "name": "brew"
            }
          ],
          "subcommands": [
            "update",
            "upgrade",
            "install",
            "reinstall",
            "uninstall",
            "cleanup",
            "autoremove",
            "link",
            "unlink"
          ],
          "refuse_args": [
            "tap_formula",
            "file_path",
            "url"
          ],
          "allowed_env_prefix": "HOMEBREW_",
          "allowed_env": [
            "HOMEBREW_PREFIX",
            "HOMEBREW_CELLAR",
            "HOMEBREW_REPOSITORY",
            "HOMEBREW_NO_ANALYTICS",
            "HOMEBREW_NO_AUTO_UPDATE",
            "HOMEBREW_NO_ENV_HINTS",
            "HOMEBREW_NO_INSTALL_CLEANUP",
            "HOMEBREW_NO_INSTALLED_DEPENDENTS_CHECK"
          ]
        },
        "approved_pyenv": {
          "programs": [
            {
              "path": "~/.pyenv/libexec/pyenv",
              "name": "pyenv"
            },
            {
              "path": "/opt/homebrew/Cellar/pyenv/*/libexec/pyenv",
              "name": "pyenv"
            }
          ],
          "subcommands": [
            "install",
            "uninstall",
            "rehash",
            "update"
          ],
          "refuse_env": [
            "BASH_ENV",
            "ENV",
            "SHELLOPTS",
            "BASHOPTS",
            "PS4",
            "BASH_FUNC_"
          ],
          "env_paths": {
            "PYENV_HOOK_PATH": [
              "~/.pyenv/pyenv.d",
              "~/.pyenv/plugins/*/etc/pyenv.d",
              "/opt/homebrew/Cellar/pyenv/*/pyenv.d",
              "/opt/homebrew/etc/pyenv.d",
              "/usr/local/Cellar/pyenv/*/pyenv.d",
              "/usr/etc/pyenv.d",
              "/etc/pyenv.d",
              "/usr/lib/pyenv/hooks"
            ]
          }
        },
        "approved_pyenv_rehash": {
          "programs": [
            {
              "path": "~/.pyenv/libexec/pyenv-rehash",
              "name": "pyenv rehash"
            },
            {
              "path": "/opt/homebrew/Cellar/pyenv/*/libexec/pyenv-rehash",
              "name": "pyenv rehash"
            }
          ],
          "refuse_env": [
            "BASH_ENV",
            "ENV",
            "SHELLOPTS",
            "BASHOPTS",
            "PS4",
            "BASH_FUNC_"
          ],
          "env_paths": {
            "PYENV_HOOK_PATH": [
              "~/.pyenv/pyenv.d",
              "~/.pyenv/plugins/*/etc/pyenv.d",
              "/opt/homebrew/Cellar/pyenv/*/pyenv.d",
              "/opt/homebrew/etc/pyenv.d",
              "/usr/local/Cellar/pyenv/*/pyenv.d",
              "/usr/etc/pyenv.d",
              "/etc/pyenv.d",
              "/usr/lib/pyenv/hooks"
            ]
          }
        }
      }
    }
  ]
}
"""#
