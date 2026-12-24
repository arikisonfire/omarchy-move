# Move

![Move](preview.png)

**Move your Omarchy setup to another machine, in one file.** Move lists what
makes this machine yours: settings, themes, shell plugins, projects, apps, agent
conversations. You tick what should come along and get a single file. Copy it to a
fresh Omarchy install, run it, and the new machine is set up the same way.

It needs no server and no pairing, and it works between a Mac (ARM) and a PC (x86).

1. **Tick.** Click the truck in the bar and go through the tabs.
2. **Create the file.** It lands in `~/omarchy-move`.
3. **Run it on the new machine.** `--dry-run` first shows what would change.

Accounts and passwords stay behind: you sign in again on the new machine.

## What it carries

| Overview | Projects |
| --- | --- |
| ![Overview tab](docs/overview.png) | ![Projects tab](docs/projects.png) |

| Tab | What you can tick |
| --- | --- |
| Omarchy | `shell.json` and the other files in `~/.config/omarchy` that differ from Omarchy's defaults, your themes with their backgrounds, the active theme, background, font and icon set, Omarchy's toggles and settings |
| Hyprland | the files in `~/.config/hypr` that differ from Omarchy's defaults |
| Plugins | every shell plugin **with its git history**: local branches, extra remotes and commits that exist nowhere else; plugin data such as omaRSYNC jobs (typed passwords removed) |
| Projects | every git repository in `~/Work`, `~/Projects`, `~/src`, `~/code` and similar folders **with its whole history**: branches, stashes, commits you never pushed and work you have not committed; also folders without git, and the files right in `~/Work`. Dependency and build folders that git ignores (`node_modules`, `.venv`, `target`, …) stay behind, an install makes them again |
| Apps | the packages you installed on top of Omarchy (repositories and AUR), Omarchy packages and launchers you removed, Flatpak apps, [apps you installed yourself](#apps-you-installed-yourself), web apps, TUIs, launchers, icons, fonts, your scripts in `~/.local/bin` and `/usr/local/bin`, background services and groups |
| Settings | app settings (VS Code with its extensions, Neovim, terminals, git, mise, …), the instructions, memory and conversations of coding agents (Claude Code, Codex, pi) so that you can continue them, and, unticked, every other folder in `~/.config` and dot folder in your home |
| System | config files in `/etc` you changed or added for packages you installed (for example Samba's `smb.conf`), and, mostly unticked, other files in `/etc` that no package owns |
| Excluded | what never travels, and why |

Only files that differ from Omarchy's own defaults are packed, so a newer Omarchy
on the new machine keeps its improvements.

## What never travels

SSH and GPG keys, key files of encrypted drives, saved passwords (keyring), browser
profiles, mail, messenger and cloud accounts, wallets, logins of command-line tools
and coding agents, VPN and Wi-Fi connections, your documents and caches. The
**Excluded** tab names what this machine has of it.

Everything you ticked is also looked through for private keys, tokens and passwords,
see [Security and privacy](#security-and-privacy).

## Install

```sh
omarchy plugin add https://github.com/arikisonfire/omarchy-move.git --enable
```

The truck appears in the right section of the bar. You need Move only on the old
machine: the transfer file brings everything the new one needs.

## Update

```sh
omarchy plugin update io.github.arikisonfire.move
omarchy restart shell
```

The restart loads the new widget. Without it, the running shell keeps the old one
until your next login.

## Remove

```sh
omarchy plugin remove io.github.arikisonfire.move
rm -rf ~/.config/omarchy-move ~/.cache/omarchy-move     # your ticks and rules
```

Your transfer files stay in `~/omarchy-move` until you delete them. On a machine you
moved to, `~/.local/state/omarchy-move` holds the versions from before, for
`--rollback`. Delete it once you are happy with the result.

## Moving, step by step

**On the old machine**

1. Click the truck and go through the tabs. Untick what should stay here.
2. **Overview → Create transfer file.** Switch on **Protect with a password** if the
   file goes anywhere other people can reach, such as cloud storage.
3. Copy the file to a USB drive or over your network. Note the SHA-256 the panel
   shows.

**On the new machine**

1. Install Omarchy, log in once and wait for its welcome message.
2. Run `omarchy update` and restart. A fresh install may know no packages until then.
3. Copy the file over and compare its checksum:

   ```sh
   sha256sum omarchy-move-laptop-20261223.run
   ```

4. Look first, then move in:

   ```sh
   bash omarchy-move-laptop-20261223.run --dry-run   # what would change, changes nothing
   bash omarchy-move-laptop-20261223.run             # move everything over
   ```

It asks before anything that needs `sudo`, before building AUR packages, before
downloads and before it replaces a project. If it stops, run it again: it continues
where it stopped. The report at the end says what changed and what is left for you to
do; it stays in `~/.local/state/omarchy-move`.

Keep the old machine as it is until you have looked around on the new one.

| Option | |
| --- | --- |
| `--list` | show what the file contains |
| `--dry-run` | show what would change, change nothing |
| `--rollback` | put your home folder back as it was before |
| `--yes` | answer yes to everything `--rollback` can undo and to packages from the repositories and Flathub. AUR builds, downloads, mise tools, VS Code extensions, removing packages, replacing a project, system files, system services and groups are still asked, and left out without a terminal |
| `--only STEPS`, `--skip STEPS` | run only these steps, or leave them out: `remove`, `packages`, `reinstall`, `plugins`, `projects`, `files`, `desktop`, `appearance`, `system`, `services`, `extras`, `verify` |
| `--restart` | start over instead of continuing |

### Undo

Before Move changes or replaces anything in your home folder, it keeps the version
from before. `--rollback` puts settings, plugins, projects, launchers, downloaded apps
and the theme back. Installed packages, services, groups and files in `/etc` stay as
they are; the report lists them, and earlier versions of changed `/etc` files are kept
next to it.

A change is undone only in the folder it was made in. If that folder is on another drive
by then, with a link in its place, Move leaves it alone and says where the version from
before is.

A project or plugin that is already there with the same content is left alone. If a
project differs, Move asks, and puts yours aside instead of overwriting it.

## Different hardware

- **Same model:** everything, including the display layout and the bar size.
- **Another model:** the new machine keeps its own `monitors.lua`, display settings
  and bar size.
- **Missing hardware:** a plugin that needs it (for example a keyboard backlight) is
  restored but taken off the bar, and its keybindings are commented out.
- **Another processor or platform** (Apple Silicon ↔ PC): firmware and drivers are
  left out. Every other package is looked up in the new machine's repositories and in
  the AUR first. A package that is gone under its old name is offered under its new
  one, for example `librewolf-bin` as `librewolf`.
- **Kernel and boot loader** are never installed, removed or configured. The report
  lists them as a to-do.
- **Another user name:** paths to the old home folder are rewritten in settings,
  scripts and system files. Projects are copied unchanged, so that git sees no change;
  files in them that still name the old home folder are listed.

## Apps you installed yourself

AppImages and downloaded programs (in your home folder, `/opt` or `/usr/local`) are
built for one processor, so the file does not carry them. Move keeps what belongs to
each of them instead: its launchers, its links and its icon. On the new machine it
offers each app in the build that fits:

| On the old machine | New machine with ARM (Mac) | New machine with x86 (PC) |
| --- | --- | --- |
| Cryptomator (AppImage) | AppImage from GitHub | AppImage from GitHub |
| Joplin (AppImage) | Joplin from Flathub | AppImage from GitHub |
| Betterbird (download) | Betterbird from Flathub | Betterbird from the AUR |
| VeraCrypt (AppImage) | AppImage from GitHub | the Arch package |
| Sparrow Wallet (download) | release from GitHub | release from GitHub |
| Slacky (AppImage) | AppImage from GitHub | the official Slack app from the AUR |
| yt-dlp (`/usr/local/bin`) | release from GitHub | release from GitHub |

A download must match the SHA-256 GitHub lists for it and be a program for the new
machine's processor. Then it goes to the old place, and its launchers and links come
back too. Apps without a known source are listed as a to-do.

These sources are rules in `engine/rules.toml` (`[[reinstall]]`). Add your own in
`~/.config/omarchy-move/rules.local.toml`, in the same format; yours win:

```toml
[[reinstall]]
id = "myapp"
match = ["myapp*"]
aarch64 = { label = "MyApp from Flathub", flatpak = "org.example.MyApp" }
x86_64 = { label = "MyApp AppImage from GitHub", github = "example/myapp", asset = "MyApp-*-x86_64.AppImage" }
```

The same file takes more settings folders (`[[apps]]`), more project folders
(`[projects] roots`), and files the look for secrets should skip (`[secrets] allow`).

## Security and privacy

- **No network on the old machine.** Listing and packing connect to nothing, and
  nothing runs until you open the panel. There is no telemetry.
- **Only what you saw goes in.** If something new appears between the list and the
  file, it is left out and named.
- **A look for secrets.** Move looks for private keys and tokens of well-known services
  in everything you ticked, and for passwords in settings files and URLs. A finding in a
  settings file, or a token in the address of a git remote, blocks the export until you
  untick it. In agent conversations and in project files git does not track, the secret
  is replaced with `<hidden>`, and a file with a private key stays behind. Files git
  tracks travel unchanged, because their history is in `.git` anyway; findings are
  pointed out. No such look finds everything, so keep the file private.
- **The file is readable by you only.** With a password it is encrypted with GnuPG
  (AES-256), and neither its name nor its start tell which machine it is from. There is
  no way in without the password.
- **The file is a program.** It runs with your rights on the new machine, like an
  installer. Run only files you made yourself, and compare the SHA-256: the checksum
  inside the file finds a damaged copy, not one that somebody changed on purpose.
- **Your repositories run nothing.** Hooks, filters and other programs a repository
  names in its settings are switched off while Move looks at it.
- **`sudo` only after a question** that shows what it is for; for files in `/etc` it
  shows the changes.

The new machine connects to:

| Host | For | It learns | When |
| --- | --- | --- | --- |
| `aur.archlinux.org` | whether a package is there and fits | the names of the AUR packages you move, your IP address | also with `--dry-run` |
| `api.github.com`, `github.com` | the newest release of an app you installed yourself | which app, your IP address | the question also with `--dry-run`, the download after your yes |
| the servers of `pacman`, `yay`, `flatpak`, `mise` and VS Code | installing what you ticked | what these programs always send | after your yes |

[SECURITY.md](SECURITY.md) has the details and says how to report a problem.

## Good to know

- Agent conversations are private in many ways: only tokens, keys and passwords in URLs
  are hidden in them. Untick them if the file is for somebody else.
- Files over 64 MB are packed without a look for secrets, and the list names them.
  Agent conversations and logs that large stay behind.
- Projects over 1 GB start unticked, and so do the repositories in them that only repeat
  their remote. The overview names every unticked project whose work may exist only on
  this machine.
- Project folders that are links or separate drives are not followed. The list says so.
- A package that would replace one the new machine already has is not installed. The
  report names it, with the command to switch.
- FAT32 drives take no file over 4 GB. Use exFAT for more.

## Without the panel

```sh
~/.config/omarchy/plugins/io.github.arikisonfire.move/bin/omarchy-move inventory
~/.config/omarchy/plugins/io.github.arikisonfire.move/bin/omarchy-move export [--encrypt] [--out FOLDER]
```

Your ticks are kept in `~/.config/omarchy-move/selection.json`, only where they differ
from the defaults.

**Keys in the panel:** `1` to `9` switch tabs, `/` filters, `j` `k` or the arrows move,
`Space` ticks, `r` reads the machine again, `Esc` closes. For a keybinding, call
`omarchy-shell io.github.arikisonfire.move toggle`.

## Requirements

- Omarchy with the Quickshell-based shell (Omarchy 4 or later), on both machines
- Everything it runs ships with Omarchy: Python 3, `tar`, `zstd`, `git`, `pacman`,
  `systemctl`; `gpg` for files with a password, `yay` for AUR packages, `wl-copy`,
  `xdg-open` and `notify-send` in the panel. Flatpak, mise and VS Code are used only if
  you have them.

## Development

```sh
python3 -B -m unittest discover -s tests       # the engine: what travels, and moves between made-up machines
node test-model.js                             # the panel's selection logic
/usr/lib/qt6/bin/qmltestrunner -import tests/qml/stubs -input tests/qml/tst_panel.qml
```

The tests work in temporary folders and replace every system command, so they change
nothing on your machine.

## License

[MIT](LICENSE)

The icons in the panel are [Material Design Icons](https://pictogrammers.com) by
Pictogrammers (Apache 2.0) from your Nerd Font. The pictures are set in JetBrains Mono and
Noto Sans (SIL Open Font License) and show a made-up machine. Names of apps and services
belong to their owners, and Move is not affiliated with any of them.
