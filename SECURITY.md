# Security

## Reporting a vulnerability

Please report security problems privately, not in a public issue: open the repository's **Security** tab and
choose **Report a vulnerability**
([direct link](https://github.com/arikisonfire/omarchy-move/security/advisories/new)). Say which version you
use (it is in `manifest.json`), what you did and what happened.

Only the latest release receives fixes.

## In short

Move reads your home folder and parts of `/etc` as you, packs what you ticked into one file, and that file is a
program that sets up another machine with your rights. It has no server, no account and no telemetry.

| | Old machine | New machine |
| --- | --- | --- |
| Runs as | you | you; `sudo` only after a question |
| Network | none | package and release lookups, downloads after your yes |
| Writes | its settings and the transfer file | what you ticked, into your home folder; `/etc`, `/opt` and `/usr/local` after a question |

## On the old machine

- The panel starts `/usr/bin/python3 -I -B engine/move.py`. The engine uses the standard library only and calls
  other programs with argument lists, never through a shell. The one command line there is opens **Test on this
  machine** in a terminal, with every word quoted.
- Repositories are untrusted input. While Move looks at them, `git` runs with hooks, filters, the file system
  monitor, pagers, credential helpers and every transport switched off, so that opening a folder you cloned from
  somewhere never starts a program its settings name. Nothing is written into a repository.
- Only regular files are read. Pipes, sockets and devices are left out, links are carried as links.
- The panel shows names, sizes and warnings, not the content of your files. The same goes for its IPC functions
  (`omarchy-shell io.github.arikisonfire.move …`), which other programs of yours can call. They can open the
  panel, list, search and read again. They cannot tick anything or create a file.
- The password for an encrypted file goes from the panel to the engine and to `gpg` through pipes. It is never an
  argument, an environment variable or a file, and the panel forgets it as soon as the work starts or the panel
  closes.

### The look for secrets

What you ticked is looked through before it is packed:

| In | Looked for | Then |
| --- | --- | --- |
| settings files, scripts, `/etc` | private keys, tokens of well-known services, passwords in URLs, passwords and keys in settings | no file is made until you untick it or allow the file in your rules |
| agent conversations, project files git does not track, folders without git | private keys, tokens, passwords in URLs | a file with a private key stays behind, everything else is replaced with `<hidden>` in the copy |
| files git tracks | private keys, tokens | pointed out: they are in the history as well, and a change would show in git |
| the log of a repository, where older versions of git noted whole addresses | tokens, passwords in URLs | pointed out |
| the settings of a repository | passwords and tokens in the addresses of its remotes | no file is made until you untick it |

Files whose name says that they hold a login or a key (`.env`, `auth.json`, `*.pem`, `id_ed25519`, …) stay behind,
unless git tracks them. A list of places never travels at all: the **Excluded** tab shows what this machine has of
it, `[[never]]` in `engine/rules.toml` is the whole list.

This finds what looks like a secret. It cannot know that a word in your notes is a password, it does not unpack
archives or read pictures, and files over 64 MB are only named. Treat every transfer file as private.

## The transfer file

- It is created with mode 0700, and Move refuses a folder that belongs to another account or that others can write
  to, also if that is true of a folder above it. A drive with FAT or exFAT knows no such rights: whoever has the
  drive can read it. Copies made on the way are in `~/.cache/omarchy-move`, which only you can open, and are deleted
  at the end, also after an error or a stop (after a crash, at the next start).
- **Without a password** everyone who gets the file can read all of it. Its name and its first lines name the
  machine.
- **With a password** the content is encrypted with GnuPG: AES-256 with an integrity check, the key derived from
  your password with SHA-512 and the highest work factor OpenPGP knows. The name and the first lines say nothing
  about the machine, and no report is put next to it. It is as strong as your password.
- **It is a program.** The checksum inside it finds a copy that was damaged on the way. Whoever can change the file
  on purpose can change that checksum too, and with it what runs on the new machine, also in a file with a
  password. So run only files you made, and compare the SHA-256 the panel showed. An encrypted file from somebody
  else is no safer than any other script from somebody else.

## On the new machine

- The file unpacks into a new folder in `~/.cache/omarchy-move` that only you can open, and deletes it when it ends.
- Names of packages, services, groups, extensions and files from the transfer file are checked before a command
  gets them, and paths cannot leave the places they belong to.
- **Changes in your home folder stay in it.** A file that is a link on this machine is not written through, and
  nothing changes behind a link that leads out of your home folder: the version from the old machine is laid out for
  you to compare. A linked folder that is itself in your home folder, as with dotfiles, is used. Before each change
  Move opens the folder, looks where it really is, and works in that open folder. One that is swapped at the last
  moment makes no difference.
- **`--rollback` works only where a change was made.** The journal names the real folder, without links. If there is
  a link on the way by then, for example because the folder is on another drive now, the change is left as it is, and
  Move says where the version from before is. A journal with a line Move did not write is refused as a whole.
- **What Move writes with `sudo` goes only where nobody else can lead it.** That is below `/etc`, `/opt` and
  `/usr/local`, and in `/usr/bin` for the link to an app. Every folder on the way has to be a real one that belongs to
  root and that only root can change. Move looks before it asks you, and again right before it writes. If a folder does
  not pass, the file is left out and the report says why.
- `sudo` is used to install and remove packages, to switch on services, to join groups, to add Flathub, for files
  in `/etc`, for scripts in `/usr/local/bin`, and for apps in `/opt` or `/usr/local` with the links to them, each
  after a question. A file for `/etc` is shown first, as a comparison if there is one already. Root gets the content
  through a pipe, not from a file that could be swapped. Kernel, boot loader, `sudoers`, PAM, `fstab`, the list of
  accounts and SSH server settings are never touched.
- A download comes only over HTTPS from GitHub's own servers (`github.com`, `release-assets.githubusercontent.com`,
  `objects.githubusercontent.com`), with a limit on size and time. It must have the size and the SHA-256 GitHub
  lists for it and be a program for this processor. That proves that you got what the project published, not that
  the project is trustworthy.
- AUR packages are built from recipes of volunteers, which run on your machine. Move names the maintainer and the
  last change and asks; `--yes` does not answer that.
- `mise install` and VS Code extensions fetch code from many places. Both ask, also with `--yes`.
- What was there before is kept in `~/.local/state/omarchy-move/<transfer>`, which only you can open, until you
  delete it. It can hold older versions of private files.

## What is stored where

| What | Where |
| --- | --- |
| Your ticks and your own rules | `~/.config/omarchy-move/` |
| Transfer files and their reports | `~/omarchy-move/`, or the folder you chose |
| Work folders, deleted at the end | `~/.cache/omarchy-move/` |
| On the new machine: report, journal and earlier versions, for `--rollback` | `~/.local/state/omarchy-move/` |
