"""Tests for the Move engine.

A fake source machine (a MacBook on Asahi) is exported, and the transfer file
is replayed onto fake targets: an x86 laptop and the same MacBook model. Every
system command the engine calls is replaced by a small shim that logs the call
and answers from canned data, so nothing outside the temporary folder is
touched. driver.py puts them in place: the engine itself has no switch for tests.

Run: python3 -m unittest discover -s tests -v
"""

import hashlib
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

HERE = Path(__file__).resolve().parent
ENGINE = HERE.parent / "engine" / "move.py"
DRIVER = HERE / "driver.py"
YES = "answer every question with yes"
os.umask(0o022)       # as on a fresh Omarchy: only root can change the folders of a system
sys.dont_write_bytecode = True
sys.path.insert(0, str(ENGINE.parent))
import move  # noqa: E402

move.SUDO = "/bin/false"      # no test asks root for anything: those that need an answer have a stand-in

# Built at runtime so this file never looks like it holds a secret.
FAKE_TOKEN = "ghp_" + "A1b2C3d4" * 4 + "XyZw"
FAKE_URL_SECRET = "https://user:" + "S3cretPw" + "@github.com/"
KEY_HEADER = "-----BEGIN " + "OPENSSH PRIVATE KEY-----"
PWA = "agimnkijcaahngcdmfeangaknmldooml"     # the id Chromium gives an app
FAKE_KEY = KEY_HEADER + "\n" + "b3BlbnNzaC1rZXktdjEAAAAABG5vbmU" * 2 + "\n"

SHIMS = {
    "pacman": r'''
d="$SHIM_DATA"
case "$1" in
  -Qqen) cat "$d/native" 2>/dev/null ;;
  -Qqem) cat "$d/foreign" 2>/dev/null ;;
  -Qq) if [[ -f $d/broken ]]; then echo "error: failed to initialize alpm library:" >&2; exit 255; fi
       cat "$d/installed" 2>/dev/null ;;
  -Qi) shift; [[ ${1:-} == -- ]] && shift
       for n in "$@"; do
         p=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1])).get(sys.argv[2],"None"))' "$d/provides.json" "$n" 2>/dev/null || echo None)
         printf 'Name            : %s\nDescription     : the %s package\nProvides        : %s\nInstalled Size  : 1.50 MiB\n\n' "$n" "$n" "$p"
       done ;;
  -Qqo) v=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1])).get(sys.argv[2],""))' "$d/owners.json" "${@: -1}" 2>/dev/null)
        if [[ -n $v ]]; then echo "$v"; else echo "error: No package owns $2" >&2; exit 1; fi ;;
  -Si) shift; [[ ${1:-} == -- ]] && shift; rc=0
       for n in "$@"; do
         c=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1])).get(sys.argv[2],"None"))' "$d/conflicts.json" "$n" 2>/dev/null || echo None)
         if grep -qx -- "$n" "$d/repo_available" 2>/dev/null; then printf 'Repository      : extra\nName            : %s\nConflicts With  : %s\n\n' "$n" "$c"
         else echo "error: package '$n' was not found" >&2; rc=1; fi
       done; exit $rc ;;
  -T) shift; [[ ${1:-} == -- ]] && shift; rc=0
      stand_ins=$(python3 -c 'import json,sys; known=json.load(open(sys.argv[1])); print(*(p.split("=")[0] for n in sys.stdin.read().split() for p in known.get(n,"").split()), sep="\n")' "$d/provides.json" < "$d/installed" 2>/dev/null)
      for n in "$@"; do grep -qx -- "${n%%[<>=]*}" "$d/installed" - <<< "$stand_ins" || { echo "$n"; rc=127; }; done; exit $rc ;;
  -Qu) cat "$d/pending" 2>/dev/null; [[ -s $d/pending ]] ;;
  -Q) grep "^$2 " "$d/versions" 2>/dev/null || { echo "error: package '$2' was not found" >&2; exit 1; } ;;
  *) exit 0 ;;
esac
''',
    "pacman-conf": r'''
[[ $1 == --repo-list && -f $SHIM_DATA/repos ]] && cat "$SHIM_DATA/repos"
''',
    # Omarchy 4.5 and later; without the file as before that: there is no such command
    "omarchy-pkg-defaults": r'''
[[ -d $OMARCHY_PATH/install && -f $SHIM_DATA/defaults ]] || exit 127
cat "$SHIM_DATA/defaults"
''',
    "omarchy-pkg-add": r'''
if [[ $# -gt 1 && -f $SHIM_DATA/fail_together ]]; then exit 1; fi
for n in "$@"; do grep -qx -- "$n" "$SHIM_DATA/repo_available" || exit 1; echo "$n" >> "$SHIM_DATA/installed"; done
''',
    "omarchy-pkg-aur-add": r'''
for n in "$@"; do echo "$n" >> "$SHIM_DATA/installed"; done
''',
    "omarchy-pkg-drop": r'''
for n in "$@"; do grep -vx -- "$n" "$SHIM_DATA/installed" > "$SHIM_DATA/installed.new"; mv "$SHIM_DATA/installed.new" "$SHIM_DATA/installed"; done
''',
    "omarchy-remove-preinstalls": r'''
mkdir -p "$HOME/.local/state/omarchy"; touch "$HOME/.local/state/omarchy/preinstalls-removed"
''',
    "omarchy-theme-set": r'''
mkdir -p "$HOME/.local/state/omarchy/current"; echo "$1" > "$HOME/.local/state/omarchy/current/theme.name"
''',
    "omarchy-theme-bg-set": r'''
mkdir -p "$HOME/.local/state/omarchy/current"; ln -nsf "$1" "$HOME/.local/state/omarchy/current/background"
''',
    "omarchy-font-set": r'''
echo "$1" > "$SHIM_DATA/font"
''',
    "fc-match": r'''
if [[ -f $SHIM_DATA/font ]]; then cat "$SHIM_DATA/font"; else echo "${SHIM_FONT:-JetBrainsMono Nerd Font},JetBrainsMono NF"; fi
''',
    # icon sets came with Omarchy 4.6
    "omarchy-icons-current": r'''
if [[ -s $HOME/.local/state/omarchy/current/icons.name ]]; then cat "$HOME/.local/state/omarchy/current/icons.name"; else echo papercraft; fi
''',
    "omarchy-icons-set": r'''
[[ $1 == papercraft || -d $HOME/.config/omarchy/icons/$1 ]] || exit 1
echo "$1" > "$HOME/.local/state/omarchy/current/icons.name"
''',
    "omarchy-shell": r'''
if [[ "$1 $2" == "shell listPlugins" ]]; then
  for m in "$HOME"/.config/omarchy/plugins/*/manifest.json; do python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["id"])' "$m"; done
fi
''',
    "omarchy-restart-shell": "",
    "hyprctl": "",
    "systemctl": r'''
d="$SHIM_DATA"
scope=system; if [[ $1 == --user ]]; then scope=user; shift; fi
case "$1" in
  list-unit-files) sed 's/$/ enabled enabled/' "$d/enabled_$scope" 2>/dev/null ;;
  show) python3 -c 'import json,sys; print("FragmentPath=" + json.load(open(sys.argv[1])).get(sys.argv[2],""))' "$d/unit_paths.json" "${@: -1}"
        python3 -c 'import json,sys; print("ActiveState=" + json.load(open(sys.argv[1])).get(sys.argv[2],"active"))' "$d/unit_states.json" "${@: -1}" 2>/dev/null || echo "ActiveState=active" ;;
  is-enabled) if grep -qx -- "${@: -1}" "$d/now_enabled_$scope" 2>/dev/null; then echo enabled; else echo disabled; exit 1; fi ;;
  is-failed) grep -qx -- "${@: -1}" "$d/failed_$scope" 2>/dev/null ;;
  enable) echo "${@: -1}" >> "$d/now_enabled_$scope"
          if grep -qx -- "${@: -1}" "$d/fail_start" 2>/dev/null; then exit 1; fi ;;
  *) ;;
esac
''',
    # root's part: everything but the change of owner, which only root can do. The install of Arch
    # follows a link among the folders; the one of newer Ubuntu puts a folder in its place.
    "sudo": r'''
[[ $1 == -- ]] && shift
cmd=$(basename "$1"); shift
if [[ $cmd == install ]]; then
  args=()
  while (( $# )); do if [[ $1 == -o || $1 == -g ]]; then shift 2; else args+=("$1"); shift; fi; done
  gnu=/usr/bin/gnuinstall; [[ -x $gnu ]] || gnu=/usr/bin/install
  exec "$gnu" "${args[@]}"
fi
exec "$cmd" "$@"
''',
    "yay": r'''
shift 3; for n in "$@"; do echo "$n" >> "$SHIM_DATA/installed"; done
''',
    "usermod": "",
    "update-desktop-database": "",
    "gtk-update-icon-cache": "",
    "fc-cache": "",
    "mise": "",
    "code": r'''
[[ $1 == --list-extensions ]] && cat "$SHIM_DATA/extensions" 2>/dev/null; exit 0
''',
    "flatpak": r'''
case "$1" in
  list) cat "$SHIM_DATA/flatpaks" 2>/dev/null ;;
  remotes) echo flathub ;;
  install) echo "${@: -1}" >> "$SHIM_DATA/flatpaks" ;;
  *) ;;
esac
''',
}


def elf(arch: str, appimage: bool = False) -> bytes:
    """The start of an ELF program for a processor, as an AppImage if asked."""
    head = bytearray(64)
    head[0:7] = b"\x7fELF\x02\x01\x01"
    if appimage:
        head[8:11] = b"AI\x02"
    head[18:20] = {"x86_64": 0x3E, "aarch64": 0xB7}[arch].to_bytes(2, "little")
    return bytes(head) + b"fake program"


def claude_key(path: Path) -> str:
    """The folder name Claude Code gives a working folder under ~/.claude/projects."""
    return re.sub(r"[^A-Za-z0-9]", "-", str(path))


def write(path: Path, text, mode=None):
    path.parent.mkdir(parents=True, exist_ok=True)
    if isinstance(text, bytes):
        path.write_bytes(text)
    else:
        path.write_text(text)
    if mode is not None:
        os.chmod(path, mode)
    return path


def git(cwd: Path, *args):
    env = dict(os.environ, GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_SYSTEM=os.devnull)
    r = subprocess.run(["git", "-c", "user.name=Test", "-c", "user.email=test@example.invalid",
                        "-c", "init.defaultBranch=main", "-c", "commit.gpgsign=false", *args],
                       cwd=cwd, env=env, capture_output=True, text=True)
    if r.returncode != 0:
        raise RuntimeError(f"git {args}: {r.stderr}")
    return r.stdout.strip()


def make_plugin(base: Path, pid: str, name: str, extra_files=None):
    d = base / pid
    write(d / "manifest.json", json.dumps({"schemaVersion": 1, "id": pid, "name": name, "version": "1.0.0",
                                            "kinds": ["bar-widget"], "entryPoints": {"barWidget": "Panel.qml"}}))
    write(d / "Panel.qml", f"// {name}\nimport QtQuick\nItem {{}}\n")
    for rel, text in (extra_files or {}).items():
        write(d / rel, text)
    return d


class World:
    """Fake source and target machines in one temporary folder."""

    def __init__(self, tmp: Path):
        self.tmp = tmp
        self.omarchy = tmp / "omarchy"
        self.shims = tmp / "shims"
        self.log = tmp / "shim.log"
        self.src_home = tmp / "home/alice"
        self.src_root = tmp / "root-mac"
        self.src_data = tmp / "data-mac"
        self.aur = write(tmp / "aur.json", json.dumps({
            "fancy-aur": {"arch": ["x86_64"]},
            "mullvad-vpn-bin": {"arch": ["x86_64", "aarch64"]},
            "slack-desktop": {"arch": ["x86_64"]},
            # not there: vanished-pkg, and librewolf-bin, which is librewolf in the repositories now
        }))
        self.build_omarchy()
        self.build_shims()
        self.build_source()
        self.build_downloads()

    # -- Omarchy itself ----------------------------------------------------

    def build_omarchy(self):
        o = self.omarchy
        write(o / "version", "4.0.4-mac.1\n")
        write(o / "icon.txt", "ICON ART\n")
        write(o / "install/omarchy-base.packages", "# x86\nhyprland\nquickshell\nfoot\nobsidian\n")
        write(o / "install/omarchy-base-asahi.packages", "asahi-desktop-meta\nlinux-aurora\nhyprland\nquickshell-git\nfoot\nobsidian\n")
        write(o / "install/omarchy-other.packages", "base\nlinux-firmware\n")
        write(o / "install/omarchy-other-asahi.packages", "base\nlinux-firmware\n")
        write(o / "config/hypr/bindings.lua", "-- default bindings\n")
        write(o / "config/hypr/input.lua", "-- default input\n")
        write(o / "config/hypr/monitors.lua", "-- default monitors\n")
        write(o / "config/hypr/hyprland.lua", "-- main\n")
        write(o / "config/omarchy/shell.json", json.dumps({"version": 1, "bar": {"layout": {"left": [{"id": "omarchy.menu"}]}}}, indent=2) + "\n")
        write(o / "config/omarchy/extensions/omarchy-menu.jsonc", "{\n  // add entries here\n}\n")
        write(o / "config/omarchy/hooks/post-boot.d/weather.sample", "#!/bin/bash\n")
        for app in ("HEY", "Basecamp"):
            write(o / f"applications/{app}.desktop", f"[Desktop Entry]\nName={app}\nExec=omarchy-launch-webapp https://{app.lower()}.example\n")
        write(o / "shell/plugins/clock/manifest.json", json.dumps({"id": "omarchy.clock"}))
        write(o / "install/user/first-run/enable-user-units.sh",
              "systemctl --user enable --now \\\n  bt-agent.service \\\n  omarchy-sleep-lock.service\n")
        write(o / "config/xdg-terminals.list", "foot.desktop\n")

    def build_shims(self):
        for name, body in SHIMS.items():
            write(self.shims / name, "#!/usr/bin/env bash\n" + f'echo "{name} $*" >> "$SHIM_LOG"\n' + body, 0o755)

    # -- the MacBook we move away from ---------------------------------------

    def build_source(self):
        h, r, d = self.src_home, self.src_root, self.src_data
        write(r / "proc/device-tree/model", "Apple MacBook Air (13-inch, M2, 2022)\0")
        write(r / "proc/device-tree/compatible", b"apple,j413\0apple,t8112\0apple,arm-platform\0")
        write(r / "sys/class/leds/kbd_backlight/brightness", "0\n")
        write(r / "proc/cmdline", "root=UUID=x quiet appledrm.show_notch=1\n")
        write(r / "etc/modprobe.d/hid_apple.conf", "options hid_apple fnmode=2\n")
        write(r / "etc/modprobe.d/omarchy-installed.conf", "options foo bar=1\n")
        write(r / "etc/default/grub", 'GRUB_CMDLINE_LINUX_DEFAULT="quiet"\n')

        write(h / ".config/hypr/bindings.lua",
              "-- default bindings\n"
              "o.bind(\"SUPER + Z\", \"Mirador\", \"omarchy-shell shell toggle mirador '{}'\")\n"
              "o.bind(\"CTRL + XF86MonBrightnessUp\", \"Keyboard backlight up\", "
              "\"~/.config/omarchy/plugins/io.github.arikisonfire.keyboard-backlight/kbd-backlight.sh up 10\", "
              "{ locked = true, repeating = true })\n"
              "o.bind(\"SUPER + CTRL + K\", \"Keyboard panel\", \"omarchy-shell io.github.arikisonfire.bar-folder "
              "toggleWidget io.github.arikisonfire.keyboard-backlight\")\n"
              "o.bind(\"SUPER + RETURN\", \"Terminal\", \"foot\")\n")
        write(h / ".config/hypr/input.lua", "-- default input\n")
        write(h / ".config/hypr/hyprland.lua", "-- main\n")
        write(h / ".config/hypr/monitors.lua", 'hl.monitor({ output = "", mode = "preferred", position = "auto", scale = 1.6 })\n')
        write(h / ".config/hypr/bindings.lua.bak.1789385835", "old\n")

        om = h / ".config/omarchy"
        write(om / "shell.json", json.dumps({
            "version": 1,
            "bar": {"layout": {
                "left": [{"id": "omarchy.menu"}],
                "right": [
                    {"id": "io.github.arikisonfire.bar-folder",
                     "widgets": ["io.github.arikisonfire.keyboard-backlight", "omaplug"],
                     "labels": {"io.github.arikisonfire.keyboard-backlight": "Keyboard", "omaplug": "Plugins"}},
                    {"id": "io.github.arikisonfire.keyboard-backlight"},
                ]}},
            "plugins": [],
        }, indent=2) + "\n", 0o600)
        write(om / "shell.toml", "# machine level\n[bar]\nsize-horizontal = 40\n\n[font]\nbase-size = 12\n")
        write(om / "extensions/omarchy-menu.jsonc", "{\n  // add entries here\n}\n")
        write(om / "blue-light.json", '{"automatic": true}\n')
        write(om / "branding/about.txt", "ICON ART\n")
        write(om / "hooks/post-boot.d/weather.sample", "#!/bin/bash\n")
        write(om / "hooks/post-boot.d/my-hook", "#!/bin/bash\necho hi\n", 0o755)
        write(om / "shell.json.bak.1789414081", "{}")
        write(om / "lock-designs/Rain.qml", "Item {}\n")
        write(om / "themes/mytheme/colors.toml", 'accent = "#e9a898"\n')
        write(om / "themes/mytheme/preview.png", b"\x89PNG\r\n\x1a\n\0fake")
        write(om / "themes/mytheme/backgrounds/1-sky.jpg", b"\xff\xd8\xff\xe0\0\0JFIF fake image")
        write(h / ".config/omarchy-move/rules.local.toml",
              '[[cleanup]]\nid = "lock-explorer"\nlabel = "Folders of the removed Lock Explorer"\n'
              'exclude = [".config/omarchy/lock-designs"]\n\n'
              # a source under a name the AUR no longer has: the restore finds it under its new one
              '[[reinstall]]\nid = "oldtool"\nmatch = ["oldtool*"]\n'
              'x86_64 = { label = "OldTool from the AUR", aur = "oldtool-bin" }\n')

        plugins = om / "plugins"
        bare = self.tmp / "remotes"
        kbd = make_plugin(plugins, "io.github.arikisonfire.keyboard-backlight", "Keyboard Backlight",
                          {"kbd-backlight.sh": "#!/bin/sh\necho $1\n"})
        os.chmod(kbd / "kbd-backlight.sh", 0o755)
        git(kbd, "init", "-q")
        git(kbd, "add", "-A")
        git(kbd, "commit", "-qm", "init")
        git(self.tmp, "init", "-q", "--bare", str(bare / "kbd.git"))
        git(kbd, "remote", "add", "origin", str(bare / "kbd.git"))
        git(kbd, "push", "-q", "origin", "main")
        git(kbd, "fetch", "-q", "origin")

        folder = make_plugin(plugins, "io.github.arikisonfire.bar-folder", "Bar Folder")
        git(folder, "init", "-q")
        git(folder, "add", "-A")
        git(folder, "commit", "-qm", "init")
        git(self.tmp, "init", "-q", "--bare", str(bare / "folder.git"))
        git(folder, "remote", "add", "origin", str(bare / "folder.git"))
        git(folder, "push", "-q", "origin", "main")
        git(folder, "fetch", "-q", "origin")
        git(folder, "checkout", "-qb", "local")
        write(folder / "Panel.qml", "// my local change\nimport QtQuick\nItem {}\n")
        git(folder, "commit", "-qam", "local change")
        git(folder, "remote", "add", "fork", "https://github.com/someone/fork.git")
        write(folder / "Panel.qml.bak.1789000000", "junk\n")

        tray = make_plugin(plugins, "me.tray", "My tray")
        git(tray, "init", "-q")
        git(tray, "add", "-A")
        git(tray, "commit", "-qm", "init")

        make_plugin(plugins, "io.github.arikisonfire.rsync", "omaRSYNC",
                    {"test-options.js": 'const url = "ssh://u' + ':hunter2@nas/backup"\n'})
        make_plugin(plugins, "omaplug", "Plugin Manager")
        fresh = make_plugin(plugins, "me.fresh", "Fresh plugin")
        git(fresh, "init", "-q")

        write(h / ".config/omarchy-rsync/state.json", json.dumps({
            "version": 1,
            "profiles": [{"name": "nas", "job": {"src": f"{h}/Documents", "dst": "nas:backup",
                                                  "extra": "--password=hunter2",
                                                  "opts": {"rsh": "sshpass -p hunter2 ssh"}}}],
            "last": {"src": f"{h}/Documents", "dst": "nas:backup", "opts": {}},
        }), 0o600)

        st = h / ".local/state/omarchy"
        write(st / "current/theme.name", "mytheme\n")
        (st / "current").mkdir(parents=True, exist_ok=True)
        os.symlink(om / "themes/mytheme/backgrounds/1-sky.jpg", st / "current/background")
        write(st / "toggles/hypr/internal-monitor-disable.lua", "-- off\n")
        write(st / "toggles/hypr/window-no-gaps.lua", "-- no gaps\n")
        # input devices by name: Trackpad Plus writes its Lua from settings.json
        write(st / "local-touchpads/settings.json",
              '{"version": 1, "devices": {"apple": {"names": ["apple-mtp-multi-touch"]}}}\n', 0o600)
        write(st / "local-touchpads/settings.lock", "", 0o600)
        write(st / "toggles/hypr/zz-local-touchpads.lua",
              'do\nhl.device({ name = "apple-mtp-multi-touch", sensitivity = 0.2 })\nend\n', 0o600)
        write(st / "toggles/hypr/touchscreen-disabled-name", "apple-touchbar\n")
        write(st / "clipboard-history.json", '["secret clipboard"]\n')
        write(st / "migrations/1786549201.sh", "")

        apps = h / ".local/share/applications"
        write(apps / "HEY.desktop", (self.omarchy / "applications/HEY.desktop").read_text())
        write(apps / "My App.desktop", "[Desktop Entry]\nName=My App\nExec=omarchy-launch-webapp https://my.example\n")
        write(apps / f"chrome-{PWA}-Default.desktop", f"[Desktop Entry]\nName=PWA\nExec=chromium --app-id={PWA}\n")
        # as omarchy-tui-install writes it
        write(apps / "Disks.desktop", "[Desktop Entry]\nName=Disks\nExec=xdg-terminal-exec --app-id=TUI.float -e dust -r\n", 0o755)
        write(h / ".local/share/icons/hicolor/256x256/apps/my-app.png", b"\x89PNG fake")
        write(h / ".local/share/icons/hicolor/icon-theme.cache", b"GTK icon cache")
        write(h / ".local/bin/myscript", f"#!/bin/sh\necho {h}/notes\n", 0o755)
        write(h / ".local/bin/tool", elf("aarch64"), 0o755)

        # apps installed by hand: AppImages with launchers, links and an icon, a program in /opt
        # with a link in /usr/local/bin, one without a known source, and one a tool (mise) manages
        opt = h / ".local/opt"
        write(opt / "slacky/Slacky.AppImage", elf("aarch64", appimage=True), 0o755)
        write(opt / "slacky/slacky.png", b"\x89PNG slacky")
        os.symlink(opt / "slacky/Slacky.AppImage", h / ".local/bin/slacky")
        write(apps / "slacky.desktop", "[Desktop Entry]\nName=Slacky\n"
              f"Exec={opt}/slacky/Slacky.AppImage %U\nIcon={opt}/slacky/slacky.png\n")
        for app, link in (("joplin", "joplin-desktop"), ("cryptomator", "cryptomator")):
            write(opt / f"{app}/{app.title()}.AppImage", elf("aarch64", appimage=True), 0o755)
            os.symlink(opt / f"{app}/{app.title()}.AppImage", h / f".local/bin/{link}")
            write(apps / f"{app}.desktop", f"[Desktop Entry]\nName={app.title()}\nExec={h}/.local/bin/{link} %U\n")
        write(opt / "mystery/mystery", elf("aarch64"), 0o755)
        os.symlink(opt / "mystery/mystery", h / ".local/bin/mystery")
        write(r / "opt/Sparrow/bin/Sparrow", elf("aarch64"), 0o755)
        (r / "usr/local/bin").mkdir(parents=True)
        os.symlink(r / "opt/Sparrow/bin/Sparrow", r / "usr/local/bin/sparrow")
        write(apps / "sparrow.desktop", "[Desktop Entry]\nName=Sparrow\nExec=/usr/local/bin/sparrow %f\n")
        write(h / ".local/share/mise/installs/claude/1.0/claude", elf("aarch64"), 0o755)
        write(apps / "claude-code-url-handler.desktop", "[Desktop Entry]\nName=Claude Code URL Handler\n"
              f'Exec="{h}/.local/share/mise/installs/claude/1.0/claude" --handle-uri %u\nNoDisplay=true\n')
        write(h / ".config/mimeapps.list", "[Default Applications]\nx-scheme-handler/joplin=joplin.desktop\n")
        write(h / ".config/foot/foot.ini", "[main]\nfont=monospace:size=11\n")
        write(h / ".config/someapp/settings.ini", "x=1\n")
        os.mkfifo(h / ".config/someapp/control.fifo")   # reading it would block forever
        write(h / ".config/someapp/mnt/remote/file.txt", "on another file system\n")
        write(r / "proc/self/mountinfo",
              f"25 1 0:21 / / rw - btrfs /dev/x rw\n"
              f"90 25 0:50 / {h}/.config/someapp/mnt rw - fuse.sshfs host: rw\n")
        write(h / ".config/thunderbird/abc.default/prefs.js", 'user_pref("mail.x", 1);\n')
        write(h / ".claude/settings.json", '{"theme": "dark"}\n')
        write(h / ".claude/skills/mine/SKILL.md", "Run: qpdf --password=example2 in.pdf\n")
        write(h / ".claude/skills/synced/abc/SKILL.md", "synced from the account\n")
        write(h / ".claude/projects" / claude_key(h) / "memory/notes.md", "uses sshpass -p, see docs\n")
        write(h / ".ssh/id_ed25519", KEY_HEADER + "\nabc\n")
        write(h / ".config/systemd/user/my.service", "[Service]\nExecStart=/bin/true\n")
        write(h / ".sparrow/wallets/main.mv.db", b"wallet")
        write(h / ".config/slacky/Cookies", b"cookies")
        write(h / ".config/google-chrome-beta/Default/Preferences", "{}")
        write(h / ".codex/auth.json", '{"access_token": "' + "eyJhbGciOi" * 3 + '"}\n')
        write(h / ".codex/config.toml", 'model = "gpt"\n')
        (h / ".config/emptyapp/sub").mkdir(parents=True)
        write(h / ".config/bigapp/small.txt", "x\n")
        with open(h / ".config/bigapp/model.bin", "wb") as f:
            f.truncate(101 * 1024 * 1024)   # sparse: large on paper only
        write(h / ".hermes/venv/bin/hermes", "#!/bin/sh\n", 0o755)
        write(h / ".local/bin/hermes", '#!/bin/sh\nexec "$HOME/.hermes/venv/bin/hermes" "$@"\n', 0o755)
        write(h / ".mytool/bin/tool", "#!/bin/sh\n", 0o755)
        write(h / ".local/bin/mytool", "#!/bin/sh\nexec ~/.mytool/bin/tool\n", 0o755)
        write(h / ".local/bin/myhost", "#!/bin/sh\nexec ssh -F ~/.ssh/config myhost\n", 0o755)
        write(h / ".config/xdg-terminals.list", "Alacritty.desktop\nfoot.desktop\n")

        # projects: a repository with a nested one, a folder without git, files right in ~/Work,
        # and a repository one level down in a folder that is none
        work = h / "Work"
        write(work / "CLAUDE.md", "# notes for the agent\n")
        write(work / ".claude/settings.json", '{"model": "opus"}\n')
        proj = work / "proj"
        write(proj / ".gitignore", "node_modules/\nbuild/\n.data/\ntool\nnested/\n.mirror/\n")
        write(proj / "main.py", "print('hi')\n")
        write(proj / "fixture.txt", f"a token git tracks: {FAKE_TOKEN}\n")
        git(proj, "init", "-q")
        git(proj, "add", "-A")
        git(proj, "commit", "-qm", "only here")
        write(proj / "draft.md", "not committed yet\n")
        # a mirror of agent conversations that git ignores: packed with <hidden>, and a record too
        # large to check stays behind
        write(proj / ".mirror/chat.jsonl", '{"text": "' + FAKE_TOKEN + " and " + FAKE_URL_SECRET + 'x"}\n')
        with open(proj / ".mirror/huge.jsonl", "wb") as f:
            f.truncate(65 * 1024 * 1024)   # sparse: large on paper only
        write(proj / "node_modules/lib/index.js", "module.exports = 1\n")
        write(proj / "build/out.txt", "built\n")
        write(proj / ".data/recipes.db", b"SQLite format 3\0data")
        write(proj / "tool", elf("aarch64"), 0o755)
        write(proj / ".env", "API=1\n")
        write(proj / "deploy/key.txt", FAKE_KEY)
        os.mkfifo(proj / "control.fifo")
        sock = socket.socket(socket.AF_UNIX)
        sock.bind(str(proj / ".git/fsmonitor--daemon.ipc"))
        sock.close()
        nested = proj / "nested"
        write(nested / "readme.md", "nested\n")
        git(nested, "init", "-q")
        git(nested, "add", "-A")
        git(nested, "commit", "-qm", "nested commit")
        write(work / "notes/todo.txt", "buy milk\n")
        write(work / "notes/session.jsonl", '{"text": "' + FAKE_TOKEN + '"}\n')   # no git: packed with <hidden>
        write(work / "notes/node_modules/x.js", "x\n")
        acme = work / "clients/acme"
        write(acme / "app.go", "package main\n")
        git(acme, "init", "-q")
        git(acme, "add", "-A")
        git(acme, "commit", "-qm", "acme")
        write(work / "clients/readme.txt", "loose\n")
        (work / "tries/empty").mkdir(parents=True)
        old = work / "old"
        write(old / "a.txt", "1\n")
        git(old, "init", "-q")
        git(old, "add", "-A")
        git(old, "commit", "-qm", "one")
        write(old / "a.txt", "2\n")
        git(old, "commit", "-qam", "two")
        git(old, "checkout", "-q", "HEAD~1")
        huge = work / "huge"
        write(huge / "readme.md", "huge\n")
        git(huge, "init", "-q")
        git(huge, "add", "-A")
        git(huge, "commit", "-qm", "huge")
        with open(huge / "dataset.bin", "wb") as f:
            f.truncate(1025 * 1024 * 1024)   # sparse: large on paper only
        upstream = self.tmp / "upstream/plugin"
        write(upstream / "x.js", "x\n")
        git(upstream, "init", "-q")
        git(upstream, "add", "-A")
        git(upstream, "commit", "-qm", "one")
        git(upstream, "tag", "v1")
        git(huge, "clone", "-q", "--depth", "1", "--branch", "v1", f"file://{upstream}", "fetched/plugin")
        write(huge / "own/y.js", "y\n")
        git(huge / "own", "init", "-q")
        write(h / ".cua-driver/bin/cua-driver", elf("aarch64"), 0o755)
        os.symlink(h / ".cua-driver/bin/cua-driver", h / ".local/bin/cua-driver")
        write(opt / "oldtool/OldTool.AppImage", elf("aarch64", appimage=True), 0o755)
        write(apps / "oldtool.desktop", f"[Desktop Entry]\nName=OldTool\nExec={opt}/oldtool/OldTool.AppImage\n")
        # a project that names the home folder: in a file, in a link and in its git config
        write(acme / "README.md", f"Data lives in {h}/Work/clients/acme/data\n")
        write(acme / "logs/chat.jsonl", f'{{"cwd": "{h}/Work/clients/acme"}}\n')   # a record: does not count
        os.symlink(h / ".config/foot", acme / "foot-config")
        git(acme, "remote", "add", "local", str(h / "Work/old"))

        # programs in /usr/local/bin without a launcher: one with a known source, one that takes
        # the place of a package's program, and a script
        write(r / "usr/local/bin/yt-dlp", elf("aarch64"), 0o755)
        write(r / "usr/local/bin/cliamp", elf("aarch64"), 0o755)
        write(r / "usr/bin/cliamp", elf("aarch64"), 0o755)
        write(r / "usr/local/bin/myhelper", f"#!/bin/sh\necho {h}/notes\n", 0o755)

        # Samba: a config file you added, one you changed, one as shipped, and what stays behind
        shipped = {"etc/conf.d/samba": 'NMBDOPTIONS=""\n', "etc/samba/lmhosts": "127.0.0.1 localhost\n"}
        write(r / "etc/samba/smb.conf", f"[global]\nworkgroup = HOME\n[public]\npath = {h}/Public\n")
        write(r / "etc/samba/lmhosts", shipped["etc/samba/lmhosts"])
        write(r / "etc/conf.d/samba", 'NMBDOPTIONS="-d2"\n')
        write(r / "etc/samba/gencache.tdb", b"TDB file\0\0binary")
        write(r / "etc/samba/private/secrets.tdb", "machine secret\n")
        backup = "".join(f"{p}\t{hashlib.md5(t.encode()).hexdigest()}\n" for p, t in shipped.items())
        write(r / "var/lib/pacman/local/samba-2:4.25.0-1/files",
              "%FILES%\netc/\netc/conf.d/\netc/conf.d/samba\netc/samba/\netc/samba/lmhosts\nusr/\nusr/bin/\n"
              f"usr/bin/nmbd\n\n%BACKUP%\n{backup}\n")

        # agent conversations: one with a real token stays behind
        conv = h / ".claude/projects" / claude_key(h)
        write(conv / "a1.jsonl", '{"text": "use --password=hunter22 there"}\n')
        write(conv / "leak.jsonl", '{"text": "' + FAKE_TOKEN + ' and ' + FAKE_URL_SECRET + 'x and https://u:password@h"}\n')
        write(conv / "key.jsonl", json.dumps({"text": FAKE_KEY}) + "\n")
        write(h / ".claude/plans/plan.md", "1. do it\n")
        write(h / ".codex/sessions/s1.jsonl", '{"text": "hello"}\n')

        write(d / "native", "hyprland\nquickshell-git\nfoot\nripgrep-all\nlinux-asahi\nlinux-asahi-headers\ncowsay\n"
                            "vanished-pkg\nomarchy-settings-dev\nspeakersafetyd\nsamba\n")
        write(d / "foreign", "mullvad-vpn-bin\nfancy-aur\nomarchy-keyring\nlibrewolf-bin\n")
        write(d / "installed", "hyprland\nquickshell-git\nfoot\nripgrep-all\nlinux-asahi\nlinux-asahi-headers\ncowsay\n"
                               "vanished-pkg\nomarchy-settings-dev\nspeakersafetyd\nmullvad-vpn-bin\nfancy-aur\n"
                               "omarchy-keyring\nasahi-desktop-meta\nbase\nsamba\nlibrewolf-bin\n")
        write(d / "provides.json", json.dumps({"librewolf-bin": "librewolf=153.0.3 libmozwolf.so=1-64"}))
        write(d / "enabled_user", "my.service\npipewire.service\nomarchy-sleep-lock.service\nbt-agent.service\n")
        write(d / "enabled_system", "mullvad-daemon.service\nsshd.service\nspeakersafetyd.service\nomarchy-boot.service\n"
                                    "nmb.service\nsmb.service\n")
        write(d / "unit_states.json", json.dumps({"smb.service": "failed"}))
        write(d / "unit_paths.json", json.dumps({
            "nmb.service": "/usr/lib/systemd/system/nmb.service",
            "smb.service": "/usr/lib/systemd/system/smb.service",
            "my.service": f"{h}/.config/systemd/user/my.service",
            "pipewire.service": "/usr/lib/systemd/user/pipewire.service",
            "omarchy-sleep-lock.service": "/usr/lib/systemd/user/omarchy-sleep-lock.service",
            "bt-agent.service": "/usr/lib/systemd/user/bt-agent.service",
            "mullvad-daemon.service": "/usr/lib/systemd/system/mullvad-daemon.service",
            "sshd.service": "/usr/lib/systemd/system/sshd.service",
            "speakersafetyd.service": "/usr/lib/systemd/system/speakersafetyd.service",
            "omarchy-boot.service": "/usr/lib/systemd/system/omarchy-boot.service",
        }))
        write(d / "owners.json", json.dumps({
            "/usr/lib/systemd/user/pipewire.service": "pipewire",
            "/usr/lib/systemd/user/omarchy-sleep-lock.service": "omarchy-settings-dev",
            "/usr/lib/systemd/user/bt-agent.service": "speakersafetyd",
            "/usr/lib/systemd/system/mullvad-daemon.service": "mullvad-vpn-bin",
            "/usr/lib/systemd/system/sshd.service": "openssh",
            "/usr/lib/systemd/system/speakersafetyd.service": "speakersafetyd",
            "/usr/lib/systemd/system/omarchy-boot.service": "omarchy-settings-dev",
            "/usr/lib/systemd/system/nmb.service": "samba",
            "/usr/lib/systemd/system/smb.service": "samba",
            str(r / "etc/modprobe.d/omarchy-installed.conf"): "",
            str(r / "etc/samba/lmhosts"): "samba",
            str(r / "etc/conf.d/samba"): "samba",
            str(r / "usr/bin/cliamp"): "cliamp",
        }))

    # -- GitHub releases of the apps installed by hand ----------------------

    def build_downloads(self):
        dl = self.tmp / "downloads"

        def url(name, data):
            return str(write(dl / name, data))

        def tarball(name, arch):
            src = dl / f"{name}.d"
            write(src / "Sparrow/bin/Sparrow", elf(arch), 0o755)
            write(src / "Sparrow/lib/app.jar", b"jar")
            with tarfile.open(dl / name, "w:gz") as tar:
                tar.add(src / "Sparrow", arcname="Sparrow")
            return str(dl / name)

        x86 = url("x86.AppImage", elf("x86_64", appimage=True))
        self.github = write(self.tmp / "github.json", json.dumps({
            "andirsun/Slacky": {"tag_name": "v1.0.0", "assets": [
                {"name": "latest-linux-arm64.yml", "file": url("latest.yml", b"sha512: x")},
                {"name": "Slacky-1.0.0-arm64.AppImage",
                 "file": url("slacky.AppImage", elf("aarch64", appimage=True))}]},
            "laurent22/joplin": {"tag_name": "v3.7.21", "assets": [
                {"name": "Joplin-3.7.21-arm64.AppImage",
                 "file": url("joplin-arm.AppImage", elf("aarch64", appimage=True))},
                {"name": "Joplin-3.7.21.AppImage", "file": x86}]},
            # the ARM file holds an x86 program, so it has to be refused
            "cryptomator/cryptomator": {"tag_name": "1.19.3", "assets": [
                {"name": "cryptomator-1.19.3-aarch64.AppImage", "file": x86},
                {"name": "cryptomator-1.19.3-x86_64.AppImage", "file": x86}]},
            "sparrowwallet/sparrow": {"tag_name": "2.5.5", "assets": [
                {"name": "sparrowwallet-2.5.5-aarch64.tar.gz", "file": tarball("arm.tar.gz", "aarch64")},
                {"name": "sparrowwallet-2.5.5-x86_64.tar.gz", "file": tarball("x86.tar.gz", "x86_64")}]},
            # a single program per processor
            "yt-dlp/yt-dlp": {"tag_name": "2026.08.19", "assets": [
                {"name": "yt-dlp_linux.zip", "file": url("yt-dlp.zip", b"PK zip")},
                {"name": "yt-dlp_linux", "file": url("yt-dlp-x86", elf("x86_64"))},
                {"name": "yt-dlp_linux_aarch64", "file": url("yt-dlp-arm", elf("aarch64"))}]},
        }))

    # -- fresh targets -------------------------------------------------------

    def fresh_target(self, name: str, *, same_model: bool):
        home = self.tmp / f"home/{name}"
        root = self.tmp / f"root-{name}"
        data = self.tmp / f"data-{name}"
        if same_model:
            write(root / "proc/device-tree/model", "Apple MacBook Air (13-inch, M2, 2022)\0")
            write(root / "proc/device-tree/compatible", b"apple,j413\0apple,t8112\0")
            write(root / "sys/class/leds/kbd_backlight/brightness", "0\n")
        else:
            write(root / "sys/class/dmi/id/sys_vendor", "Dell Inc.\n")
            write(root / "sys/class/dmi/id/product_name", "XPS 13 9340\n")
        write(root / "proc/cmdline", "root=UUID=y quiet\n")
        write(root / "etc/default/grub", 'GRUB_CMDLINE_LINUX_DEFAULT="quiet"\n')
        for f in ("bindings.lua", "input.lua", "monitors.lua", "hyprland.lua"):
            write(home / f".config/hypr/{f}", (self.omarchy / f"config/hypr/{f}").read_text())
        write(home / ".config/omarchy/shell.json", (self.omarchy / "config/omarchy/shell.json").read_text())
        for app in ("HEY", "Basecamp"):
            write(home / f".local/share/applications/{app}.desktop",
                  (self.omarchy / f"applications/{app}.desktop").read_text())
        write(home / ".local/state/omarchy/current/theme.name", "tokyo-night\n")
        write(home / ".local/state/omarchy/done/first-run-user", "")
        arch_base = "quickshell-git\nlinux-aurora\n" if same_model else "quickshell\n"
        write(data / "installed", f"hyprland\nfoot\nobsidian\nbase\n{arch_base}")
        write(data / "repo_available", "cowsay\nripgrep-all\nlinux-asahi-headers\n"
                                       + ("" if same_model else "samba\nlibrewolf\noldtool\n"))
        write(data / "unit_paths.json", "{}")
        write(data / "owners.json", "{}")
        write(root / "usr/lib/systemd/system/mullvad-daemon.service", "[Service]\n")
        if not same_model:
            write(data / "fail_together", "")
            write(root / "usr/lib/systemd/system/nmb.service", "[Service]\n")
            write(data / "fail_start", "nmb.service\n")     # it does not start: enabled, but reported
        return home, root, data

    def env(self, home: Path, root: Path, data: Path, arch: str, font: str = "JetBrainsMono Nerd Font") -> dict:
        e = {k: v for k, v in os.environ.items() if not k.startswith(("XDG_", "HYPRLAND", "GIT_"))}
        test = {"root": str(root), "arch": arch, "omarchy": str(self.omarchy), "shims": str(self.shims), "log": str(self.log),
                "aur": str(self.aur), "github": str(self.github), "user": home.name, "answers": []}
        e.update(HOME=str(home), PATH=f"{self.shims}:/usr/bin:/bin", SHIM_DATA=str(data), SHIM_LOG=str(self.log),
                 SHIM_FONT=font, HYPRLAND_INSTANCE_SIGNATURE="test", NO_COLOR="1", LC_ALL="C.UTF-8",
                 GIT_CONFIG_GLOBAL=os.devnull, MOVE_TEST=json.dumps(test))
        return e

    def src_env(self) -> dict:
        return self.env(self.src_home, self.src_root, self.src_data, "aarch64", font="CaskaydiaMono Nerd Font")

    def engine(self, env: dict, *args, input=None) -> subprocess.CompletedProcess:
        return subprocess.run([sys.executable, "-B", str(DRIVER), str(ENGINE), *args], env=env, input=input,
                              capture_output=True, text=True, timeout=120)

    def items(self) -> tuple[dict, dict]:
        """The inventory of the source machine, and its items by id with their data."""
        r = self.engine(self.src_env(), "items")
        assert r.returncode == 0, r.stderr
        inv = json.loads(r.stdout)
        return inv, {it["id"]: it for it in inv["items"]}

    def export(self, *extra, request=None, out="out") -> Path:
        args = ["export", "--out", str(self.tmp / out), "--porcelain", *extra]
        if request is not None:
            args.append("--request-stdin")
        r = self.engine(self.src_env(), *args, input=json.dumps(request) + "\n" if request is not None else None)
        if r.returncode != 0:
            raise AssertionError(f"export failed ({r.returncode}):\n{r.stdout}\n{r.stderr}")
        self.exported = r
        return Path(next(line.split("\t")[1] for line in r.stdout.splitlines() if line.startswith("result\t")))

    def driven(self, run_file: Path) -> Path:
        """A transfer file with the driver in front of its engine; the rest is what ships."""
        script = self.tmp / f"driven-{run_file.name}"
        head, mark, payload = run_file.read_bytes().partition(b"\n__OMARCHY_MOVE_PAYLOAD__\n")
        call = b'/usr/bin/python3 -I -B "$dir/engine/move.py"'
        assert head.count(call) == 1
        script.write_bytes(head.replace(call, f"/usr/bin/python3 -B '{DRIVER}' \"$dir/engine/move.py\"".encode()) + mark + payload)
        return script

    def restore(self, run_file: Path, env: dict, *args, answers=(), offline=False) -> subprocess.CompletedProcess:
        """Runs a transfer file on a fake machine. `answers` are (pattern, answer) pairs for its questions."""
        test = json.loads(env["MOVE_TEST"])
        test["answers"] = [[".", "y"]] if YES in args else [list(a) for a in answers]
        test["offline"] = offline
        return subprocess.run(["bash", str(self.driven(run_file)), *(a for a in args if a != YES)],
                              env=dict(env, MOVE_TEST=json.dumps(test)),
                              capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=300)

    def shim_calls(self, name: str) -> list[str]:
        if not self.log.exists():
            return []
        return [line for line in self.log.read_text().splitlines() if line.split(" ", 1)[0] == name]


# ---------------------------------------------------------------------------
# Pure functions
# ---------------------------------------------------------------------------

class TestTransforms(unittest.TestCase):
    def test_toml_drop_keys_only_in_table(self):
        text = "[bar]\nsize-horizontal = 40\nposition = 1\n[font]\nsize-horizontal = 9\n"
        out, dropped = move.toml_drop_keys(text, "bar", ["size-horizontal"])
        self.assertEqual(out, "[bar]\nposition = 1\n[font]\nsize-horizontal = 9\n")
        self.assertEqual(dropped, ["bar.size-horizontal = 40"])

    def test_shell_json_drop_plugins(self):
        text = json.dumps({"version": 1, "bar": {"layout": {"right": [
            {"id": "folder", "widgets": ["kbd", "x"], "labels": {"kbd": "K", "x": "X"}},
            {"id": "kbd"}]}}})
        out, removed = move.shell_json_drop_plugins(text, {"kbd"})
        data = json.loads(out)
        self.assertEqual(data["bar"]["layout"]["right"], [{"id": "folder", "widgets": ["x"], "labels": {"x": "X"}}])
        self.assertTrue(removed)
        # nothing the shell would write, but a file of yours can hold anything
        for odd in ("[]", "null", '"kbd"', '{"bar": [], "plugins": {}}', '{"bar": {"layout": []}}', "{", "[" * 100_000):
            self.assertEqual(move.shell_json_drop_plugins(odd, {"kbd"}), (odd, []))
        text = json.dumps({"bar": {"layout": {"left": [{"id": ["kbd"], "widgets": [{"id": "kbd"}, {"id": "y"}, 3]}]}}})
        out, _removed = move.shell_json_drop_plugins(text, {"kbd"})
        self.assertEqual(json.loads(out)["bar"]["layout"]["left"], [{"id": ["kbd"], "widgets": [{"id": "y"}, 3]}])

    def test_comment_bindings_only_single_line_binds(self):
        text = ('o.bind("A", "x", "run kbd.sh")\n'
                'o.bind("B", "y", function()\n  call("kbd")\nend)\n'
                'local kbd = "kbd"\n')
        out, n = move.comment_bindings(text, {"kbd"}, "a keyboard light")
        self.assertEqual(n, 1)
        self.assertTrue(out.startswith('-- omarchy-move: off, needs a keyboard light: o.bind("A"'))
        self.assertIn('o.bind("B", "y", function()\n', out)
        self.assertIn('local kbd = "kbd"', out)

    def test_omarsync_redact(self):
        state = json.dumps({"profiles": [{"name": "p", "job": {"extra": "--password=hunter2 -v",
                                                               "opts": {"rsh": "sshpass -p hunter2 ssh"}}}],
                            "last": {"opts": {"rsh": "ssh"}}}).encode()
        out, n = move.omarsync_redact(state)
        self.assertEqual(n, 2)
        self.assertNotIn(b"hunter2", out)
        self.assertIn(b"sshpass -p <hidden> ssh", out)

    def test_scan_finds_tokens_but_not_placeholders(self):
        hits = move.scan_bytes(f'token = "{FAKE_TOKEN}"\n'.encode(), move.STRICT)
        self.assertEqual(hits[0][0], "GitHub token")
        self.assertEqual(move.scan_bytes(b'password = "<hidden>"\n', move.SETTINGS), [])
        self.assertTrue(move.scan_bytes(b"rsh = sshpass -p hunter2 ssh", move.SETTINGS))
        self.assertEqual(move.scan_bytes(b"postgres://user:password@localhost/db", move.STRICT), [])
        self.assertTrue(move.scan_bytes(FAKE_URL_SECRET.encode(), move.STRICT))
        for text in (b'"access_token": "eyJhbGciOiJIUzI1"', b"client_secret=abcdefgh1234", b"REFRESH_TOKEN=abcd1234efgh"):
            self.assertTrue(move.scan_bytes(text, move.SETTINGS), text)

    def test_scan_ignores_punctuation_variables_and_placeholders(self):
        for text in (b"history: sshpass -p, `pass*=` and urls", b"--password=$PW", b"--password <secret>",
                     b'password: "********"', b"token = ${TOKEN}", b"--password=password"):
            self.assertEqual(move.scan_bytes(text, move.SETTINGS), [], text)
        self.assertTrue(move.scan_bytes(b"--password=hunter22", move.SETTINGS))

    def test_excluded_path(self):
        ex = move.excluded_path
        self.assertTrue(ex(".local/share/icons/hicolor/icon-theme.cache", ["icon-theme.cache"]))
        self.assertFalse(ex(".local/share/icons/hicolor/256x256/apps/my-app.png", ["icon-theme.cache"]))
        self.assertTrue(ex(".config/x/__pycache__/a.pyc", ["__pycache__"]))
        self.assertTrue(ex(".claude/skills/synced/abc/SKILL.md", [".claude/skills/synced"]))
        self.assertFalse(ex(".claude/skills/mine/SKILL.md", [".claude/skills/synced"]))
        self.assertFalse(ex(".config/synced/a", [".claude/skills/synced"]))
        self.assertTrue(ex(".codex/log/today.txt", [".codex/log/*"]))
        self.assertTrue(ex(".claude/projects/k/memory/a.md", [".claude/projects/*/memory/*"]))

    def test_redacted_project_file_keeps_its_time(self):
        with tempfile.TemporaryDirectory() as tmp:
            src, dest = Path(tmp) / "src", Path(tmp) / "dest"
            (src / ".mirror").mkdir(parents=True)
            chat, plain = src / ".mirror/chat.jsonl", src / "notes.md"
            chat.write_text(f'{{"text": "token {FAKE_TOKEN}"}}\n')
            plain.write_text("nothing secret\n")
            for f in (chat, plain):
                os.utime(f, ns=(1_700_000_000_000_000_000, 1_700_000_000_000_000_000))
            files = [".mirror/chat.jsonl", "notes.md"]
            scan = move.ProjectScan(files=files, clean=files)
            self.assertEqual(move.stage_project(src, dest, scan, self.fail), [".mirror/chat.jsonl"])
            text = (dest / ".mirror/chat.jsonl").read_text()
            self.assertNotIn(FAKE_TOKEN, text)
            self.assertIn("<hidden>", text)
            for rel in files:
                self.assertEqual((dest / rel).stat().st_mtime_ns, 1_700_000_000_000_000_000, rel)

    def test_selection_defaults(self):
        item = move.Item(id="a", tab="t", section="s", label="l", default=True)
        off = move.Item(id="b", tab="t", section="s", label="l", default=False)
        sel = move.Selection(on={"b"}, off={"a"})
        self.assertFalse(sel.selected(item))
        self.assertTrue(sel.selected(off))
        self.assertTrue(move.Selection().selected(item))


# ---------------------------------------------------------------------------
# Inventory and export
# ---------------------------------------------------------------------------

class TestExport(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._tmp = tempfile.TemporaryDirectory()
        cls.w = World(Path(cls._tmp.name))
        cls.inv, cls.items = cls.w.items()

    @classmethod
    def tearDownClass(cls):
        cls._tmp.cleanup()

    def test_source_is_the_macbook(self):
        src = self.inv["source"]
        self.assertEqual(src["model"], "Apple MacBook Air (13-inch, M2, 2022)")
        self.assertTrue(src["apple_silicon"])
        self.assertEqual(src["theme"], "mytheme")

    def test_only_changed_files_are_offered(self):
        self.assertIn("hypr:bindings.lua", self.items)
        self.assertIn("hypr:monitors.lua", self.items)
        self.assertIn("machine-local", self.items["hypr:monitors.lua"]["tags"])
        for same in ("hypr:input.lua", "hypr:hyprland.lua", "omarchy:extensions", "omarchy:branding"):
            self.assertNotIn(same, self.items)
        self.assertGreater(self.inv["identical"], 0)

    def test_input_devices_only_on_the_same_model(self):
        trackpad = self.items["state:local-touchpads"]
        self.assertEqual(trackpad["label"], "Trackpad settings per device (Trackpad Plus)")
        self.assertEqual(trackpad["files"], 1)     # without the lock file
        self.assertIn("machine-local", trackpad["tags"])
        toggles = self.items["state:toggles"]
        self.assertIn("partly-machine-local", toggles["tags"])
        self.assertEqual(toggles["warnings"], ["Only on the same model: internal-monitor-disable.lua, "
                                               "touchscreen-disabled-name, zz-local-touchpads.lua"])

    def test_hooks_without_samples(self):
        self.assertEqual(self.items["omarchy:hooks"]["files"], 1)

    def test_plugin_states(self):
        tags = {k: v["tags"] for k, v in self.items.items() if k.startswith("plugin:")}
        self.assertIn("upstream", tags["plugin:io.github.arikisonfire.keyboard-backlight"])
        self.assertIn("local-commits", tags["plugin:io.github.arikisonfire.bar-folder"])
        self.assertIn("no-remote", tags["plugin:me.tray"])
        self.assertIn("no-git", tags["plugin:omaplug"])
        rsync = self.items["plugin:io.github.arikisonfire.rsync"]
        self.assertEqual(rsync["secrets"], [])

    def test_leftovers(self):
        self.assertIn("cleanup:dead-binding-mirador", self.items)
        self.assertIn("cleanup:lock-explorer", self.items)
        self.assertNotIn("omarchy:lock-designs", self.items)

    def test_packages(self):
        for name in ("pkg:ripgrep-all", "pkg:cowsay", "aur:mullvad-vpn-bin", "aur:fancy-aur"):
            self.assertIn(name, self.items)
        for base in ("pkg:hyprland", "pkg:quickshell-git", "pkg:foot"):
            self.assertNotIn(base, self.items)
        removed = self.items["pkgremove:obsidian"]
        self.assertFalse(removed["default"])
        self.assertEqual(self.items["pkg:cowsay"]["detail"], "the cowsay package")

    def test_kernel_and_boot_only_as_a_to_do(self):
        boot = self.items["boot"]
        self.assertEqual(boot["data"], {"packages": ["linux-asahi", "linux-asahi-headers"], "replaced": ["linux-aurora"]})
        self.assertIn("instead of Omarchy's linux-aurora", boot["detail"])
        for gone in ("pkg:linux-asahi", "pkg:linux-asahi-headers", "pkgremove:linux-aurora"):
            self.assertNotIn(gone, self.items)

    def test_omarchys_own_packages_and_services_stay_behind(self):
        own = self.items["omarchy-packages"]
        self.assertFalse(own["selectable"])
        self.assertEqual(own["data"]["packages"], ["omarchy-keyring", "omarchy-settings-dev"])
        for gone in ("pkg:omarchy-settings-dev", "aur:omarchy-keyring", "userunit:omarchy-sleep-lock.service",
                     "userunit:bt-agent.service", "sysunit:omarchy-boot.service"):
            self.assertNotIn(gone, self.items)
        self.assertIn("platform", self.items["pkg:speakersafetyd"]["tags"])
        self.assertIn("sysunit:speakersafetyd.service", self.items)

    def test_desktop(self):
        self.assertIn("desktop:My App.desktop", self.items)
        self.assertNotIn("desktop:HEY.desktop", self.items)
        self.assertIn("desktop-remove:Basecamp.desktop", self.items)
        self.assertFalse(self.items[f"desktop:chrome-{PWA}-Default.desktop"]["selectable"])
        self.assertEqual(self.items["desktop:Disks.desktop"]["section"], "Terminal apps (TUI)")
        self.assertIn("bin:myscript", self.items)
        self.assertEqual(self.items["handapp:~/.local/bin/tool"]["tags"], ["to-do"])
        self.assertEqual(self.items["desktopcfg:icons"]["files"], 1)   # the icon cache stays behind

    def test_apps_installed_by_hand(self):
        slacky = self.items["handapp:~/.local/opt/slacky"]
        self.assertEqual(slacky["label"], "Slacky")
        d = slacky["data"]
        self.assertEqual((d["kind"], d["arch"], d["recipe"]["id"]), ("appimage", "aarch64", "slacky"))
        self.assertEqual([x["file"] for x in d["launchers"]], ["slacky.desktop"])
        self.assertEqual(d["links"], [{"path": "~/.local/bin/slacky", "target": "~/.local/opt/slacky/Slacky.AppImage"}])
        self.assertEqual([x["path"] for x in d["icons"]], ["~/.local/opt/slacky/slacky.png"])
        self.assertIn("x86: official Slack app from the AUR", slacky["detail"])
        self.assertTrue(slacky["default"])
        self.assertEqual(self.items["handapp:~/.local/opt/joplin"]["data"]["recipe"]["id"], "joplin")
        sparrow = self.items["handapp:/opt/Sparrow"]["data"]
        self.assertEqual((sparrow["kind"], sparrow["main"]), ("folder", "/opt/Sparrow/bin/Sparrow"))
        self.assertEqual(sparrow["links"], [{"path": "/usr/local/bin/sparrow", "target": "/opt/Sparrow/bin/Sparrow"}])
        self.assertEqual(self.items["handapp:~/.local/opt/mystery"]["tags"], ["to-do"])
        self.assertEqual(slacky["tags"], ["reinstall"])
        # their launchers and links are no longer listed on their own
        for gone in ("desktop:slacky.desktop", "bin:slacky", "desktop:joplin.desktop", "bin:joplin-desktop",
                     "desktop:sparrow.desktop", "bin:mystery"):
            self.assertNotIn(gone, self.items)
        # a program that mise installs again stays an ordinary launcher
        self.assertEqual(self.items["desktop:claude-code-url-handler.desktop"]["section"], "Hidden launcher entries")
        self.assertFalse(any("mise" in k for k in self.items if k.startswith("handapp:")))

    def test_services(self):
        self.assertIn("unit:my.service", self.items)
        self.assertIn("sysunit:mullvad-daemon.service", self.items)
        self.assertNotIn("sysunit:sshd.service", self.items)
        self.assertNotIn("userunit:pipewire.service", self.items)

    def test_a_service_that_fails_here_starts_unticked(self):
        self.assertTrue(self.items["sysunit:nmb.service"]["default"])
        smb = self.items["sysunit:smb.service"]
        self.assertFalse(smb["default"])
        self.assertIn("Failed on this machine", smb["warnings"][0])

    def test_packages_name_what_they_provide(self):
        self.assertEqual(self.items["aur:librewolf-bin"]["data"]["provides"], ["librewolf"])
        self.assertNotIn("provides", self.items["pkg:cowsay"]["data"])

    def test_settings_of_your_packages(self):
        smb = self.items["etc:/etc/samba/smb.conf"]
        self.assertEqual((smb["tab"], smb["section"], smb["default"]), ("system", "Settings of your packages", True))
        self.assertEqual(smb["detail"], "Added for samba: no package owns it")
        self.assertEqual(self.items["etc:/etc/conf.d/samba"]["detail"], "Changed by you from the version of samba")
        for gone in ("/etc/samba/lmhosts", "/etc/samba/gencache.tdb", "/etc/samba/private/secrets.tdb"):
            self.assertNotIn(f"etc:{gone}", self.items)
        self.assertIn("never:/etc/samba/private", self.items)

    def test_programs_in_usr_local_bin(self):
        ytdlp = self.items["handapp:/usr/local/bin/yt-dlp"]
        self.assertEqual((ytdlp["data"]["kind"], ytdlp["data"]["recipe"]["id"], ytdlp["tags"]),
                         ("program", "yt-dlp", ["reinstall"]))
        cliamp = self.items["handapp:/usr/local/bin/cliamp"]
        self.assertEqual(cliamp["tags"], ["to-do"])
        self.assertEqual(cliamp["warnings"], ["Takes the place of /usr/bin/cliamp from the package cliamp"])
        helper = self.items["usrbin:myhelper"]
        self.assertEqual((helper["section"], helper["default"]), ("Your scripts (/usr/local/bin)", True))
        for gone in ("usrbin:yt-dlp", "usrbin:cliamp", "usrbin:sparrow"):
            self.assertNotIn(gone, self.items)

    def test_project_that_names_the_home_folder(self):
        acme = self.items["project:Work/clients/acme"]
        self.assertIn(f"3 files name {self.w.src_home}: copied unchanged, a machine with another user name lists "
                      "them as a to-do", acme["warnings"])
        self.assertFalse(any("lists them as a to-do" in w for w in self.items["project:Work/proj"]["warnings"]))

    def test_system(self):
        self.assertTrue(self.items["etc:/etc/modprobe.d/hid_apple.conf"]["default"])
        self.assertFalse(self.items["etc:/etc/modprobe.d/omarchy-installed.conf"]["default"])
        self.assertIn("kernel:appledrm.show_notch=1", self.items)

    def test_never_and_extra(self):
        self.assertIn("never:.ssh", self.items)
        for never in (".sparrow", ".config/slacky", ".config/google-chrome-beta"):
            self.assertIn(f"never:{never}", self.items)
            self.assertNotIn(f"extra:{never}", self.items)
        self.assertEqual(self.items["app:codex"]["files"], 2)   # auth.json stays behind
        self.assertNotIn("extra:.codex", self.items)
        self.assertNotIn("extra:.config/emptyapp", self.items)
        big = self.items["extra:.config/bigapp"]
        self.assertFalse(big["selectable"])
        self.assertIn("too large", big["detail"])
        self.assertIn("never:.local/state/omarchy/clipboard-history.json", self.items)
        extra = self.items["extra:.config/someapp"]
        self.assertFalse(extra["default"])
        self.assertEqual(extra["files"], 1)   # the FIFO and the mounted folder are skipped
        self.assertNotIn("extra:.config/thunderbird", self.items)
        self.assertIn("never:.config/thunderbird", self.items)
        self.assertNotIn("extra:.ssh", self.items)

    def test_wrapper_for_a_folder_that_stays_behind(self):
        for name, folder in (("hermes", ".hermes"), ("mytool", ".mytool")):      # one never travels, one is not captured
            it = self.items[f"bin:{name}"]
            self.assertFalse(it["default"], name)
            self.assertIn(f"Uses ~/{folder}, which does not travel by default", it["warnings"])
        for name in ("myscript", "myhost"):         # ~/.ssh never travels either, but every machine has its own
            self.assertEqual((self.items[f"bin:{name}"]["default"], self.items[f"bin:{name}"]["warnings"]), (True, []), name)

    def test_plugin_without_commits(self):
        fresh = self.items["plugin:me.fresh"]
        self.assertEqual(fresh["data"]["branch"], "main")
        self.assertIn("No commits yet", fresh["detail"])
        self.assertIn("no-remote", fresh["tags"])

    def test_terminal_list(self):
        self.assertIn("desktopcfg:terminal", self.items)

    def test_projects(self):
        proj = self.items["project:Work/proj"]
        self.assertEqual(proj["tab"], "projects")
        self.assertEqual(proj["section"], "~/Work")
        self.assertIn("no-remote", proj["tags"])
        self.assertIn("uncommitted", proj["tags"])
        self.assertTrue(proj["default"])
        warnings = "\n".join(proj["warnings"])
        for left in ("node_modules", "build", "tool", ".env", "deploy/key.txt"):
            self.assertIn(left, warnings)
        self.assertNotIn(".data", warnings)
        # main.py, .gitignore, fixture.txt, draft.md, .data/recipes.db, .mirror/chat.jsonl (the scan leaves
        # out deploy/key.txt and .mirror/huge.jsonl)
        self.assertEqual(proj["files"], 6)
        self.assertEqual(proj["secrets"], [])
        self.assertIn("GitHub token, password in a URL replaced with <hidden> in 1 file git does not track: "
                      ".mirror/chat.jsonl", proj["warnings"])
        self.assertIn("Travels because git has it, look before you pass the file on: fixture.txt:1 (GitHub token)",
                      proj["warnings"])
        self.assertIn("Left out: Work/proj/.mirror/huge.jsonl (too large to check)", proj["warnings"])
        nested = self.items["project:Work/proj/nested"]
        self.assertEqual(nested["label"], "proj/nested")
        notes = self.items["project:Work/notes"]
        self.assertIn("no-git", notes["tags"])
        self.assertEqual(notes["files"], 2)
        self.assertIn("GitHub token replaced with <hidden> in 1 file: session.jsonl", notes["warnings"])
        self.assertEqual(self.items["projectfiles:Work"]["files"], 2)
        self.assertIn("project:Work/clients/acme", self.items)
        self.assertNotIn("project:Work/tries", self.items)
        self.assertIn("~/Work/clients: only the git repositories in it travel", self.inv["notes"])

    def test_detached_and_large_projects(self):
        self.assertIn("detached at", self.items["project:Work/old"]["detail"])
        huge = self.items["project:Work/huge"]
        self.assertFalse(huge["default"])
        self.assertIn("Large", "\n".join(huge["warnings"]))
        # of the repositories in it, one only repeats a release of its remote, the other exists only here
        fetched = self.items["project:Work/huge/fetched/plugin"]
        self.assertEqual((fetched["default"], fetched["tags"]), (False, ["upstream"]), fetched["detail"])
        self.assertTrue(self.items["project:Work/huge/own"]["default"])

    def test_app_folder_is_not_listed_twice(self):
        self.assertIn("handapp:~/.cua-driver", self.items)
        self.assertNotIn("extra:.cua-driver", self.items)

    def test_agent_conversations(self):
        history = self.items["app:claude-history"]
        self.assertTrue(history["default"])
        self.assertEqual(history["secrets"], [])
        key = claude_key(self.w.src_home)
        self.assertIn(f".claude/projects/{key}/leak.jsonl: GitHub token, password in a URL replaced with <hidden>",
                      history["warnings"])
        self.assertIn(f"Left out: .claude/projects/{key}/key.jsonl (holds a private key)", history["warnings"])
        self.assertEqual(history["files"], 3)   # a1, leak and the plan; memory is an item of its own
        self.assertEqual(self.items["app:codex"]["files"], 2)

    def test_claude_settings_without_synced_skills(self):
        item = self.items["app:claude-config"]
        self.assertEqual(item["secrets"], [])
        self.assertEqual(item["files"], 2)
        self.assertEqual(self.items["app:claude-memory"]["secrets"], [])

    def test_rsync_state_is_redacted(self):
        self.assertIn("redacted", self.items["pluginstate:io.github.arikisonfire.rsync"]["tags"])

    def test_secret_blocks_export_until_unticked(self):
        w = self.w
        cfg = write(w.src_home / ".config/git/config", f'[url "{FAKE_URL_SECRET}"]\n\tinsteadOf = gh:\n')
        try:
            r = w.engine(w.src_env(), "export", "--out", str(w.tmp / "blocked"))
            self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
            self.assertIn("password in a URL", r.stderr)
            sel = w.src_home / ".config/omarchy-move/selection.json"
            r = w.engine(w.src_env(), "save-selection", input=json.dumps({"off": ["app:git"]}))
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertEqual(json.loads(sel.read_text())["off"], ["app:git"])
            r = w.engine(w.src_env(), "export", "--out", str(w.tmp / "blocked"), "--dry-run")
            self.assertEqual(r.returncode, 0, r.stderr)
        finally:
            cfg.unlink()
            (w.src_home / ".config/omarchy-move/selection.json").unlink(missing_ok=True)

    def test_encrypted_export(self):
        if shutil.which("gpg") is None:
            self.skipTest("gpg missing")
        w = self.w
        run_file = w.export(request={"password": "test-pass"}, out="enc")
        self.assertIn('encrypted="1"', run_file.read_bytes()[:3000].decode(errors="replace"))
        script = (f'off=$(awk \'/^__OMARCHY_MOVE_PAYLOAD__$/ {{print NR+1; exit}}\' "{run_file}"); '
                  f'tail -n +"$off" "{run_file}" | gpg --batch --quiet --pinentry-mode loopback '
                  f'--passphrase test-pass -d | tar --zstd -t')
        (w.tmp / "gnupg").mkdir(mode=0o700, exist_ok=True)
        r = subprocess.run(["bash", "-c", script], capture_output=True, text=True,
                           env=dict(os.environ, GNUPGHOME=str(w.tmp / "gnupg")))
        self.assertIn("./manifest.json", r.stdout, r.stderr)


# ---------------------------------------------------------------------------
# Round trips
# ---------------------------------------------------------------------------

class TestRestore(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._tmp = tempfile.TemporaryDirectory()
        cls.w = World(Path(cls._tmp.name))
        cls.run_file = cls.w.export()

    @classmethod
    def tearDownClass(cls):
        cls._tmp.cleanup()

    def test_list_shows_the_report(self):
        r = subprocess.run(["bash", str(self.run_file), "--list"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("Move transfer file, created ", r.stdout)
        self.assertIn("Bar Folder", r.stdout)

    def test_test_on_this_machine(self):
        """A dry run on the source machine finds every app in its place."""
        r = self.w.restore(self.run_file, self.w.src_env(), "--dry-run")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("Joplin: already in ~/.local/opt/joplin/Joplin.AppImage", r.stdout)
        self.assertIn("Sparrow: already in /opt/Sparrow", r.stdout)
        self.assertNotIn("Flathub", r.stdout)
        self.assertNotIn("github.com", r.stdout)
        # the dead binding is named in words and listed in the report
        self.assertIn("Update ~/.config/hypr/bindings.lua  (left out: SUPER + Z opens mirador, which is not installed)",
                      r.stdout)
        self.assertIn("Left out:\n    - ~/.config/hypr/bindings.lua: SUPER + Z opens mirador, which is not installed", r.stdout)
        self.assertIn("Dry run: nothing was changed.", r.stdout)
        self.assertIn("All projects are already in place", r.stdout)
        self.assertNotIn("Changed:", r.stdout)
        # no section stays empty
        sections = re.split(r"\n\n(?=\S)", r.stdout.strip())
        empty = [s for s in sections if "\n" not in s.strip()]
        self.assertEqual(empty, [], r.stdout)

    def test_damaged_file_is_refused(self):
        broken = self.w.tmp / "broken.run"
        data = self.run_file.read_bytes()
        broken.write_bytes(data[:-1000])
        home, root, data_dir = self.w.fresh_target("dave", same_model=False)
        r = self.w.restore(broken, self.w.env(home, root, data_dir, "x86_64"), "--dry-run")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("damaged", r.stderr)

    def test_x86_laptop(self):
        w = self.w
        home, root, data = w.fresh_target("bob", same_model=False)
        env = w.env(home, root, data, "x86_64")
        before_monitors = (home / ".config/hypr/monitors.lua").read_text()
        own_touchpad = write(home / ".local/state/omarchy/toggles/hypr/zz-local-touchpads.lua",
                             'do\nhl.device({ name = "synaptics-tm3381-002", sensitivity = 0.4 })\nend\n', 0o600)

        dry = w.restore(self.run_file, env, "--dry-run")
        self.assertEqual(dry.returncode, 0, dry.stdout + dry.stderr)
        self.assertIn("Different model", dry.stdout)
        self.assertEqual((home / ".config/hypr/bindings.lua").read_text(), "-- default bindings\n")
        # a service whose package stays behind is not offered, as in the real run
        services = dry.stdout.split("\nServices and groups\n", 1)[1].split("\n\n", 1)[0]
        self.assertIn("System services: mullvad-daemon.service", services)
        self.assertNotIn("speakersafetyd", services)
        self.assertIn("service speakersafetyd.service: not on this machine (speakersafetyd is not installed)",
                      dry.stdout)

        r = w.restore(self.run_file, env, YES)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)

        # machine-specific files stay, the rest arrives adapted
        self.assertEqual((home / ".config/hypr/monitors.lua").read_text(), before_monitors)
        toml = (home / ".config/omarchy/shell.toml").read_text()
        self.assertNotIn("size-horizontal", toml)
        self.assertIn("base-size = 12", toml)
        shell = json.loads((home / ".config/omarchy/shell.json").read_text())
        right = shell["bar"]["layout"]["right"]
        self.assertEqual(right[0]["widgets"], ["omaplug"])
        self.assertEqual(len(right), 1)
        bindings = (home / ".config/hypr/bindings.lua").read_text()
        self.assertNotIn("Mirador", bindings)
        self.assertEqual(bindings.count("-- omarchy-move: off"), 2)
        self.assertIn('o.bind("SUPER + RETURN", "Terminal", "foot")', bindings)
        if shutil.which("luac5.4"):
            check = subprocess.run(["luac5.4", "-p", str(home / ".config/hypr/bindings.lua")],
                                   capture_output=True, text=True)
            self.assertEqual(check.returncode, 0, check.stderr)
        self.assertFalse((home / ".local/state/omarchy/toggles/hypr/internal-monitor-disable.lua").exists())
        self.assertTrue((home / ".local/state/omarchy/toggles/hypr/window-no-gaps.lua").exists())
        # settings per input device stay those of this laptop
        self.assertIn("synaptics-tm3381-002", own_touchpad.read_text())
        self.assertFalse((home / ".local/state/omarchy/local-touchpads").exists())
        self.assertFalse((home / ".local/state/omarchy/toggles/hypr/touchscreen-disabled-name").exists())

        # paths of the old home folder point to the new one
        self.assertEqual((home / ".local/bin/myscript").read_text(), f"#!/bin/sh\necho {home}/notes\n")
        self.assertTrue(os.access(home / ".local/bin/myscript", os.X_OK))
        state = (home / ".config/omarchy-rsync/state.json").read_text()
        self.assertNotIn("hunter2", state)
        self.assertIn(f"{home}/Documents", state)

        # never carried
        self.assertFalse((home / ".ssh").exists())
        self.assertFalse((home / ".local/state/omarchy/clipboard-history.json").exists())
        self.assertFalse((home / ".local/state/omarchy/migrations").exists())
        self.assertFalse((home / ".local/bin/tool").exists())
        self.assertFalse((home / ".config/omarchy/lock-designs").exists())
        self.assertFalse((home / ".config/someapp").exists())
        self.assertFalse(list((home / ".config/omarchy").glob("*.bak.*")))

        # plugins keep their git state
        folder = home / ".config/omarchy/plugins/io.github.arikisonfire.bar-folder"
        self.assertEqual(git(folder, "rev-parse", "--abbrev-ref", "HEAD"), "local")
        self.assertIn("fork", git(folder, "remote").split())
        self.assertEqual(git(folder, "log", "-1", "--format=%s"), "local change")
        self.assertFalse((folder / "Panel.qml.bak.1789000000").exists())
        self.assertTrue((home / ".config/omarchy/plugins/me.tray/.git").is_dir())
        self.assertTrue(os.access(home / ".config/omarchy/plugins/io.github.arikisonfire.keyboard-backlight/kbd-backlight.sh", os.X_OK))

        # projects keep their git state and leave rebuildable things behind
        proj = home / "Work/proj"
        self.assertEqual(git(proj, "log", "-1", "--format=%s"), "only here")
        self.assertEqual((proj / "draft.md").read_text(), "not committed yet\n")
        self.assertTrue((proj / ".data/recipes.db").is_file())
        for gone in ("node_modules", "build", "tool", ".env", "deploy/key.txt", "control.fifo",
                     ".git/fsmonitor--daemon.ipc"):
            self.assertFalse(os.path.lexists(proj / gone), gone)
        self.assertEqual(git(proj / "nested", "log", "-1", "--format=%s"), "nested commit")
        # files git does not track arrive with <hidden>; the ones it tracks unchanged, so git sees no change
        mirror = (proj / ".mirror/chat.jsonl").read_text()
        self.assertNotIn(FAKE_TOKEN, mirror)
        self.assertNotIn("S3cretPw", mirror)
        self.assertIn("<hidden> and https://user:<hidden>@github.com/", mirror)
        self.assertFalse((proj / ".mirror/huge.jsonl").exists())
        self.assertIn(FAKE_TOKEN, (proj / "fixture.txt").read_text())
        self.assertEqual(git(proj, "diff", "--name-only"), "")
        self.assertEqual((home / "Work/notes/session.jsonl").read_text(), '{"text": "<hidden>"}\n')
        self.assertEqual((home / "Work/notes/todo.txt").read_text(), "buy milk\n")
        self.assertFalse((home / "Work/notes/node_modules").exists())
        self.assertTrue((home / "Work/CLAUDE.md").is_file())
        self.assertTrue((home / "Work/.claude/settings.json").is_file())
        self.assertTrue((home / "Work/clients/acme/.git").is_dir())
        self.assertFalse((home / "Work/clients/readme.txt").exists())
        # another user name: Claude's folders are named after the new home folder
        conv = home / ".claude/projects" / claude_key(home)
        self.assertTrue((conv / "a1.jsonl").is_file())
        self.assertTrue((conv / "memory/notes.md").is_file())
        self.assertFalse((home / ".claude/projects" / claude_key(w.src_home)).exists())
        leak = (conv / "leak.jsonl").read_text()
        self.assertNotIn(FAKE_TOKEN, leak)
        self.assertNotIn("S3cretPw", leak)
        self.assertIn("https://user:<hidden>@github.com/", leak)
        self.assertIn("https://u:password@h", leak)    # a placeholder stays as it is
        self.assertFalse((conv / "key.jsonl").exists())

        # launchers and icons, without the icon cache the new machine builds itself
        self.assertTrue((home / ".local/share/icons/hicolor/256x256/apps/my-app.png").is_file())
        self.assertFalse((home / ".local/share/icons/hicolor/icon-theme.cache").exists())
        self.assertTrue((home / ".local/share/applications/My App.desktop").exists())
        self.assertTrue((home / ".local/share/applications/Disks.desktop").exists())
        self.assertFalse((home / ".local/share/applications/Basecamp.desktop").exists())
        self.assertTrue((home / ".local/share/applications/HEY.desktop").exists())

        # packages: hardware ones left out, unavailable ones reported, failing batch retried one by one
        installed = (data / "installed").read_text().split()
        for name in ("cowsay", "ripgrep-all", "fancy-aur", "mullvad-vpn-bin"):
            self.assertIn(name, installed)
        self.assertNotIn("linux-asahi-headers", installed)
        self.assertNotIn("vanished-pkg", installed)
        self.assertIn("vanished-pkg", r.stdout)
        adds = w.shim_calls("omarchy-pkg-add")
        self.assertTrue(any(len(c.split()) > 2 for c in adds))
        self.assertTrue(any(c == "omarchy-pkg-add cowsay" for c in adds))

        # apps installed by hand: the x86 build goes to the old place with its launcher and link,
        # Slacky (ARM only) is replaced by Slack, unknown programs become a to-do
        joplin = home / ".local/opt/joplin/Joplin.AppImage"
        self.assertEqual(joplin.read_bytes(), elf("x86_64", appimage=True))
        self.assertTrue(os.access(joplin, os.X_OK))
        self.assertEqual(os.readlink(home / ".local/bin/joplin-desktop"), str(joplin))
        self.assertIn(f"Exec={home}/.local/bin/joplin-desktop", (home / ".local/share/applications/joplin.desktop").read_text())
        self.assertTrue((home / ".local/opt/cryptomator/Cryptomator.AppImage").is_file())
        self.assertIn("slack-desktop", installed)
        self.assertFalse((home / ".local/share/applications/slacky.desktop").exists())
        self.assertFalse((home / ".local/bin/slacky").is_symlink())
        self.assertEqual((root / "opt/Sparrow/bin/Sparrow").read_bytes(), elf("x86_64"))
        self.assertEqual(os.readlink(root / "usr/local/bin/sparrow"), str(root / "opt/Sparrow/bin/Sparrow"))
        self.assertTrue((home / ".local/share/applications/sparrow.desktop").exists())
        self.assertFalse((home / ".local/opt/mystery").exists())
        report_text = next((home / ".local/state/omarchy-move").glob("*/report.txt")).read_text()
        self.assertIn("Install mystery yourself", report_text)
        self.assertIn("Install tool yourself. On the old machine it was a program for aarch64", report_text)
        self.assertNotIn("default app again", report_text)

        # appearance, services, system
        self.assertEqual((home / ".local/state/omarchy/current/theme.name").read_text().strip(), "mytheme")
        bg = os.readlink(home / ".local/state/omarchy/current/background")
        self.assertTrue(bg.endswith("1-sky.jpg") and str(home) in bg, bg)
        self.assertTrue(any("CaskaydiaMono" in c for c in w.shim_calls("omarchy-font-set")))
        self.assertIn("my.service", (data / "now_enabled_user").read_text())
        self.assertIn("mullvad-daemon.service", (data / "now_enabled_system").read_text())
        self.assertNotIn("speakersafetyd", (data / "now_enabled_system").read_text())
        self.assertIn("service speakersafetyd.service: not on this machine (speakersafetyd is not installed)", report_text)
        self.assertIn("kernel and boot loader: this machine keeps its own", report_text)
        self.assertIn("~/.local/state/omarchy/toggles/hypr/zz-local-touchpads.lua: kept this machine's own "
                      "(different model)", report_text)
        self.assertNotIn("boots with", report_text)
        self.assertFalse((root / "etc/modprobe.d/hid_apple.conf").exists())
        self.assertNotIn("appledrm", (root / "etc/default/grub").read_text())

        self.assertIn("installed 4 packages: cowsay ripgrep-all samba librewolf", report_text)
        self.assertIn("enabled and started service my.service", report_text)
        self.assertIn("theme mytheme", report_text)

        # a package the AUR no longer has: the one that seems to follow it is only a suggestion
        self.assertIn("librewolf-bin is not available any more; the repositories have librewolf, which seems to follow it",
                      r.stdout)
        self.assertTrue(any("librewolf" in q for q in w.shim_calls("question")), w.shim_calls("question"))
        # a rule that names a package the AUR no longer has is not guessed at: a to-do
        self.assertIn("Install OldTool yourself: the AUR has no oldtool-bin for x86_64.", report_text)
        self.assertNotIn("oldtool", installed)

        # Samba's settings arrive before its service starts, with the new home folder
        self.assertIn(f"path = {home}/Public", (root / "etc/samba/smb.conf").read_text())
        self.assertEqual((root / "etc/conf.d/samba").read_text(), 'NMBDOPTIONS="-d2"\n')
        for gone in ("etc/samba/lmhosts", "etc/samba/gencache.tdb", "etc/samba/private"):
            self.assertFalse((root / gone).exists(), gone)
        log = w.log.read_text().splitlines()
        root_did = [(i, line) for i, line in enumerate(log) if line.startswith("sudo ")]
        conf_at = next(i for i, line in root_did if "/install " in line and "smb.conf" in line)
        start_at = next(i for i, line in root_did if "enable --now" in line and "nmb.service" in line)
        self.assertLess(conf_at, start_at)
        self.assertIn("system service nmb.service: enabled, but it does not start (see journalctl -b -u nmb.service)",
                      report_text)
        self.assertNotIn("smb.service", report_text)     # it failed on the old machine and stayed unticked

        # programs in /usr/local/bin: a download for this processor, a to-do, a script
        self.assertEqual((root / "usr/local/bin/yt-dlp").read_bytes(), elf("x86_64"))
        self.assertIn("installed yt-dlp (yt-dlp_linux) in /usr/local/bin/yt-dlp", report_text)
        self.assertFalse((root / "usr/local/bin/cliamp").exists())
        self.assertIn("Install cliamp yourself. On the old machine it was a program for aarch64 in "
                      "/usr/local/bin/cliamp. It took the place of /usr/bin/cliamp (package cliamp).", report_text)
        self.assertEqual((root / "usr/local/bin/myhelper").read_text(), f"#!/bin/sh\necho {home}/notes\n")
        self.assertTrue(os.access(root / "usr/local/bin/myhelper", os.X_OK))

        # project files that name the old home folder are copied unchanged and listed
        self.assertEqual(os.readlink(home / "Work/clients/acme/foot-config"), str(w.src_home / ".config/foot"))
        self.assertIn(str(w.src_home), (home / "Work/clients/acme/README.md").read_text())
        todo = next(line for line in report_text.splitlines() if "still name the old home folder" in line)
        for ref in ("~/Work/clients/acme/.git/config", "~/Work/clients/acme/README.md", "~/Work/clients/acme/foot-config"):
            self.assertIn(ref, todo)
        self.assertIn(f"3 files in your projects still name the old home folder {w.src_home}", todo)
        self.assertIn(f"grep -rlI --exclude-dir=.git -F {w.src_home} {home}/Work/clients/acme", todo)
        # the dry run before (the projects were not here yet) lists them as well
        self.assertIn(f"3 files in your projects still name the old home folder {w.src_home}", dry.stdout)

        # running it again (it continues where it stopped) keeps the earlier changes in the report
        resumed = w.restore(self.run_file, env, YES)
        self.assertEqual(resumed.returncode, 0, resumed.stdout + resumed.stderr)
        report = next((home / ".local/state/omarchy-move").glob("*/report.txt")).read_text()
        self.assertIn("Run 2 times; the lists cover all runs.", report)
        self.assertIn("project ~/Work/proj", report)

        # a dry run after that still compares, but says which steps a real run skips
        write(home / "Work/proj/later.txt", "written on this machine afterwards\n")
        check = w.restore(self.run_file, env, "--dry-run")
        self.assertEqual(check.returncode, 0, check.stdout + check.stderr)
        self.assertIn("\nRestoring projects  (done in an earlier run: a real run skips it)\n", check.stdout)
        self.assertIn("\nChecking this machine\n", check.stdout)
        self.assertIn("A real run skips the steps marked “done in an earlier run” (--restart repeats them)",
                      check.stdout)
        resumed = w.restore(self.run_file, env, YES)
        self.assertEqual(resumed.returncode, 0, resumed.stdout + resumed.stderr)
        self.assertIn("projects: done in an earlier run", resumed.stdout)
        self.assertTrue((home / "Work/proj/later.txt").is_file())
        (home / "Work/proj/later.txt").unlink()

        # a second run from the start changes nothing
        again = w.restore(self.run_file, env, YES, "--restart")
        self.assertEqual(again.returncode, 0, again.stdout + again.stderr)
        report = (home / ".local/state/omarchy-move").glob("*/report.txt")
        self.assertIn("Changed:\n  - nothing", next(report).read_text())

        # rollback puts the fresh install back
        back = w.restore(self.run_file, env, "--rollback", YES)
        self.assertEqual(back.returncode, 0, back.stdout + back.stderr)
        self.assertEqual((home / ".config/hypr/bindings.lua").read_text(), "-- default bindings\n")
        self.assertTrue((home / ".local/share/applications/Basecamp.desktop").exists())
        self.assertFalse((home / ".config/omarchy/plugins/me.tray").exists())
        self.assertFalse((home / ".local/bin/myscript").exists())
        self.assertFalse((home / ".local/opt/joplin").exists())
        self.assertFalse((home / ".local/bin/joplin-desktop").is_symlink())
        self.assertFalse((home / "Work/proj").exists())

    def test_same_macbook(self):
        w = self.w
        home, root, data = w.fresh_target("carol", same_model=True)
        env = w.env(home, root, data, "aarch64")
        write(home / "Work/proj/old.txt", "carol's own\n")
        r = w.restore(self.run_file, env, YES)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("scale = 1.6", (home / ".config/hypr/monitors.lua").read_text())
        self.assertIn("size-horizontal = 40", (home / ".config/omarchy/shell.toml").read_text())
        bindings = (home / ".config/hypr/bindings.lua").read_text()
        self.assertNotIn("-- omarchy-move: off", bindings)
        self.assertIn("kbd-backlight.sh", bindings)
        shell = json.loads((home / ".config/omarchy/shell.json").read_text())
        self.assertEqual(len(shell["bar"]["layout"]["right"]), 2)
        self.assertTrue((home / ".local/state/omarchy/toggles/hypr/internal-monitor-disable.lua").exists())
        # Trackpad Plus finds its settings and the Lua written from them, private as before
        trackpad = home / ".local/state/omarchy/local-touchpads/settings.json"
        self.assertIn("apple-mtp-multi-touch", trackpad.read_text())
        self.assertEqual(trackpad.stat().st_mode & 0o777, 0o600)
        self.assertFalse((home / ".local/state/omarchy/local-touchpads/settings.lock").exists())
        self.assertIn("apple-mtp-multi-touch",
                      (home / ".local/state/omarchy/toggles/hypr/zz-local-touchpads.lua").read_text())
        self.assertEqual((root / "etc/modprobe.d/hid_apple.conf").read_text(), "options hid_apple fnmode=2\n")
        # how a machine starts is never changed: a kernel parameter is only a to-do
        self.assertEqual((root / "etc/default/grub").read_text(), 'GRUB_CMDLINE_LINUX_DEFAULT="quiet"\n')
        self.assertIn("appledrm.show_notch=1", r.stdout.split("To do by hand:")[-1])
        installed = (data / "installed").read_text().split()
        self.assertNotIn("linux-asahi", installed)
        self.assertIn("linux-aurora", installed)
        self.assertIn("The old machine boots with linux-asahi linux-asahi-headers instead of Omarchy's linux-aurora",
                      r.stdout)
        self.assertIn("Reboot", r.stdout)

        # apps installed by hand on the same processor
        slacky = home / ".local/opt/slacky/Slacky.AppImage"
        self.assertEqual(slacky.read_bytes(), elf("aarch64", appimage=True))
        self.assertEqual(os.readlink(home / ".local/bin/slacky"), str(slacky))
        launcher = (home / ".local/share/applications/slacky.desktop").read_text()
        self.assertIn(f"Exec={home}/.local/opt/slacky/Slacky.AppImage %U", launcher)
        self.assertEqual((home / ".local/opt/slacky/slacky.png").read_bytes(), b"\x89PNG slacky")
        self.assertIn("net.cozic.joplin_desktop", (data / "flatpaks").read_text())
        self.assertFalse((home / ".local/share/applications/joplin.desktop").exists())
        self.assertFalse((home / ".local/opt/cryptomator").exists())   # the download held an x86 program
        self.assertEqual((root / "opt/Sparrow/bin/Sparrow").read_bytes(), elf("aarch64"))
        self.assertIn("Install Cryptomator yourself", r.stdout)
        self.assertIn("Choose Joplin as default app again", r.stdout)
        self.assertEqual((root / "usr/local/bin/yt-dlp").read_bytes(), elf("aarch64"))
        # Samba is not available here, so its settings stay out too
        self.assertFalse((root / "etc/samba/smb.conf").exists())
        self.assertIn("/etc/samba/smb.conf: only with samba, which is not installed here", r.stdout)
        self.assertIn("Not available: librewolf-bin (not in the repositories or the AUR)", r.stdout)

        # the folder that was in the way is put aside, and a rollback brings it back
        self.assertFalse((home / "Work/proj/old.txt").exists())
        self.assertEqual(git(home / "Work/proj", "log", "-1", "--format=%s"), "only here")
        aside = list((home / ".local/state/omarchy-move").glob("*/kept/*/proj/old.txt"))
        self.assertEqual(len(aside), 1)
        back = w.restore(self.run_file, env, "--rollback", YES)
        self.assertEqual(back.returncode, 0, back.stdout + back.stderr)
        self.assertEqual((home / "Work/proj/old.txt").read_text(), "carol's own\n")
        self.assertFalse((home / "Work/proj/.git").exists())
        self.assertFalse((home / "Work/notes").exists())


class TestRestoreDecisions(unittest.TestCase):
    """Choices of the restore that need no fake machine: renamed packages and services. The
    commands it would run are answered by a stand-in for `run`."""

    def restore(self, items=()):
        tmp = Path(self.enterContext(tempfile.TemporaryDirectory()))
        write(tmp / "bundle/manifest.json", json.dumps({
            "tool": move.NAME, "format": move.FORMAT, "id": "t", "items": list(items), "files": [], "plugins": [], "projects": [],
            "source": {"model": "Mac", "arch": "aarch64", "platform": "aarch64/apple", "home": str(tmp / "old")},
            "rules": {"packages": {"boot": ["linux", "linux-*"], "platform": ["linux-*", "asahi-*"]}}}))
        args = SimpleNamespace(dry_run=True, yes=False, only="", skip="")
        env = move.Env(home=tmp / "home", omarchy=tmp / "omarchy", root=tmp / "root", user="t")
        r = move.Restore(env, tmp / "bundle", args, move.Out())
        r.hw.update(arch="x86_64", platform="x86_64/pc")
        r.same_platform = False
        return r

    def test_renamed_packages(self):
        repo = {"librewolf", "linux-zen"}
        aur = {"foo-bin": {"arch": ["x86_64"], "about": ""}, "arm-bin": {"arch": ["aarch64"], "about": ""}}

        def run(argv, **_kw):
            names = [n for n in argv[3:] if n in repo] if argv[1] == "-Si" else []
            return subprocess.CompletedProcess(argv, 0 if names else 1, "".join(f"Name : {n}\n" for n in names), "")

        r = self.restore([{"id": "aur:librewolf-bin", "kind": "aur", "label": "librewolf-bin",
                           "data": {"name": "librewolf-bin", "provides": ["librewolf"]}}])
        r.aur_lookup = lambda names: {n: aur[n] for n in names if n in aur}
        with mock.patch.object(move, "run", run):
            found = r.find_renamed(["librewolf-bin", "tool-git", "foo", "arm", "gone-bin", "linux-zen-bin"],
                                   installed={"tool"})
        self.assertEqual(found, {
            "librewolf-bin": ("librewolf", "repo"),    # the name it provided
            "tool-git": ("tool", "installed"),         # without -git, and already here
            "foo": ("foo-bin", "aur"),                 # with -bin, from the AUR
        })                                             # arm-bin is not built for x86, linux-* never changes

    def test_services_that_do_not_start(self):
        enabled, failed, refuse, stuck = {"ok.service", "failed.service"}, {"failed.service"}, {"broken.service"}, \
            {"failed.service", "broken.service"}

        def run(argv, **_kw):
            unit = argv[-1]
            if "is-enabled" in argv:
                return subprocess.CompletedProcess(argv, 0 if unit in enabled else 1,
                                                   "enabled\n" if unit in enabled else "disabled\n", "")
            if "is-failed" in argv:
                return subprocess.CompletedProcess(argv, 0 if unit in failed else 1, "", "")
            if "enable" in argv:
                if unit not in refuse:
                    enabled.add(unit)
                return subprocess.CompletedProcess(argv, 1 if unit in stuck else 0, "", "")
            return subprocess.CompletedProcess(argv, 0, "", "")

        r = self.restore()
        r.sudo = lambda argv: run(argv).returncode == 0
        with mock.patch.object(move, "run", run):
            needs = {u: r.unit_needs_start(u, user=False)
                     for u in ("ok.service", "failed.service", "new.service", "broken.service")}
            for unit in ("failed.service", "new.service", "broken.service"):
                r.start_unit(unit, user=False)
        self.assertEqual(needs, {"ok.service": False, "failed.service": True, "new.service": True, "broken.service": True})
        self.assertEqual(r.changed, ["enabled and started system service new.service"])
        self.assertEqual(r.skipped, [
            "system service failed.service: enabled, but it does not start (see journalctl -b -u failed.service)",
            "system service broken.service: could not be enabled"])

    def test_provided_names_and_pacman_database(self):
        self.assertEqual(move.provided_names("librewolf=153.0.3 libmozwolf.so=1-64 sh java-runtime>=17"),
                         ["librewolf", "sh", "java-runtime"])
        self.assertEqual(move.provided_names("None"), [])
        files, backup = move.pacman_db_files("%FILES%\netc/\netc/samba/\netc/samba/lmhosts\n\n"
                                                "%BACKUP%\netc/samba/lmhosts\tabc123\n\n%VALIDATION%\nsha256\n")
        self.assertEqual(files, {"/etc", "/etc/samba", "/etc/samba/lmhosts"})
        self.assertEqual(backup, {"/etc/samba/lmhosts": "abc123"})


class TestScripts(unittest.TestCase):
    def test_shellcheck(self):
        if shutil.which("shellcheck") is None:
            self.skipTest("shellcheck missing")
        for f in (ENGINE.parent / "stub.sh", HERE.parent / "bin/omarchy-move"):
            r = subprocess.run(["shellcheck", "-s", "bash", str(f)], capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stdout)


if __name__ == "__main__":
    unittest.main()
