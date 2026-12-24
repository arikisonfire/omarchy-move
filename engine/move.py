#!/usr/bin/env python3
"""Move engine.

Lists what makes an Omarchy machine yours, packs the parts you pick into one
self-extracting file, and replays that file on a fresh install. Standard
library only: the same file runs on the new machine before anything else is
installed.

Commands:
  inventory [--json]                  what this machine has, grouped by tab
  export [--out DIR] [--encrypt]      build the transfer file from the selection
  save-selection                      store a selection read as JSON from stdin
  run --bundle DIR [options]          restore (used by the transfer file)

Network: listing and packing never use it. A restore asks aur.archlinux.org
whether a package is there, and GitHub for the newest release of an app you
installed yourself; pacman, yay, flatpak, mise and VS Code install the rest.
"""

from __future__ import annotations

import argparse
import contextlib
import difflib
import errno
import fcntl
import fnmatch
import functools
import getpass
import grp
import hashlib
import http.client
import io
import json
import os
import platform
import pwd
import re
import secrets as pyrandom
import shlex
import shutil
import signal
import socket
import stat
import subprocess
import sys
import tarfile
import tempfile
import time
import tomllib
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath

VERSION = "0.2.1"
FORMAT = 2
NAME = "omarchy-move"               # its command, its folders and its files
ENGINE_DIR = Path(__file__).resolve().parent
MARKER = "__OMARCHY_MOVE_PAYLOAD__"
MB = 1024 * 1024
TEXT_LIMIT = 2 * MB                 # larger files are never rewritten
DEFAULT_COMPARE_LIMIT = 256 * 1024  # larger files are never compared to Omarchy's
EXTRA_LIMIT = 100 * MB              # "Not captured" folders above this are only listed
SCAN_LIMIT = 64 * MB                # larger files are not looked through for secrets, and say so
AGENT_LIMIT = 500 * MB              # agent histories above this start unticked
DOWNLOAD_LIMIT = 1024 * MB          # an app from GitHub
UNPACKED_LIMIT = 4096 * MB          # what its archive may unpack to
PACKAGE_CONFIG_FILES = 200          # files looked at in the /etc folders of one package
RECORD_SUFFIXES = (".jsonl", ".log")  # records of what happened: agent conversations, logs
TABS = [
    ("overview", "Overview"),
    ("omarchy", "Omarchy"),
    ("hyprland", "Hyprland"),
    ("plugins", "Plugins"),
    ("projects", "Projects"),
    ("apps", "Apps"),
    ("settings", "Settings"),
    ("system", "System"),
    ("excluded", "Excluded"),
]

# System programs by their full path: a program of the same name in another
# folder of PATH is never the one that gets sudo, or that packs your files.
SUDO, GIT, TAR, GPG = "/usr/bin/sudo", "/usr/bin/git", "/usr/bin/tar", "/usr/bin/gpg"
PACMAN, PACMAN_CONF, YAY = "/usr/bin/pacman", "/usr/bin/pacman-conf", "/usr/bin/yay"
FLATPAK, SYSTEMCTL = "/usr/bin/flatpak", "/usr/bin/systemctl"

PACKAGE_NAME = re.compile(r"[A-Za-z0-9@_+][A-Za-z0-9@._+-]*")
CONFLICT = re.compile(PACKAGE_NAME.pattern + r"(?:[<>=]{1,2}[A-Za-z0-9.:_+~-]+)?")     # foo or foo<2
FLATPAK_NAME = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]*")
UNIT_NAME = re.compile(r"[A-Za-z0-9_:.\\@][A-Za-z0-9_:.\\@-]*\.(?:service|timer|path|socket|target|mount)")
EXTENSION_NAME = re.compile(r"[A-Za-z0-9][\w-]*\.[A-Za-z0-9][\w.-]*")
LAUNCHER_NAME = re.compile(r"[^/\0]+\.desktop")
# An app installed from a browser: Chromium gives each one an id of 32 letters.
# Launchers of terminal apps have an --app-id= as well, for the window.
BROWSER_APP = re.compile(r"(?:--app-id=|(?:^|\.)[a-z]+-)[a-p]{32}(?![a-z0-9])")
# Where an app somebody installed by hand can be, and where a link to it
APP_PLACES = ("~/", "/opt/", "/usr/local/")
LINK_PLACES = (*APP_PLACES, "/usr/bin/")
ROOT_PLACES = ("/etc/", "/opt/", "/usr/local/", "/usr/bin/")     # all that root ever writes to
NO_SPACE = {errno.ENOSPC, errno.EDQUOT, errno.EFBIG, errno.EROFS}
ROOT_GROUPS = {"root", "wheel", "sudo", "disk", "docker", "libvirt", "incus-admin", "lxd"}     # their members can become root
# Tags of a folder with work in it that this machine may have the only copy of
ONLY_HERE = {"no-remote", "local-commits", "uncommitted", "stash", "no-git"}
# What Omarchy makes on every machine by itself: the theme in use, and the icons drawn in its colors.
CURRENT = ".local/state/omarchy/current"
DRAWN_ICONS = (f"{CURRENT}/icons", ".local/state/omarchy/agent-local/icons")


class Problem(Exception):
    """Something the person can act on: shown as one line, without a traceback."""


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------

# Characters that move the cursor, change colours or turn text around in a terminal, and the
# stand-ins for bytes that are not UTF-8.
CONTROL = re.compile("[\x00-\x1f\x7f-\x9f\u061c\u200e\u200f\u2028-\u202e\u2066-\u2069\ud800-\udfff]")


def clean(text) -> str:
    """A name or a line from a file, for a terminal, the panel and the report: one line and no
    control characters, so a file name cannot fake output."""
    return CONTROL.sub(lambda m: " " if m.group() in "\t\r\n" else "\ufffd", str(text))


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def read_text(path: Path, default: str = "") -> str:
    data = read_bytes(path)
    return default if data is None else data.decode("utf-8", errors="replace")


def read_bytes(path: Path) -> bytes | None:
    """What is in a regular file, or in the one a link leads to. Reading a FIFO would wait forever."""
    try:
        return path.read_bytes() if path.is_file() else None
    except OSError:
        return None


def load_json(path: Path) -> dict:
    """A JSON object from a file, or an empty one when it is missing or damaged."""
    try:
        data = json.loads(read_bytes(path) or b"")
    except (ValueError, RecursionError):
        return {}
    return data if isinstance(data, dict) else {}


def is_text(data: bytes) -> bool:
    return b"\0" not in data[:8192]


def human(n: int) -> str:
    size = float(n)
    for unit in ("B", "KB", "MB", "GB"):
        if size < 1024 or unit == "GB":
            return f"{size:.0f} {unit}" if unit == "B" else f"{size:.1f} {unit}"
        size /= 1024
    return f"{n} B"


def count(n: int, word: str) -> str:
    return f"{n} {word}{'' if n == 1 else 's'}"


def some(names, limit: int = 5) -> str:
    """The first names of a list, and how many more there are."""
    names = list(names)
    return ", ".join(names[:limit]) + (f" and {len(names) - limit} more" if len(names) > limit else "")


def tree_size(path: Path, cap: int = 50000, mounts: set | None = None) -> tuple[int, bool]:
    """Bytes under path, and whether the walk stopped early at `cap` files."""
    total, seen = 0, 0
    if path.is_symlink() or path.is_file():
        try:
            return path.lstat().st_size, False
        except OSError:
            return 0, False
    for root, dirs, files in os.walk(path):
        if mounts:
            dirs[:] = [d for d in dirs if os.path.join(root, d) not in mounts]
        for name in files:
            seen += 1
            if seen > cap:
                return total, True
            try:
                total += os.lstat(os.path.join(root, name)).st_size
            except OSError:
                pass
    return total, False


def have(tool: str) -> bool:
    return os.access(tool, os.X_OK) if "/" in tool else shutil.which(tool) is not None


def run(argv: list[str], *, input: str | bytes | None = None, capture: bool = True, env: dict | None = None,
        timeout: float | None = 120.0) -> subprocess.CompletedProcess:
    """Run a command without a shell. A missing program is exit code 127.

    Captured commands get a time limit, so that a program that never answers cannot stall the
    list; work that takes as long as it takes passes timeout=None. Commands that talk to the
    person (capture=False) have none.
    """
    if isinstance(input, bytes):
        text = {}
    else:       # a name that is not UTF-8 survives the way in and out
        text = {"encoding": "utf-8", "errors": "surrogateescape"}
    try:
        return subprocess.run(argv, input=input, capture_output=capture, env=env,
                              timeout=timeout if capture else None, **text)
    except FileNotFoundError:
        return subprocess.CompletedProcess(argv, 127, "", f"{argv[0]}: not found")
    except PermissionError:
        return subprocess.CompletedProcess(argv, 126, "", f"{argv[0]}: cannot be started")
    except subprocess.TimeoutExpired:
        return subprocess.CompletedProcess(argv, 124, "", f"{argv[0]}: timed out")


def vs_code() -> str | None:
    """VS Code or one of its other builds, whichever is installed."""
    return next(filter(None, map(shutil.which, ("code", "code-oss", "codium"))), None)


def is_regular_or_link(path: Path) -> bool:
    """A regular file or a symlink: never a FIFO (reading would block), socket or device."""
    try:
        mode = os.lstat(path).st_mode
    except OSError:
        return False
    return stat.S_ISREG(mode) or stat.S_ISLNK(mode)


def lines(text: str) -> list[str]:
    return [line.strip() for line in text.splitlines() if line.strip()]


def matches(name: str, patterns) -> bool:
    return any(fnmatch.fnmatchcase(name, p) for p in patterns)


def under(path: str, folders) -> bool:
    """The path is one of the folders or inside one of them."""
    return any(path == f or path.startswith(f.rstrip("/") + "/") for f in folders)


def in_places(path, places: tuple) -> bool:
    """A path below one of these folders, written without detours."""
    return isinstance(path, str) and path.startswith(places) and os.path.normpath(path) == path and "\0" not in path


def excluded_path(rel: str, patterns) -> bool:
    """A rule's `exclude`: a pattern with a slash is a path from the home folder (with all below
    it), one without a slash a file or folder name at any depth, as in .gitignore."""
    parts = rel.split("/")
    for p in patterns:
        if "/" in p.strip("/"):
            if fnmatch.fnmatchcase(rel, p) or rel.startswith(p.rstrip("/") + "/"):
                return True
        elif any(fnmatch.fnmatchcase(part, p.strip("/")) for part in parts):
            return True
    return False


# ---------------------------------------------------------------------------
# Files and folders of our own
# ---------------------------------------------------------------------------

def private_folder(path: Path) -> Path:
    """A folder only this account can open: it holds copies of settings and conversations."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with contextlib.suppress(FileExistsError):
        os.mkdir(path, 0o700)
    info = os.lstat(path)
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid():
        raise Problem(f"{path} is not a folder of this account: move it out of the way first")
    if info.st_mode & 0o077:
        os.chmod(path, 0o700)
    return path


def atomic_write(path: Path, data: bytes, mode: int = 0o600) -> None:
    """Writes a file next to its place and moves it in: there is never half a file, and nobody
    else can read it before it has its mode."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=f".{path.name[:100]}.", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            os.fchmod(f.fileno(), mode & 0o777)
        os.replace(tmp, path)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp)
        raise


def write_new(path: Path, data: bytes) -> None:
    """Writes a file that is not there yet; what is there, also at the end of a link, is never changed."""
    with open(path, "xb") as f:
        f.write(data)


def remove_tree(path: Path) -> None:
    """Deletes a folder of our own, also when it holds copies of folders without write access."""
    def retry(func, name, _error):
        for p in (os.path.dirname(name), name):
            with contextlib.suppress(OSError):
                if under(str(p), (str(path),)) and not os.path.islink(p):
                    os.chmod(p, 0o700)
        with contextlib.suppress(OSError):
            func(name) if func in (os.unlink, os.rmdir) else shutil.rmtree(name)
    shutil.rmtree(path, onexc=retry)


@contextlib.contextmanager
def folder_beside(path: Path):
    """A private folder next to a place, for what is not complete yet or about to go."""
    tmp = Path(tempfile.mkdtemp(prefix=f".{NAME}-", dir=path.parent))
    try:
        yield tmp
    finally:
        remove_tree(tmp)


class Outside(OSError):
    """A place that lies somewhere else than it should."""

    def __str__(self) -> str:
        return f"{self.filename}: {self.strerror}"


@contextlib.contextmanager
def way_to(path: Path, base: Path, name: str = "", links: bool = False):
    """The way to a place below the folder `base`, for a change to it, and where the place really is,
    as a path from `base`. The folder it is in is opened and looked at, and the change goes through
    the open folder: it happens in the one that was looked at, whatever has its name by then.

    There must be no link on the way. With `links` there may be some, as long as they stay in `base`
    (called `name`)."""
    fd = os.open(path.parent, os.O_PATH | os.O_DIRECTORY | os.O_CLOEXEC)
    held = f"/proc/self/fd/{fd}"
    try:
        real, top = Path(os.readlink(held)), Path(os.path.realpath(base))
        if links and not real.is_relative_to(top):
            raise Outside(errno.EPERM, f"in {real}, outside {name}", str(path))
        if not links and real != top / path.parent.relative_to(base):
            raise Outside(errno.EPERM, f"in {real} now", str(path))
        yield Path(held, path.name), (real.relative_to(top) / path.name).as_posix()
    except OSError as e:
        for which in ("filename", "filename2"):     # say it with the name people know
            said = str(getattr(e, which) or "")
            if said.startswith(held + "/"):
                setattr(e, which, str(path.parent) + said[len(held):])
        raise
    finally:
        os.close(fd)


def gone(path: Path) -> bool:
    """Nothing is there. That it cannot be looked at is an error, not a no."""
    try:
        os.lstat(path)
    except (FileNotFoundError, NotADirectoryError):
        return True
    return False


def mount_points(table: str) -> set:
    """Folders where another file system is mounted (USB drives, FUSE, network shares), from the
    kernel's table of them."""
    rows = [line.split() for line in table.splitlines()]
    return {re.sub(r"\\([0-7]{3})", lambda m: chr(int(m.group(1), 8)), row[4]) for row in rows if len(row) > 4}


def copy_file(src: Path, dest: Path) -> None:
    """Copies a regular file with its mode and time to a new place. Anything else is an error: a
    FIFO would block, and what a link points to is not what was looked at."""
    fd = os.open(src, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    with open(fd, "rb", buffering=0):
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise OSError(errno.EINVAL, "not a regular file", str(src))
        with open(dest, "xb", buffering=0) as out:
            to = out.fileno()
            try:        # a shared copy that takes no space, where the file system can (btrfs)
                while os.copy_file_range(fd, to, 1 << 30):
                    pass
            except OSError as e:
                if e.errno in NO_SPACE or e.errno == errno.EIO:
                    raise
            while chunk := os.read(fd, 1 << 20):
                view = memoryview(chunk)
                while view:
                    view = view[os.write(to, view):]
            os.fchmod(to, info.st_mode & 0o777)
            os.utime(to, ns=(info.st_atime_ns, info.st_mtime_ns))


def copy_tree(src: Path, dest: Path, leave=None, skip=lambda rel, folder: False, mounts=frozenset()) -> None:
    """Copies a folder with its files, links and modes. Sockets, FIFOs and devices hold nothing to
    carry. `leave(rel, why)` hears of what could not be copied; without it that is an error."""
    def problem(rel: str, e: OSError) -> None:
        if leave is None or e.errno in NO_SPACE:
            raise e
        leave(rel, e.strerror or str(e))

    modes = []
    for root, dirs, files in os.walk(src, onerror=lambda e: problem(os.path.relpath(e.filename, src), e)):
        rel_root = os.path.relpath(root, src)
        here, prefix = (dest, "") if rel_root == "." else (dest / rel_root, rel_root + "/")
        here.mkdir(parents=True, exist_ok=True)
        modes.append((here, os.stat(root).st_mode & 0o777))
        keep = []
        for d in sorted(dirs):
            full = os.path.join(root, d)
            if skip(prefix + d, True):
                continue
            if os.path.islink(full):
                os.symlink(os.readlink(full), here / d)
            elif full in mounts:
                if leave:
                    leave(prefix + d, "another file system is mounted there")
            else:
                keep.append(d)
        dirs[:] = keep
        for n in sorted(files):
            full = Path(root) / n
            if skip(prefix + n, False):
                continue
            try:
                mode = os.lstat(full).st_mode
                if stat.S_ISLNK(mode):
                    os.symlink(os.readlink(full), here / n)
                elif stat.S_ISREG(mode):
                    copy_file(full, here / n)
            except OSError as e:
                (here / n).unlink(missing_ok=True)
                problem(prefix + n, e)
    for folder, mode in reversed(modes):
        os.chmod(folder, mode | 0o700)


def free_name(path: Path) -> Path:
    """The path, or the first one with a number after it that is not taken."""
    n, out = 2, path
    while os.path.lexists(out):
        out = path.with_name(f"{path.name}-{n}")
        n += 1
    return out


@contextlib.contextmanager
def locked(path: Path):
    with open(path, "a") as f:
        fcntl.flock(f, fcntl.LOCK_EX)
        yield


@contextlib.contextmanager
def work_folder(home: Path):
    """A private folder in ~/.cache for the copies an export makes, gone when the export ends.
    It never lies in the folder for the transfer file: that one may be a USB drive that knows no
    links, or be synced to a cloud while the copies in it are still readable."""
    base = private_folder(home / ".cache" / NAME)
    clear_leftovers(base)
    with locked(base / "lock"):
        work = Path(tempfile.mkdtemp(prefix="work-", dir=base))
        busy = open(work / "busy", "w")
        fcntl.flock(busy, fcntl.LOCK_EX)
    try:
        yield work
    finally:
        remove_tree(work)
        busy.close()


def clear_leftovers(base: Path) -> None:
    """Deletes work folders whose program is gone (killed, or a power cut)."""
    if base.is_symlink() or not base.is_dir():
        return
    with locked(base / "lock"):
        for folder in base.glob("work-*"):
            try:
                with open(folder / "busy") as f:
                    fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                continue        # still at work
            except OSError:
                pass
            if not folder.is_symlink():
                remove_tree(folder)


# ---------------------------------------------------------------------------
# Paths, programs and launchers
# ---------------------------------------------------------------------------

def home_pattern(home: str) -> re.Pattern:
    """A home folder path as it appears in a file: neither the end of a longer path
    (/mnt/home/ann) nor the start of a longer name (/home/anna, /home/ann.old)."""
    return re.compile(rb"(?<![\w.\-])" + re.escape(os.fsencode(home)) + rb"(?![\w\-\x80-\xff]|\.\w)")


def version_tuple(text: str) -> tuple[int, ...]:
    m = re.match(r"\s*(\d+)\.(\d+)\.(\d+)", text or "")
    return tuple(int(x) for x in m.groups()) if m else ()


ELF_MACHINES = {0x03: "i686", 0x28: "armv7", 0x3E: "x86_64", 0xB7: "aarch64"}
ARCH_LABELS = {"aarch64": "ARM", "x86_64": "x86"}


def norm_arch(arch: str) -> str:
    return {"arm64": "aarch64", "amd64": "x86_64", "x64": "x86_64"}.get(arch, arch)


def elf_info(path: Path) -> dict | None:
    """The processor an ELF file is built for, and whether it is an AppImage."""
    try:
        if not path.is_file():
            return None
        with open(path, "rb") as f:
            head = f.read(20)
    except OSError:
        return None
    if len(head) < 20 or not head.startswith(b"\x7fELF"):
        return None
    machine = int.from_bytes(head[18:20], "little" if head[5] == 1 else "big")
    return {"arch": ELF_MACHINES.get(machine, f"machine {machine}"), "appimage": head[8:11] in (b"AI\x01", b"AI\x02")}


def desktop_fields(text: str) -> dict:
    """The keys of the [Desktop Entry] group of a launcher."""
    out, group = {}, ""
    for line in text.splitlines():
        line = line.strip()
        if line.startswith("[") and line.endswith("]"):
            group = line[1:-1]
        elif group == "Desktop Entry" and "=" in line and not line.startswith("#"):
            key, value = line.split("=", 1)
            out.setdefault(key.strip(), value.strip())
    return out


def exec_program(exec_line: str, home: Path) -> str:
    """The program an Exec= line starts, as written there: a path or a bare name."""
    try:
        words = shlex.split(exec_line)
    except ValueError:
        words = exec_line.split()
    if words and words[0] == "env":
        words = words[1:]
        while words and (words[0].startswith("-") or re.match(r"[A-Za-z_]\w*=", words[0])):
            words = words[1:]
    prog = words[0] if words else ""
    for prefix in ("$HOME/", "${HOME}/", "~/"):
        if prog.startswith(prefix):
            prog = f"{home}/{prog[len(prefix):]}"
    return os.path.normpath(prog) if "/" in prog else prog


# ---------------------------------------------------------------------------
# Rules
# ---------------------------------------------------------------------------

def merge_rules(base: dict, extra: dict) -> dict:
    out = dict(base)
    for key, value in extra.items():
        if key in out and isinstance(out[key], dict) and isinstance(value, dict):
            out[key] = merge_rules(out[key], value)
        elif key in out and isinstance(out[key], list) and isinstance(value, list):
            out[key] = out[key] + value
        else:
            out[key] = value
    return out


def load_rules(engine_dir: Path, home: Path) -> dict:
    with open(engine_dir / "rules.toml", "rb") as f:
        rules = tomllib.load(f)
    local = home / ".config" / NAME / "rules.local.toml"
    if local.is_file():
        try:
            with open(local, "rb") as f:
                rules = merge_rules(rules, tomllib.load(f))
        except (OSError, ValueError) as e:
            raise Problem(f"Your rules in ~/.config/{NAME}/rules.local.toml cannot be read: {e}") from e
    return rules


def never_rules(rules: dict) -> list[tuple[str, str]]:
    """(path or pattern, reason) of everything that never travels."""
    out = []
    for n in rules.get("never", []):
        for p in [*n.get("paths", []), *([n["path"]] if n.get("path") else [])]:
            out.append((p.rstrip("/"), n.get("reason", "")))
    return out


def never_pattern(patterns, but=()) -> re.Pattern:
    """Matches the paths of these patterns and everything below them, but not the files of the
    second list; * stays within one folder."""
    one = lambda part: re.sub(r"\\[Zz]$", "", fnmatch.translate(part)).replace(".*", "[^/]*")
    path = lambda p: "/".join(map(one, p.split("/")))
    apart = "".join(rf"(?!{path(p)}\Z)" for p in but)
    return re.compile(apart + "(?:" + ("|".join(path(p) + r"(?:/|\Z)" for p in patterns) or r"(?!)") + ")")


def boot_patterns(rules: dict, hw: dict) -> list[str]:
    """The packages that make this machine start: a restore never installs or removes them."""
    packages = rules.get("packages") or {}
    return packages.get("boot", []) + (packages.get("boot_apple", []) if hw["apple_silicon"] else [])


# ---------------------------------------------------------------------------
# Output: plain text for people, tab-separated lines for the panel
# ---------------------------------------------------------------------------

class Out:
    def __init__(self, porcelain: bool = False, stream=None):
        self.porcelain = porcelain
        self.stream = stream
        self.color = sys.stdout.isatty() and not porcelain and os.environ.get("NO_COLOR") is None
        self.lines = 0   # lines printed under the current heading
        self.mark = ""   # added to the next heading

    def _c(self, code: str, text: str) -> str:
        return f"\033[{code}m{text}\033[0m" if self.color else text

    def emit(self, *fields) -> None:
        print("\t".join(clean(f) for f in fields), file=self.stream or sys.stdout, flush=True)

    def _line(self, kind: str, mark: str, text: str, file=None) -> None:
        self.lines += 1
        if self.porcelain:
            self.emit(kind, text)
        else:
            print("  " + mark + clean(text), file=file or sys.stdout, flush=True)

    def heading(self, text: str) -> None:
        self.lines = 0
        text, self.mark = text + self.mark, ""
        if self.porcelain:
            self.emit("phase", text)
        else:
            print("\n" + self._c("1", clean(text)), flush=True)

    def info(self, text: str) -> None:
        self._line("info", "", text)

    def ok(self, text: str) -> None:
        self._line("info", self._c("32", "✓ "), text)

    def warn(self, text: str) -> None:
        self._line("warn", self._c("33", "! "), text)

    def error(self, text: str) -> None:
        self._line("error", self._c("31", "✗ "), text, sys.stderr)

    def progress(self, done: int, total: int, label: str) -> None:
        if self.porcelain:
            self.emit("progress", done, total, label)


# ---------------------------------------------------------------------------
# Environment and hardware
# ---------------------------------------------------------------------------

@dataclass
class Env:
    home: Path
    omarchy: Path = Path("/usr/share/omarchy")
    root: Path = Path("/")              # the tests put a fake system here,
    root_uid: int = 0                   # which belongs to whoever runs them
    user: str = ""
    arch: str = field(default_factory=platform.machine)

    @classmethod
    def here(cls) -> "Env":
        me = pwd.getpwuid(os.getuid())
        home = Path(os.environ.get("HOME") or me.pw_dir)
        if not home.is_absolute() or not home.is_dir():
            raise Problem(f"The home folder {home} is not there")
        return cls(home=home, omarchy=Path(os.environ.get("OMARCHY_PATH") or "/usr/share/omarchy"), user=me.pw_name)

    def sys(self, abs_path: str) -> Path:
        """/etc/x on this machine (or in the fake system of a test)."""
        return self.root / abs_path.lstrip("/")


def probe_hardware(env: Env) -> dict:
    model = (read_bytes(env.sys("/proc/device-tree/model")) or b"").decode(errors="replace").strip("\0\n ")
    if not model:
        vendor = read_text(env.sys("/sys/class/dmi/id/sys_vendor")).strip()
        product = read_text(env.sys("/sys/class/dmi/id/product_name")).strip()
        model = f"{vendor} {product}".strip()
    compatible = read_bytes(env.sys("/proc/device-tree/compatible")) or b""
    apple = env.arch in ("aarch64", "arm64") and b"apple," in compatible
    return {
        "arch": env.arch,
        "model": clean(model) or "unknown",
        "apple_silicon": apple,
        "platform": f"{env.arch}/{'apple' if apple else 'pc'}",
    }


def omarchy_version(env: Env) -> str:
    """The version of its package, as `omarchy version` has it. The file named version says
    4.0.0.alpha in every release."""
    for package in ("omarchy-dev", "omarchy"):
        words = run([PACMAN, "-Q", package]).stdout.split()
        if len(words) == 2:
            return clean(words[1])
    return clean(read_text(env.omarchy / "version").strip()) or "unknown"


# ---------------------------------------------------------------------------
# Network (only a restore uses it)
# ---------------------------------------------------------------------------

AUR_HOSTS = ("aur.archlinux.org",)
GITHUB_API_HOSTS = ("api.github.com",)
GITHUB_FILE_HOSTS = ("github.com", "release-assets.githubusercontent.com", "objects.githubusercontent.com")


def check_url(url: str, hosts) -> None:
    parts = urllib.parse.urlsplit(url)
    if parts.scheme != "https" or parts.hostname not in hosts or parts.port not in (None, 443) or "@" in parts.netloc:
        raise ValueError(f"unexpected address {parts.scheme}://{clean(parts.netloc)}")


class KnownHosts(urllib.request.HTTPRedirectHandler):
    """Follows a redirect only over HTTPS and only to a host the download may come from."""

    def __init__(self, hosts):
        self.hosts = hosts

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        check_url(newurl, self.hosts)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def fetch(url: str, hosts, limit: int, *, seconds: float = 60.0, sink=None) -> bytes:
    """Downloads from one of `hosts` over HTTPS: at most `limit` bytes and `seconds` in all. The
    bytes go to `sink` if there is one."""
    check_url(url, hosts)
    end, size, out = time.monotonic() + seconds, 0, sink or io.BytesIO()
    request = urllib.request.Request(url, headers={"User-Agent": f"{NAME}/{VERSION}"})
    try:
        with urllib.request.build_opener(KnownHosts(hosts)).open(request, timeout=20) as r:
            while chunk := r.read1(1 << 16):
                size += len(chunk)
                if size > limit:
                    raise ValueError(f"more than {human(limit)}")
                if time.monotonic() > end:
                    raise TimeoutError("took too long")
                out.write(chunk)
    except http.client.HTTPException as e:
        raise OSError(f"unexpected answer: {type(e).__name__}") from e
    return b"" if sink else out.getvalue()


# ---------------------------------------------------------------------------
# Git
# ---------------------------------------------------------------------------

# A repository's own settings can name programs that git starts while it only looks: a file
# system monitor, filters, hooks, a pager. A folder from somewhere else could bring such
# settings along, so none of them applies here, and git never goes to the network.
GIT_SETTINGS = {
    "core.fsmonitor": "false", "core.untrackedCache": "false", "core.hooksPath": "/dev/null", "core.pager": "cat",
    "core.sshCommand": "/bin/false", "core.askPass": "/bin/false", "core.editor": "/bin/false", "credential.helper": "",
    "diff.external": "", "log.showSignature": "false", "gpg.program": "/bin/false", "status.submoduleSummary": "false",
    "submodule.recurse": "false", "protocol.allow": "never", "gc.auto": "0", "maintenance.auto": "false",
}


@functools.lru_cache(maxsize=None)
def git_env(repo: Path) -> dict:
    """The environment for git in one repository: without the programs its settings name."""
    base = {k: v for k, v in os.environ.items()
            if not k.startswith("GIT_") or k in ("GIT_CONFIG_GLOBAL", "GIT_CONFIG_SYSTEM", "GIT_CONFIG_NOSYSTEM")}
    base.update(LC_ALL="C", GIT_OPTIONAL_LOCKS="0", GIT_TERMINAL_PROMPT="0", GIT_NO_LAZY_FETCH="1", GIT_ALLOW_PROTOCOL="",
                GIT_ASKPASS="/bin/false", SSH_ASKPASS="/bin/false")

    def with_settings(settings: dict) -> dict:
        out = dict(base, GIT_CONFIG_COUNT=str(len(settings)))
        for i, (key, value) in enumerate(settings.items()):
            out[f"GIT_CONFIG_KEY_{i}"], out[f"GIT_CONFIG_VALUE_{i}"] = key, value
        return out

    settings = dict(GIT_SETTINGS)
    named = run([GIT, "-C", str(repo), "config", "--null", "--name-only", "--get-regexp", r"^filter\."],
                env=with_settings(settings)).stdout
    for key in filter(None, named.split("\0")):
        settings[key] = "false" if key.endswith(".required") else ""
    return with_settings(settings)


def git(repo: Path, *args) -> subprocess.CompletedProcess:
    return run([GIT, "-C", str(repo), *args], env=git_env(repo))


# ---------------------------------------------------------------------------
# Secret scanning
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class Secret:
    """A kind of secret and what it looks like."""
    name: str
    hints: tuple            # every match contains one of these: looking for them is many times faster
    rx: re.Pattern          # group 1, if there is one, is the secret itself; else the whole match is
    lower: bool = False     # the hints are in lower case and the pattern ignores case
    start: bool = True      # a match starts with its hint, so the pattern is only tried there


PRIVATE_KEY = Secret("private key", (b"-----BEGIN ", b"AGE-SECRET-KEY-", b"PuTTY-User-Key-File-"), re.compile(
    # with the key after it: text that only talks about keys is not one
    rb"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----(?:[\s\"'+,]|\\+[nrt]?|[A-Za-z-]+: [^\r\n]*+)*+[A-Za-z0-9+/=]{24}"
    rb"|\bAGE-SECRET-KEY-1[0-9A-Z]{50}|^PuTTY-User-Key-File-\d", re.M))

SERVICE_TOKENS = {      # the start of a service's tokens, and what follows it
    b"npm_": rb"[A-Za-z0-9]{36}", b"pypi-": rb"[A-Za-z0-9_\-]{50,}", b"hf_": rb"[A-Za-z0-9]{30,}",
    b"dckr_pat_": rb"[A-Za-z0-9_\-]{20,}", b"dckr_oat_": rb"[A-Za-z0-9_\-]{20,}",
    b"sk_live_": rb"[A-Za-z0-9]{20,}", b"rk_live_": rb"[A-Za-z0-9]{20,}", b"whsec_": rb"[A-Za-z0-9+/=]{24,}",
    b"tskey-": rb"[a-z]+-[A-Za-z0-9\-]{16,}", b"dop_v1_": rb"[a-f0-9]{64}", b"glsa_": rb"[A-Za-z0-9_]{30,}",
    b"xai-": rb"[A-Za-z0-9]{40,}", b"gsk_": rb"[A-Za-z0-9]{40,}", b"pplx-": rb"[A-Za-z0-9]{40,}",
    b"r8_": rb"[A-Za-z0-9]{37}", b"sbp_": rb"[a-f0-9]{40}", b"shpat_": rb"[a-fA-F0-9]{32}",
    b"hvs.": rb"[A-Za-z0-9_\-]{24,}", b"SG.": rb"[A-Za-z0-9_\-]{20,}\.[A-Za-z0-9_\-]{20,}",
    b"lin_api_": rb"[A-Za-z0-9]{40}", b"ntn_": rb"[A-Za-z0-9]{40,}", b"ops_eyJ": rb"[A-Za-z0-9_\-]{100,}",
}

TOKENS = (
    Secret("GitHub token", (b"ghp_", b"gho_", b"ghu_", b"ghs_", b"ghr_", b"github_pat_"),
           re.compile(rb"\bgh[pousr]_[A-Za-z0-9]{36,255}\b|\bgithub_pat_[A-Za-z0-9_]{40,}")),
    Secret("GitLab token", (b"glpat-", b"gldt-", b"glrt-", b"glptt-", b"glcbt-"),
           re.compile(rb"\bgl(?:pat|dt|rt|ptt|cbt)-[A-Za-z0-9_\-.]{20,}")),
    Secret("Slack token", (b"xox", b"xapp-"), re.compile(rb"\b(?:xox[a-z]-|xapp-\d-)[A-Za-z0-9-]{10,}")),
    Secret("API key", (b"sk-",), re.compile(
        rb"\bsk-(?=[A-Za-z0-9_\-]{0,200}[0-9])(?=[A-Za-z0-9_\-]{0,200}[A-Z])[A-Za-z0-9_\-]{24,}|\bsk-or-v1-[a-f0-9]{40,}")),
    Secret("AWS key", (b"AKIA", b"ASIA"), re.compile(rb"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    Secret("Google API key", (b"AIza", b"GOCSPX-", b"ya29."), re.compile(
        rb"\bAIza[0-9A-Za-z_\-]{35}|\bGOCSPX-[0-9A-Za-z_\-]{20,}|\bya29\.[0-9A-Za-z_\-]{30,}")),
    Secret("access token", tuple(SERVICE_TOKENS), re.compile(
        rb"(?<![A-Za-z0-9_])(?:" + rb"|".join(re.escape(k) + v for k, v in SERVICE_TOKENS.items()) + rb")")),
    Secret("bot token", (b":AA",), re.compile(rb"\b\d{8,10}:AA[A-Za-z0-9_\-]{33}\b"), start=False),
    Secret("login token", (b"eyJ",), re.compile(
        rb"\beyJ[A-Za-z0-9_\-]{10,2000}+\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}")),
    Secret("WireGuard key", (b"privatekey", b"presharedkey"), re.compile(
        rb"(?i)\b(?:private|preshared)key\s*=\s*([A-Za-z0-9+/]{43}=)"), lower=True),
    Secret("login header", (b"authorization",), re.compile(
        rb"(?i)authorization[\"']?\s*[:=]\s*[\"']?(?:basic|bearer|token)\s+([A-Za-z0-9+/=._~\-]{16,})"), lower=True),
)
URL_PASSWORD = Secret("password in a URL", (b"://",), re.compile(
    rb"://[^\s/:@'\"<>]{0,200}:([^\s/@'\"<>$]{1,500})@[A-Za-z0-9.\-]+"))     # redis://:password@host has no user

# Hard evidence, wherever it is found.
STRICT = (PRIVATE_KEY, *TOKENS, URL_PASSWORD)
# What only counts in a settings file: other text talks about passwords all the time.
SETTINGS = (
    Secret("sshpass password", (b"sshpass",), re.compile(rb"\bsshpass\s+-p\s*(\S+)")),
    Secret("password option", (b"--pass", b"--token", b"--api-key"), re.compile(
        rb"--(?:password|passphrase|passwd|pass|token|api-key)[= ](\S+)")),
    Secret("password", (b"pass", b"pwd"), re.compile(
        rb"(?i)(?:password|passphrase|passwd|passcode|(?<![a-z])(?:pass|pwd))[\"']?\s*[=:]\s*[\"']?([^\s\"',;]{4,})"),
        lower=True),
    Secret("token or key", (b"token", b"secret", b"key", b"psk"), re.compile(
        rb"(?i)(?:token|secret|psk|api[_-]?key|access[_-]?key|private[_-]?key|encryption[_-]?key)[\"']?\s*[=:]\s*"
        rb"[\"']?([^\s\"',;]{8,})"), lower=True, start=False),
    Secret("password", (b"</",), re.compile(
        rb"(?i)<(?:pass|password|passwd|passphrase|secret|token|apikey)\b[^>]{0,200}>([^<\s]{4,})</"), start=False),
)
PLACEHOLDERS = {b"password", b"passphrase", b"secret", b"token", b"hidden", b"changeme", b"example", b"none", b"null",
                b"true", b"false", b"redacted", b"required", b"optional", b"disabled", b"enabled", b"prompt", b"default",
                b"string", b"keyring", b"keychain", b"undefined", b"empty", b"always", b"never"}
PLACEHOLDER = re.compile(rb"(?i)(?:your|my|the|some|insert|enter|replace)[\W_]?\w*[\W_]?(?:password|passphrase|token|key|secret|here)"
                         rb"|x{4,}|\.{3,}|\*+")
# A value that is code or a reference: a call, a variable, a path, an address, a command.
REFERENCE = re.compile(rb"[A-Za-z_][\w.]*[(\[]|[${%<]|(?:@|~|\.\.?)?/[\w.\-]+(?:/|$)|![a-z-]+$|[a-z]+://|(?:cmd|file|env|op|pass):"
                       rb"|(?:function|import|require|await|new|return)\b|[A-Za-z_]+(?:\.[A-Za-z_]+)+$")
DOC_SUFFIXES = (".md", ".markdown", ".txt", ".rst", ".adoc", ".html")


def plausible_secret(value: bytes) -> bool:
    """A value that could really be a password: not punctuation, a variable or a placeholder."""
    v = value.strip(b"\"'`,;)(][}{")
    if len(v) < 4 or not re.search(rb"[A-Za-z0-9]", v):
        return False
    if v[:1] in (b"<", b"$", b"%", b"*", b"{") or v.lower() in PLACEHOLDERS or PLACEHOLDER.fullmatch(v):
        return False
    return not re.fullmatch(rb"(.)\1+", v)


def plausible(secret: Secret, m: re.Match) -> bool:
    if not m.re.groups:
        return True
    value = m.group(1)
    if not plausible_secret(value):
        return False
    if secret not in SETTINGS:
        return True
    if REFERENCE.match(value):
        return False
    if secret.name == "token or key":       # a token has digits; a plain number or word is a setting
        return bool(re.search(rb"[0-9]", value)) and not re.fullmatch(rb"[\d._]{1,11}", value)
    return not re.fullmatch(rb"\d{1,3}", value)


def findings(data: bytes, secrets):
    """(kind, match) of everything in the data that looks like a secret."""
    low = None
    for s in secrets:
        if s.lower:
            low = data.lower() if low is None else low
        text = low if s.lower else data
        if not s.start:
            if any(h in text for h in s.hints):
                yield from ((s, m) for m in s.rx.finditer(data) if plausible(s, m))
            continue
        for h in s.hints:
            i = text.find(h)
            while i >= 0:
                m = s.rx.match(data, i)
                if m and plausible(s, m):
                    yield s, m
                i = text.find(h, m.end() if m else i + 1)


def scan_bytes(data: bytes, secrets) -> list[tuple[str, int]]:
    """The first finding of each kind, with its line."""
    hits: dict[str, int] = {}
    for s, m in findings(data, secrets):
        hits[s.name] = min(hits.get(s.name, m.start()), m.start())
    return [(name, data.count(b"\n", 0, at) + 1) for name, at in hits.items()]


def redact_secrets(data: bytes, secrets=(*TOKENS, URL_PASSWORD)) -> tuple[bytes, list[str]]:
    """Replaces tokens, keys and passwords with <hidden>, and says which kinds it found."""
    kinds = []
    for s in secrets:
        spans = sorted(m.span(1 if m.re.groups else 0) for _s, m in findings(data, (s,)))
        if not spans:
            continue
        if s.name not in kinds:
            kinds.append(s.name)
        out, at = [], 0
        for a, b in spans:
            if a >= at:
                out += [data[at:a], b"<hidden>"]
                at = b
        data = b"".join(out) + data[at:]
    return data, kinds


def look(path: str, data: bytes) -> list[tuple[str, int]]:
    """The secrets in a settings file. In a binary file only keys and tokens count."""
    if not is_text(data):
        return scan_bytes(data, (PRIVATE_KEY, *TOKENS))
    return scan_bytes(data, STRICT if path.lower().endswith(DOC_SUFFIXES) else STRICT + SETTINGS)


def without_secrets(data: bytes) -> tuple[bytes | None, list[str], str]:
    """The data with tokens, keys and passwords in URLs replaced by <hidden>, and which kinds
    there were. None and the reason when it has to stay behind: it holds a private key, or it is
    a binary file, which would break."""
    if scan_bytes(data, (PRIVATE_KEY,)):
        return None, [], "holds a private key"
    if not is_text(data):
        hits = scan_bytes(data, TOKENS)
        return (None, [], f"holds a {hits[0][0]}") if hits else (data, [], "")
    return *redact_secrets(data), ""


def file_data(path: Path) -> tuple[bytes | None, str]:
    """What a file holds; or None, and why nobody can look at it for secrets."""
    try:
        if path.stat().st_size > SCAN_LIMIT:
            return None, "too large to check"
        return path.read_bytes(), ""
    except OSError as e:
        return None, e.strerror or "not readable"


def key_name(name: str, patterns) -> bool:
    """A file name that stands for a key or a login. A template of one (.env.example) does not."""
    return matches(name, patterns) and not name.endswith((".example", ".sample", ".template", ".dist"))


# omaRSYNC keeps free-form job fields as typed. These are the substitutions its
# own history uses (Options.js redactSecrets), applied to the jobs it saved.
OMARSYNC_REDACT = [
    (re.compile(r"(\bsshpass\s+-p\s*)(\S+)"), r"\1<hidden>"),
    (re.compile(r"(\b[Pp]ass(?:word|phrase)?\s*=\s*)(\S+)"), r"\1<hidden>"),
    (re.compile(r"(://[^\s:@/]+:)([^\s@/]+)(@)"), r"\1<hidden>\3"),
]


def omarsync_redact(data: bytes) -> tuple[bytes | None, int]:
    """The saved jobs without typed passwords, and how many there were. None when the file is not
    what is expected: then nobody can say what is in it."""
    try:
        state = json.loads(data)
    except ValueError:
        return None, 0
    if not isinstance(state, dict):
        return None, 0
    changed = 0

    def redact(text: str) -> str:
        nonlocal changed
        out = text
        for rx, repl in OMARSYNC_REDACT:
            out = rx.sub(repl, out)
        if out != text:
            changed += 1
        return out

    def redact_job(job) -> None:
        if not isinstance(job, dict):
            return
        if isinstance(job.get("extra"), str):
            job["extra"] = redact(job["extra"])
        opts = job.get("opts")
        if isinstance(opts, dict):
            for key, value in opts.items():
                if isinstance(value, str):
                    opts[key] = redact(value)

    profiles = state.get("profiles")
    for profile in profiles if isinstance(profiles, list) else []:
        if isinstance(profile, dict):
            redact_job(profile.get("job"))
    redact_job(state.get("last"))
    if not changed:
        return data, 0
    return (json.dumps(state, indent=1, ensure_ascii=False) + "\n").encode(errors="surrogatepass"), changed


# ---------------------------------------------------------------------------
# Inventory
# ---------------------------------------------------------------------------

@dataclass
class Entry:
    path: str                    # path inside the bundle: home/<rel> or root/<abs>
    src: Path | None = None      # file on this machine; None when `data` is set
    kind: str = "file"           # file | symlink | tree
    data: bytes | None = None    # transformed content
    link: str | None = None      # symlink target
    note: str = ""               # what was changed on the way in
    seen: tuple = ()             # the state of the file at the look for secrets
    allowed: bool = False        # listed under [secrets] allow: nobody looks


@dataclass
class Item:
    id: str
    tab: str
    section: str
    label: str
    kind: str = "files"
    detail: str = ""
    default: bool = True
    selectable: bool = True
    tags: list = field(default_factory=list)
    warnings: list = field(default_factory=list)
    entries: list = field(default_factory=list)
    size: int = 0
    data: dict = field(default_factory=dict)
    secrets: list = field(default_factory=list)     # blocking findings
    preview: str = ""

    def public(self) -> dict:
        """What the panel shows of an item."""
        out = {
            "id": self.id, "tab": self.tab, "section": clean(self.section), "label": clean(self.label),
            "kind": self.kind, "detail": clean(self.detail), "default": self.default,
            "selectable": self.selectable, "tags": self.tags, "warnings": [clean(w) for w in self.warnings],
            "size": self.size, "files": sum(len(self.data["_scan"].files) if e.kind in ("project", "tree") else 1 for e in self.entries),
            "secrets": [{**s, "file": clean(s["file"])} for s in self.secrets],
            "checked": bool(self.data.get("_scanned")),
        }
        if self.preview:
            out["preview"] = self.preview
        return out

    def record(self) -> dict:
        """What the transfer file keeps of an item: also the data its restore step needs."""
        out = self.public()
        for key in ("secrets", "checked", "preview", "default", "selectable"):
            out.pop(key, None)
        data = {k: v for k, v in self.data.items() if not k.startswith("_")}
        return {**out, "data": data} if data else out


LOGIN_FILES = {"Cookies", "Login Data", "Local Storage", "Session Storage", "IndexedDB", "Local State",
               "cookies.sqlite", "key4.db", "logins.json"}
ICON_SUFFIXES = (".png", ".svg", ".xpm", ".ico", ".jpg", ".jpeg", ".webp")


class Collector:
    """Builds the list of everything an export can carry."""

    def __init__(self, env: Env, rules: dict, cleanup_off: set | None = None, out: Out | None = None,
                 selection: "Selection | None" = None):
        self.env = env
        self.selection = selection
        self.home = env.home
        self.real_home = Path(os.path.realpath(env.home))
        self.rules = rules
        self.out = out or Out()
        self.hw = probe_hardware(env)
        self.items: list[Item] = []
        self.notes: list[str] = []
        self.broken: dict[str, list] = {}
        self.mounts = self.mount_points()
        self.identical = 0
        self._hashes: set | None = None
        self.user_packages: set = set()
        cleanup_off = cleanup_off or set()
        self.cleanup_defs = list(rules.get("cleanup", [])) + self.dead_bindings()
        self.cleanups = [c for c in self.cleanup_defs if c.get("id") not in cleanup_off]
        self.drop_lines: dict[str, list] = {}
        self.cleanup_excluded: list[str] = []
        for c in self.cleanups:
            if c.get("file") and c.get("drop_lines"):
                self.drop_lines.setdefault(c["file"], []).extend(
                    (c["id"], re.compile(p)) for p in c["drop_lines"])
            self.cleanup_excluded.extend(c.get("exclude", []))
        self.exclude_names = rules.get("omarchy", {}).get("exclude", [])
        self.secret_names = rules.get("secrets", {}).get("names", [])
        self.secret_allow = rules.get("secrets", {}).get("allow", [])
        self.never = never_rules(rules)
        self.never_home = never_pattern([p for p, _why in self.never if not p.startswith("/")],
                                        [p for n in rules.get("never", []) for p in n.get("except", [])])
        self.never_root = never_pattern([p for p, _why in self.never if p.startswith("/")])
        self.claimed: set[str] = set()   # launchers and ~/.local/bin entries of apps installed by hand
        self.app_roots: set[str] = set()  # their folders in the home folder
        self.etc_listed: set[str] = set()  # ids of the system files listed already
        self.logins: list[str] = []       # folders found to hold the login data of an app
        self.left_keys: list[str] = []    # key files the current item leaves out
        self.left_links: list[str] = []   # links in it to something that does not travel
        self.key_paths: set[str] = set()  # every file or folder left out for its name, for the notes

    def mount_points(self) -> set:
        """A walk never enters another file system: its content is not this machine's setup, and a
        dead FUSE mount would block the walk."""
        return mount_points(read_text(self.env.sys("/proc/self/mountinfo"))) - {str(self.home), "/"}

    # -- leftovers ----------------------------------------------------------

    def plugin_ids(self) -> set:
        ids = set()
        own = self.home / ".config/omarchy/plugins"
        # rglob does not enter folders that are links, as a plugin of a package can be
        for manifest in [*own.rglob("manifest.json"), *own.glob("*/manifest.json"),
                         *(self.env.omarchy / "shell").rglob("manifest.json")]:
            pid = load_json(manifest).get("id")
            if isinstance(pid, str) and pid:
                ids.add(pid)
            ids.add(manifest.parent.name)
        return ids

    def dead_bindings(self) -> list[dict]:
        """Single-line keybindings that open a shell plugin which is not installed."""
        hypr = self.home / ".config/hypr"
        if not hypr.is_dir():
            return []
        known = self.plugin_ids()
        found = []
        shell_call = re.compile(r"omarchy-shell\s+shell\s+(?:toggle|summon|hide|call)\s+['\"]?([A-Za-z0-9_.-]+)")
        direct_call = re.compile(r"omarchy-shell\s+([A-Za-z0-9_-]+\.[A-Za-z0-9_.-]+)\s+\w+")
        for f in sorted(hypr.glob("*.lua")):
            for line in read_text(f).splitlines():
                stripped = line.strip()
                if not (stripped.startswith(("o.bind(", "hl.bind(")) and stripped.endswith(")")):
                    continue
                ids = shell_call.findall(stripped) + direct_call.findall(stripped)
                for pid in ids:
                    if pid.startswith("omarchy.") or pid in known:
                        continue
                    if any(pid.startswith(k + ".") for k in known):
                        continue
                    keys = re.match(r"^(?:o|hl)\.bind\(\s*\"([^\"]+)\"", stripped)
                    found.append({
                        "id": f"dead-binding-{pid}",
                        "label": f"{keys.group(1) if keys else 'Keybinding'} opens {pid}, which is not installed",
                        "file": f".config/hypr/{f.name}",
                        "drop_lines": [r"^\s*" + re.escape(stripped) + r"\s*$"],
                    })
        return found

    # -- primitives -------------------------------------------------------

    def add(self, item: Item) -> Item:
        if CONTROL.search(item.id):     # a file name the panel could not hand back as it is
            item.id = f"{clean(item.id)}#{sha256_bytes(item.id.encode(errors='surrogatepass'))[:8]}"
        if not item.size:
            item.size = sum(self._entry_size(e) for e in item.entries)
        if item.entries and self.left_keys:
            item.warnings.append("Left out, looks like a key or a login: " + some(f"~/{r}" for r in self.left_keys))
            self.key_paths -= set(self.left_keys)
        if item.entries and self.left_links:
            item.warnings.append("Links to something that does not travel by itself: " + some(self.left_links))
        self.left_keys, self.left_links = [], []
        self.items.append(item)
        return item

    def _entry_size(self, e: Entry) -> int:
        if e.data is not None:
            return len(e.data)
        if e.src is None or e.kind in ("project", "tree"):
            return 0        # its scan has the size
        try:
            return e.src.lstat().st_size
        except OSError:
            return 0

    def hashes(self) -> set:
        """Hashes of the small files Omarchy ships, to recognise untouched copies."""
        if self._hashes is None:
            self._hashes = set()
            for p in self.env.omarchy.glob("*"):
                try:
                    if p.is_file() and not p.is_symlink() and p.stat().st_size <= DEFAULT_COMPARE_LIMIT:
                        self._hashes.add(sha256_file(p))
                except OSError:
                    pass
            for sub in ("config", "default", "install", "applications"):
                base = self.env.omarchy / sub
                if not base.is_dir():
                    continue
                for root, _dirs, files in os.walk(base):
                    for name in files:
                        p = Path(root) / name
                        try:
                            if p.is_symlink() or p.stat().st_size > DEFAULT_COMPARE_LIMIT:
                                continue
                            self._hashes.add(sha256_file(p))
                        except OSError:
                            pass
        return self._hashes

    def is_never(self, path: str) -> bool:
        """A path in the home folder, or an absolute one, that never travels."""
        return (self.never_root if path.startswith("/") else self.never_home).match(path) is not None

    def key_file(self, name: str) -> bool:
        return key_name(name, self.secret_names)

    def real_file(self, path: Path) -> Path | None:
        """The regular file a path leads to, for the places that carry what a link points to. None
        when it is not one we can read, or one that never travels: a launcher of an app from
        somewhere else can name any file as its icon."""
        real = Path(os.path.realpath(path))
        where = self.portable(real)
        if not is_regular_or_link(real) or not os.access(real, os.R_OK) or self.key_file(real.name):
            return None
        if self.is_never(where.removeprefix("~/")):
            return None
        return real

    def is_excluded(self, rel: str) -> bool:
        name = rel.rsplit("/", 1)[-1]
        if matches(name, self.exclude_names) or self.is_never(rel) or under(rel, self.cleanup_excluded):
            return True
        if self.key_file(name):
            self.key_paths.add(rel)
            return True
        return False

    def is_default(self, rel: str, data: bytes) -> bool:
        if rel.startswith(".config/"):
            shipped = self.env.omarchy / "config" / rel[len(".config/"):]
            if shipped.is_file() and read_bytes(shipped) == data:
                return True
        # a file you emptied is no copy of some other file that happens to be empty
        return bool(data.strip()) and sha256_bytes(data) in self.hashes()

    def transform(self, rel: str, data: bytes) -> tuple[bytes, str]:
        rules = self.drop_lines.get(rel)
        if not rules:
            return data, ""
        text = data.decode(errors="surrogateescape")
        kept, dropped = [], set()
        for line in text.splitlines(keepends=True):
            hit = next((cid for cid, rx in rules if rx.search(line)), None)
            if hit:
                dropped.add(hit)
            else:
                kept.append(line)
        if not dropped:
            return data, ""
        labels = {c["id"]: c.get("label") or c["id"] for c in self.cleanups}
        return "".join(kept).encode(errors="surrogateescape"), "left out: " + "; ".join(sorted(labels[d] for d in dropped))

    def children(self, folder: Path) -> list[Path]:
        """What is in a folder, by name; nothing when it is not there or not ours to read."""
        try:
            return sorted(folder.iterdir(), key=lambda p: p.name)
        except (FileNotFoundError, NotADirectoryError):
            return []
        except OSError as e:
            self.unreadable(e)
            return []

    def walk(self, rel: str):
        """(rel, path) for every file and symlink at or below HOME/rel."""
        base = self.home / rel
        if self.is_excluded(rel):
            return
        if str(base) in self.mounts:
            self.notes.append(f"Skipped ~/{rel}: another file system is mounted there")
            return
        if base.is_symlink() or base.is_file():
            if is_regular_or_link(base):
                yield rel, base
            return
        if not base.is_dir():
            return
        for root, dirs, files in os.walk(base, onerror=self.unreadable):
            root_rel = os.path.relpath(root, self.home)
            files = [n for n in files if is_regular_or_link(Path(root) / n)]
            keep_dirs = []
            for d in sorted(dirs):
                drel = f"{root_rel}/{d}"
                if self.is_excluded(drel):
                    if drel in self.key_paths:
                        self.left_keys.append(drel)
                    continue
                if os.path.join(root, d) in self.mounts:
                    self.notes.append(f"Skipped ~/{drel}: another file system is mounted there")
                    continue
                if (Path(root) / d).is_symlink():
                    yield drel, Path(root) / d
                    continue
                keep_dirs.append(d)
            dirs[:] = keep_dirs
            for name in sorted(files):
                frel = f"{root_rel}/{name}"
                if not self.is_excluded(frel):
                    yield frel, Path(root) / name
                elif frel in self.key_paths:
                    self.left_keys.append(frel)

    def unreadable(self, e: OSError) -> None:
        self.notes.append(f"Left out {self.portable(Path(e.filename))}: {e.strerror}")

    def gather(self, rels, compare_default: bool = True, exclude=()) -> list[Entry]:
        entries, self.left_keys, self.left_links = [], [], []
        for pattern in rels:
            for rel in self.expand(pattern):
                for frel, path in self.walk(rel):
                    if exclude and excluded_path(frel, exclude):
                        continue
                    entry = self.entry_for(frel, path, compare_default)
                    if entry:
                        entries.append(entry)
        return entries

    def expand(self, pattern: str) -> list[str]:
        if not any(ch in pattern for ch in "*?["):
            return [pattern]
        return sorted(os.path.relpath(p, self.home) for p in self.home.glob(pattern))

    def entry_for(self, rel: str, path: Path, compare_default: bool = True) -> Entry | None:
        if path.is_symlink():
            target = os.readlink(path)
            if self.made_by_omarchy(path.parent / target):
                self.identical += 1
                return None
            if not path.exists():
                self.broken.setdefault(os.path.dirname(rel), []).append(os.path.basename(rel))
                return None
            where = self.portable(Path(os.path.realpath(path)))
            if where.startswith("~/") and not under(where[2:], [CURRENT]) \
                    and (self.is_never(where[2:]) or not self.covered(where[2:])):
                self.left_links.append(f"~/{rel} → {where}")
            return Entry(path=f"home/{rel}", src=path, kind="symlink", link=target)
        try:
            size = path.stat().st_size
        except OSError:
            return None
        if not os.access(path, os.R_OK):
            self.notes.append(f"Left out ~/{rel}: not readable")
            return None
        data = None
        note = ""
        if rel in self.drop_lines:
            raw = read_bytes(path) or b""
            data, note = self.transform(rel, raw)
            if not note:
                data = None
        if compare_default and size <= DEFAULT_COMPARE_LIMIT:
            content = data if data is not None else read_bytes(path)
            if content is not None and self.is_default(rel, content):
                self.identical += 1
                return None
        return Entry(path=f"home/{rel}", src=path, data=data, note=note)

    def made_by_omarchy(self, target: Path) -> bool:
        """A link to this is one that every Omarchy makes by itself: to its skills for coding agents
        (it knows its links by the same part of the path), or to an icon drawn in the theme's colors."""
        where = os.path.normpath(target)
        return "/default/agents/skills/" in where or under(self.portable(Path(where)).removeprefix("~/"), DRAWN_ICONS)

    # -- source -----------------------------------------------------------

    def source(self) -> dict:
        look = current_look(self.env)
        return {"hostname": clean(socket.gethostname()), "user": self.env.user, "home": str(self.home),
                "omarchy_version": omarchy_version(self.env), **look, **self.hw}

    # -- Omarchy ------------------------------------------------------------

    def omarchy(self) -> None:
        base = self.home / ".config/omarchy"
        if not base.is_dir():
            self.notes.append("~/.config/omarchy not found")
            return
        cfg = self.rules.get("omarchy", {})
        labels = cfg.get("labels", {})
        skip = set(cfg.get("skip", []))
        machine_keys = {k["file"] for k in self.rules.get("machine_local", {}).get("toml_keys", [])}
        local = set(self.rules.get("machine_local", {}).get("paths", []))
        for child in self.children(base):
            name = child.name
            rel = f".config/omarchy/{name}"
            if name in skip or self.is_excluded(rel):
                continue
            if name == "themes" and child.is_dir():
                self.themes(child)
                continue
            entries = self.gather([rel])
            if not entries:
                continue
            item = Item(id=f"omarchy:{name}", tab="omarchy", section="Configuration",
                        label=name, detail=labels.get(name, ""), entries=entries)
            if rel in machine_keys:
                item.tags.append("hardware-adjusted")
                item.warnings.append("On a different model the bar size is left out; the rest is kept.")
            if rel in local:
                item.tags.append("machine-local")
                item.warnings.append("Restored only on the same model; other machines keep their own.")
            for e in entries:
                if e.note:
                    item.tags.append("cleaned")
                    item.warnings.append(f"{e.path[5:]}: {e.note}")
            self.add(item)

    def themes(self, themes_dir: Path) -> None:
        for theme in self.children(themes_dir):
            if not theme.is_dir():
                continue
            rel = f".config/omarchy/themes/{theme.name}"
            entries = self.gather([rel], compare_default=False)
            if not entries:
                continue
            preview = next((str(theme / n) for n in ("preview.png", "preview.jpg") if (theme / n).is_file()), "")
            backgrounds = len(list((theme / "backgrounds").glob("*"))) if (theme / "backgrounds").is_dir() else 0
            item = Item(id=f"theme:{theme.name}", tab="omarchy", section="Themes",
                        label=theme.name, entries=entries, preview=preview,
                        detail=f"{backgrounds} backgrounds" if backgrounds else "")
            if (theme / ".git").exists():
                item.tags.append("git")
            self.add(item)

    def state(self) -> None:
        cfg = self.rules.get("state", {})
        for rel in cfg.get("paths", []):
            entries = self.gather([rel], compare_default=False)
            if not entries:
                continue
            sub = rel.removeprefix(".local/state/omarchy/")     # the folder there names the item
            name = sub.split("/", 1)[0] if sub != rel else rel.rsplit("/", 1)[-1]
            labels = {"toggles": "Omarchy toggles", "settings": "Omarchy settings (weather location, …)",
                      "theme-backgrounds": "Chosen background for each theme",
                      "defaults": "Default editor", "monitors": "Display settings per monitor",
                      "local-touchpads": "Trackpad settings per device (Trackpad Plus)"}
            item = Item(id=f"state:{name}", tab="omarchy", section="State", label=labels.get(name, name),
                        entries=entries)
            local = self.rules.get("machine_local", {}).get("paths", [])
            here = [e.path[5:] for e in entries if e.path[5:] in local]
            if here and len(here) == len(entries):
                item.tags.append("machine-local")
                item.warnings.append("Restored only on the same model; other machines keep their own.")
            elif here:
                item.tags.append("partly-machine-local")
                item.warnings.append("Only on the same model: " + ", ".join(Path(r).name for r in here))
            self.add(item)
        marker = cfg.get("preinstalls_removed")
        if marker and (self.home / marker).exists():
            self.add(Item(id="flag:preinstalls-removed", tab="omarchy", section="State", kind="flag",
                          label="Preinstalled apps removed",
                          detail="Runs “Remove preinstalls” on the new machine first"))
        src = self.source_info
        theme_bits = [f"theme {src['theme']}" if src.get("theme") else "",
                      f"background {Path(src['background']).name}" if src.get("background") else "",
                      f"font {src['font']}" if src.get("font") else "",
                      f"icons {src['icons']}" if src.get("icons") else ""]
        if any(theme_bits):
            self.add(Item(id="appearance", tab="omarchy", section="Appearance", kind="appearance",
                          label="Active theme, background, font and icons",
                          detail=", ".join(b for b in theme_bits if b)))

    def cleanup_items(self) -> None:
        for c in self.cleanup_defs:
            present = False
            if c.get("file") and (self.home / c["file"]).is_file():
                text = read_text(self.home / c["file"])
                present = any(re.search(p, line) for p in c.get("drop_lines", []) for line in text.splitlines())
            for rel in c.get("exclude", []):
                if (self.home / rel).exists() or (self.home / rel).is_symlink():
                    present = True
            if present:
                self.add(Item(id=f"cleanup:{c['id']}", tab="omarchy", section="Leave out", kind="cleanup",
                              label=c.get("label", c["id"]),
                              detail="Ticked: left out of the transfer. This machine keeps it."))

    # -- Hyprland -----------------------------------------------------------

    def hyprland(self) -> None:
        base = self.home / ".config/hypr"
        if not base.is_dir():
            return
        local = set(self.rules.get("machine_local", {}).get("paths", []))
        for child in self.children(base):
            rel = f".config/hypr/{child.name}"
            if self.is_excluded(rel):
                continue
            entries = self.gather([rel])
            if not entries:
                continue
            item = Item(id=f"hypr:{child.name}", tab="hyprland", section="Changed files",
                        label=child.name, entries=entries)
            if rel in local:
                item.tags.append("machine-local")
                item.warnings.append("Restored only on the same model; other machines keep their own.")
            for e in entries:
                if e.note:
                    item.tags.append("cleaned")
                    item.warnings.append(e.note)
            self.add(item)

    # -- Plugins --------------------------------------------------------------

    def plugins(self) -> None:
        for d in self.children(self.home / ".config/omarchy/plugins"):
            if not d.is_dir():
                continue
            if not (d / "manifest.json").is_file():
                self.notes.append(f"Left out ~/.config/omarchy/plugins/{d.name}: no plugin, it has no manifest.json")
                continue
            meta = load_json(d / "manifest.json")
            pid = str(meta.get("id") or d.name)
            scan = scan_project(d, FolderRules.of(self.rules, whole=True), self.mounts)
            item = Item(id=f"plugin:{d.name}", tab="plugins", section="Shell plugins", kind="plugin",
                        label=str(meta.get("name") or pid), size=scan.size,
                        entries=[Entry(path=f"home/.config/omarchy/plugins/{d.name}", src=d, kind="tree")])
            self.left_behind(item, scan)
            info = {"pluginId": pid, "folder": d.name, "version": str(meta.get("version", "")),
                    "author": str(meta.get("author", ""))}
            if os.path.lexists(d / ".git"):
                state, tags = repo_state(d)
                info.update(state)
                item.tags += tags
                item.warnings += repo_warnings(d)
            else:
                item.tags.append("no-git")
                info["status"] = "Not a git checkout"
            if d.is_symlink():
                item.warnings.append(f"A link to {self.portable(Path(os.path.realpath(d)))} here: it travels as a copy")
            item.data = {**info, "_scan": scan}
            item.detail = " · ".join(x for x in (info.get("version") and f"v{info['version']}", branch_text(info),
                                                info.get("status")) if x)
            self.add(item)

    def plugin_state(self) -> None:
        for ps in self.rules.get("plugin_state", []):
            entries = self.gather(ps.get("paths", []), compare_default=False)
            total, kept, unknown = 0, [], []
            for e in entries:
                if ps.get("redact") == "omarsync" and e.kind == "file":
                    raw = read_bytes(e.src)
                    data, n = omarsync_redact(raw) if raw is not None else (None, 0)
                    if data is None:
                        unknown.append(e.path[5:])
                        continue
                    e.data = data
                    if n:
                        e.note, total = f"{n} secret field(s) removed", total + n
                kept.append(e)
            for rel in unknown:
                self.notes.append(f"Left out ~/{rel}: it is not what was expected, so passwords in it could not be removed")
            if not kept:
                continue
            item = Item(id=f"pluginstate:{ps['plugin']}", tab="plugins", section="Plugin data",
                        label=ps.get("label", ps["plugin"]), entries=kept)
            if ps.get("redact") == "omarsync":
                item.tags.append("redacted")
                item.detail = (f"{total} typed password(s) removed; saved keyring passwords stay here"
                               if total else "Typed passwords are removed if there are any")
            self.add(item)

    # -- Projects ---------------------------------------------------------------

    def projects(self) -> None:
        cfg = self.rules.get("projects", {})
        seen = set()
        for name in cfg.get("roots", []):
            root = self.home / name
            if not root.is_dir() or self.is_never(name):
                continue
            if root.is_symlink() or str(root) in self.mounts:
                self.notes.append(f"~/{name} is not looked through: " + (f"a link to {os.readlink(root)}" if root.is_symlink()
                                                                       else "another file system is mounted there"))
                continue
            info = root.stat()
            if (info.st_dev, info.st_ino) in seen:      # Code and code, where case does not matter
                continue
            seen.add((info.st_dev, info.st_ino))
            section = f"~/{name}"
            if os.path.lexists(root / ".git") or is_bare(root):
                self.add_project(root, root, section)
                continue
            repos = self.find_repos(root, int(cfg.get("depth", 4)))
            for repo in repos:
                self.add_project(repo, root, section)
            loose, holders = [], []
            for child in self.children(root):
                rel = f"{name}/{child.name}"
                if child in repos or self.is_excluded(rel) or str(child) in self.mounts \
                        or child.name in set(cfg.get("dependencies", [])) | set(cfg.get("rebuildable", [])):
                    continue
                if any(child in r.parents for r in repos):
                    holders.append(child.name)
                elif child.is_dir() and not child.is_symlink() and not child.name.startswith("."):
                    self.add_project(child, root, section)
                else:
                    loose.append(rel)
            entries = self.gather(loose, compare_default=False)
            if entries:
                shown = ", ".join(Path(r).name for r in loose[:6]) + (", …" if len(loose) > 6 else "")
                item = self.add(Item(id=f"projectfiles:{name}", tab="projects", section=section, tags=["no-git"],
                                     label=f"Files directly in ~/{name}", detail=shown, entries=entries))
                if item.size > EXTRA_LIMIT:
                    item.default = False
                    item.warnings.append(f"Large ({human(item.size)}): tick it if you need it")
            for h in holders:
                self.notes.append(f"~/{name}/{h}: only the git repositories in it travel")

    def find_repos(self, root: Path, depth: int) -> list[Path]:
        """Git repositories below a folder that is not one itself; nested ones come from scan_project."""
        cfg = self.rules.get("projects", {})
        skip = set(cfg.get("dependencies", [])) | set(cfg.get("rebuildable", []))
        found, todo = [], [(root, 0)]
        while todo:
            folder, level = todo.pop()
            for child in self.children(folder):
                if not child.is_dir() or child.is_symlink() or str(child) in self.mounts or child.name in skip:
                    continue
                if os.path.lexists(child / ".git") or is_bare(child):
                    found.append(child)
                elif level + 1 < depth and not child.name.startswith("."):
                    todo.append((child, level + 1))
        return sorted(found)

    def add_project(self, path: Path, root: Path, section: str, parent: Item | None = None) -> None:
        cfg = self.rules.get("projects", {})
        rel = path.relative_to(self.home).as_posix()
        scan = scan_project(path, FolderRules.of(self.rules), self.mounts)
        is_repo = os.path.lexists(path / ".git")
        if not is_repo and not scan.files and not scan.nested:
            return    # an empty folder
        item = Item(id=f"project:{rel}", tab="projects", section=section, kind="project",
                    label=path.relative_to(root).as_posix() if path != root else path.name,
                    entries=[Entry(path=f"home/{rel}", src=path, kind="project")], size=scan.size)
        if is_repo:
            info, item.tags = repo_state(path)
            item.warnings += repo_warnings(path)
        elif is_bare(path):
            info = {"status": "Bare git repository: travels whole"}
            item.tags += [] if lines(git(path, "remote").stdout) else ["no-remote"]
        else:
            info = {"status": "Not a git repository"}
            item.tags.append("no-git")
        item.data = {**info, "git": is_repo, "_scan": scan}
        self.left_behind(item, scan)
        limit = int(cfg.get("limit_mb", 1024)) * 1024 * 1024 if is_repo else EXTRA_LIMIT
        if scan.size > limit:
            item.default = False
            item.warnings.append(f"Large ({human(scan.size)}): tick it if you need it")
        if parent is not None and not parent.default and not ONLY_HERE.intersection(item.tags):
            item.default = False    # inside an unticked project, often something its build fetched
        item.detail = " · ".join(x for x in (branch_text(info), info.get("status"),
                                            info.get("uncommitted") and f"{info['uncommitted']} uncommitted") if x)
        self.add(item)
        for sub in scan.nested:
            self.add_project(path / sub, root, section, item)

    @staticmethod
    def left_behind(item: Item, scan: ProjectScan) -> None:
        why: dict[str, list] = {}
        for p, reason, size in scan.left_out:
            why.setdefault(reason, []).append(p + (f" ({human(size)})" if size else ""))
        for reason, paths in why.items():
            item.warnings.append(f"Left out, {reason}: " + some(paths))

    # -- Apps ---------------------------------------------------------------

    def base_packages(self) -> tuple[set, set]:
        """What Omarchy installs on a machine like this one, and what it may add for its hardware."""
        inst, apple = self.env.omarchy / "install", self.hw["apple_silicon"]

        def names(*lists) -> set:
            text = "\n".join(read_text(inst / f"omarchy-{name}.packages") for name in lists)
            return {line.split("#", 1)[0].strip() for line in text.splitlines()} - {""}

        if apple and (core := names("base-asahi")):     # the Omarchy for Macs before the official one
            return core, names("other-asahi") or names("other")
        arm = norm_arch(self.hw["arch"]) == "aarch64"
        # since 4.5 Omarchy knows a list for every kind of machine
        said = run(["omarchy-pkg-defaults"], env=dict(os.environ, OMARCHY_PATH=str(self.env.omarchy)))
        core = set(lines(said.stdout)) if said.returncode == 0 else set()
        if not core:
            core = names("base", *(["aarch64"] if arm else []), *(["aarch64-apple"] if apple else []))
            core -= names("x86_64-only") if arm else set()
        return core, names("other", *(["other-aarch64"] if arm else []))

    def packages(self) -> None:
        every = run([PACMAN, "-Qq"])
        installed = set(lines(every.stdout))
        if every.returncode or not installed:   # nothing is known then, not even what was removed
            why = " ".join(lines(every.stderr)[:2]) or "it names none"
            self.notes.append(f"Your packages are not listed, pacman could not read them: {clean(why)}")
            return
        native = set(lines(run([PACMAN, "-Qqen"]).stdout))
        foreign = set(lines(run([PACMAN, "-Qqem"]).stdout))
        core, other = self.base_packages()
        rules = self.rules.get("packages", {})
        base = core | other | set(rules.get("installer", []))
        platform_pats, boot_pats = rules.get("platform", []), boot_patterns(self.rules, self.hw)
        own = sorted(n for n in native | foreign if matches(n, rules.get("omarchy", [])) and n not in base)
        if own:
            self.add(Item(id="omarchy-packages", tab="excluded", section="Left to the new machine", kind="info",
                          label="Omarchy's own packages", detail=" ".join(own) + ": the new machine's Omarchy "
                          "brings its own", default=False, selectable=False, data={"packages": own}))
        boot = sorted(n for n in (native | foreign) - base if matches(n, boot_pats))
        replaced = sorted(n for n in core - installed if matches(n, boot_pats))
        if boot or replaced:
            text = " ".join(boot) or "nothing extra"
            if replaced:
                text += " (instead of Omarchy's " + " ".join(replaced) + ")"
            self.add(Item(id="boot", tab="apps", section="Kernel and boot", kind="boot", label="Kernel and boot loader",
                          detail=f"{text} · never changed automatically: the new machine gets a to-do",
                          tags=["to-do"], data={"packages": boot, "replaced": replaced}))
        user_native = sorted(native - base - set(own) - set(boot))
        user_foreign = sorted(foreign - base - set(own) - set(boot))
        self.user_packages = set(user_native) | set(user_foreign)
        info = self.package_info(user_native + user_foreign)
        for name in user_native + user_foreign:
            aur = name in foreign
            provides = info.get(name, {}).get("provides", [])
            item = Item(id=f"{'aur' if aur else 'pkg'}:{name}", tab="apps",
                        section="Packages from the AUR" if aur else "Packages from the repositories",
                        kind="aur" if aur else "package", label=name,
                        detail=info.get(name, {}).get("description", ""),
                        data={"name": name, **({"provides": provides} if provides else {})})
            item.size = info.get(name, {}).get("size", 0)
            if aur:
                item.tags.append("aur")
            if matches(name, platform_pats):
                item.tags.append("platform")
                item.warnings.append("Hardware-specific: installed only on the same kind of machine.")
            self.add(item)
        for name in unsatisfied(core - installed - set(replaced)):
            self.add(Item(id=f"pkgremove:{name}", tab="apps", section="Omarchy packages you removed",
                          kind="remove-package", label=name, default=False, data={"name": name},
                          detail="Tick to remove it on the new machine as well"))

    def package_info(self, names: list[str]) -> dict:
        if not names:
            return {}
        r = run([PACMAN, "-Qi", "--", *names], env=dict(os.environ, LC_ALL="C"))
        out, cur = {}, {}
        for line in r.stdout.splitlines() + [""]:
            if not line.strip():
                if cur.get("Name"):
                    out[cur["Name"]] = {"description": cur.get("Description", ""),
                                        "size": parse_size(cur.get("Installed Size", "")),
                                        "provides": provided_names(cur.get("Provides", ""))}
                cur = {}
                continue
            if " : " in line and not line.startswith(" "):
                key, _, value = line.partition(" : ")
                cur[key.strip()] = value.strip()
        return out

    def flatpaks(self) -> None:
        if not have(FLATPAK):
            return
        r = run([FLATPAK, "list", "--app", "--columns=application,name,origin"])
        for line in lines(r.stdout):
            app, name, origin = [*line.split("\t"), "", ""][:3]
            if FLATPAK_NAME.fullmatch(app):
                self.add(Item(id=f"flatpak:{app}", tab="apps", section="Flatpak apps", kind="flatpak",
                              label=name or app, detail=app, data={"app": app, "origin": origin or "flathub"}))

    # -- apps installed by hand ------------------------------------------------

    def portable(self, path: Path) -> str:
        """~/… for a path in the home folder, else the path as this machine sees it."""
        for home in (self.home, self.real_home):
            if path.is_relative_to(home):
                return "~/" + path.relative_to(home).as_posix()
        root, text = str(self.env.root).rstrip("/"), str(path)
        return text[len(root):] if root and text.startswith(root + "/") else text

    def hand_program(self, prog: str) -> tuple[Path, Path] | None:
        """(path as written, real file) of a program somebody installed by hand: an
        AppImage or a downloaded program in the home folder, in /opt or in /usr/local."""
        if not prog:
            return None
        if "/" not in prog:
            path = self.home / ".local/bin" / prog
        elif prog.startswith(f"{self.home}/"):
            path = Path(prog)
        elif prog.startswith("/"):
            path = self.env.sys(prog)
        else:
            return None
        if not (path.is_symlink() or path.exists()):
            return None
        real = Path(os.path.realpath(path))
        if elf_info(real) is None and not (real.name.lower().endswith(".appimage") and real.is_file()):
            return None
        where = self.portable(real)
        if where.startswith("~/"):
            rel = where[2:]
            ignore = self.rules.get("handapps", {}).get("ignore", [])
            if any(rel == i or rel.startswith(i.rstrip("/") + "/") for i in ignore) or self.is_never(rel):
                return None
        elif not where.startswith(("/opt/", "/usr/local/")) or self.owned(where):
            return None
        return path, real

    def app_root(self, real: Path) -> Path:
        """The folder that holds a program installed by hand, or the file itself."""
        where = self.portable(real)
        if where.startswith("~/"):
            parts, base = Path(where[2:]).parts, self.home
            depth = 3 if parts[0] == ".local" else 1 if parts[0].startswith(".") else 2
        else:
            top = "/usr/local" if where.startswith("/usr/local/") else "/"
            parts, base, depth = Path(where).relative_to(top).parts, self.env.sys(top), 2
        return base.joinpath(*parts[:depth]) if len(parts) > depth else real

    def recipe_for(self, names: set) -> dict:
        names = {n.lower() for n in names if n}
        for recipe in reversed(self.rules.get("reinstall", [])):   # your own rules come last and win
            if any(fnmatch.fnmatchcase(n, p.lower()) for n in names for p in recipe.get("match", [])):
                return recipe
        return {}

    @staticmethod
    def plan_text(recipe: dict) -> str:
        if not recipe:
            return "no known source: the new machine lists it as a to-do"
        if recipe.get("any") and not recipe.get("aarch64") and not recipe.get("x86_64"):
            return "ARM and x86: " + recipe["any"].get("label", "to-do")
        parts = []
        for arch in ("aarch64", "x86_64"):
            step = recipe.get(arch) or recipe.get("any")
            parts.append(f"{ARCH_LABELS[arch]}: " + (step.get("label", "to-do") if step else "no source known (to-do)"))
        return " · ".join(parts)

    def hand_apps(self) -> None:
        groups: dict[str, dict] = {}

        def group(path: Path, real: Path) -> dict:
            root = self.app_root(real)
            g = groups.setdefault(str(root), {"root": root, "main": real, "launchers": [], "links": {}, "icons": {}, "lost": []})
            if path != real and path.is_symlink():
                at = re.sub("^/bin/", "/usr/bin/", self.portable(path))     # the same folder on Arch
                if in_places(at, LINK_PLACES):
                    g["links"][at] = self.portable(real)
                else:
                    g["lost"].append(at)
            return g

        apps = self.home / ".local/share/applications"
        if apps.is_dir():
            for f in sorted(apps.glob("*.desktop")):
                if self.real_file(f) is None:
                    continue
                fields = desktop_fields(read_text(f))
                found = self.hand_program(exec_program(fields.get("Exec", ""), self.home))
                if not found:
                    continue
                g = group(*found)
                hidden = "true" in (fields.get("NoDisplay", "").lower(), fields.get("Hidden", "").lower())
                g["launchers"].append({"file": f.name, "name": fields.get("Name", f.stem), "hidden": hidden,
                                       "src": self.real_file(f)})
                icon = os.path.normpath(fields.get("Icon", ""))
                if icon.startswith(f"{self.home}/") and icon.lower().endswith(ICON_SUFFIXES):
                    where, real = self.portable(Path(icon)), self.real_file(Path(icon))
                    if real and real.stat().st_size < 2 * MB and not self.covered(where[2:]):
                        g["icons"][where] = real
                self.claimed.add(str(f))
        # programs in the bin folders, also those without a launcher (/usr/local/bin is where
        # a program goes that should win over the package's one in /usr/bin)
        for folder, prefix in ((self.home / ".local/bin", f"{self.home}/.local/bin/"),
                               (self.env.sys("/usr/local/bin"), "/usr/local/bin/")):
            for f in self.children(folder):
                if f.is_dir() and not f.is_symlink():
                    continue
                found = self.hand_program(prefix + f.name)
                if found:
                    group(*found)
                    self.claimed.add(str(f))
        for g in sorted(groups.values(), key=lambda g: str(g["root"])):
            root, main = g["root"], g["main"]
            info = elf_info(main) or {}
            kind = ("appimage" if info.get("appimage") or main.name.lower().endswith(".appimage")
                    else "folder" if root != main else "program")
            visible = [launcher for launcher in g["launchers"] if not launcher["hidden"]]
            bare = re.sub(r"(?i)\.appimage$", "", main.name)
            name = ((visible or g["launchers"] or [{}])[0].get("name")
                    or next((Path(p).name for p in g["links"]), "") or bare)
            names = {name, root.name, main.name, bare} | {Path(p).name for p in g["links"]}
            names |= {Path(x["file"]).stem for x in g["launchers"]} | {x["name"] for x in g["launchers"]}
            recipe = self.recipe_for(names)
            where = self.portable(root)
            if where.startswith("~/"):
                self.app_roots.add(where[2:])
            slug = re.sub(r"[^A-Za-z0-9]+", "-", where).strip("-") + "-" + sha256_bytes(os.fsencode(where))[:6]
            entries, launchers, icons = [], [], []
            for x in g["launchers"]:
                path = f"handapp/{slug}/applications/{x['file']}"
                entries.append(Entry(path=path, src=x["src"]))
                launchers.append({"file": x["file"], "name": x["name"], "hidden": x["hidden"], "entry": path})
            for n, (icon_at, src) in enumerate(sorted(g["icons"].items())):
                path = f"handapp/{slug}/icons/{n}-{src.name}"
                entries.append(Entry(path=path, src=src))
                icons.append({"path": icon_at, "entry": path})
            what = {"appimage": "AppImage", "folder": "Folder", "program": "Program"}[kind]
            offered = any(isinstance(step, dict) and step.keys() & {"github", "aur", "repo", "flatpak"}
                          for step in recipe.values())
            shadows = self.shadowed([where, *g["links"]])
            self.add(Item(id=f"handapp:{where}", tab="apps", section="Apps you installed yourself", kind="handapp",
                          label=name, detail=f"{what} in {where} · {self.plan_text(recipe)}",
                          tags=["reinstall"] if offered else ["to-do"], entries=entries,
                          warnings=[f"Takes the place of {s['path']}" + (f" from the package {s['package']}"
                                                                         if s["package"] else "") for s in shadows]
                          + [f"The link {at} to it does not travel" for at in dict.fromkeys(g["lost"])],
                          data={"name": name, "root": where, "main": self.portable(main), "kind": kind,
                                "arch": info.get("arch", ""), "recipe": recipe, "launchers": launchers, "icons": icons,
                                "links": [{"path": k, "target": v} for k, v in sorted(g["links"].items())],
                                **({"shadows": shadows} if shadows else {})}))

    def shadowed(self, paths) -> list[dict]:
        """Programs in /usr/bin that these entries of /usr/local/bin take the place of
        (it comes first in PATH), with the package each one belongs to."""
        out = []
        for p in paths:
            if p.startswith("/usr/local/bin/"):
                other = f"/usr/bin/{Path(p).name}"
                if os.path.lexists(self.env.sys(other)):
                    r = run([PACMAN, "-Qqo", "--", str(self.env.sys(other))])
                    out.append({"path": other, "package": r.stdout.strip() if r.returncode == 0 else ""})
        return out

    def desktop_entries(self) -> None:
        apps = self.home / ".local/share/applications"
        shipped = {}
        for p in (self.env.omarchy / "applications").glob("*.desktop"):
            shipped[p.name] = sha256_bytes(read_bytes(p) or b"")
        present = set()
        for f in sorted(apps.glob("*.desktop")) if apps.is_dir() else []:
            present.add(f.name)
            if str(f) in self.claimed:
                continue
            src = self.real_file(f)
            data = read_bytes(src) if src else None
            if data is None:
                self.notes.append(f"Left out ~/.local/share/applications/{f.name}: "
                                  + ("a broken link" if f.is_symlink() and not f.exists() else "not a readable launcher"))
                continue
            if f.name in shipped and sha256_bytes(data) == shipped[f.name]:
                continue
            fields = desktop_fields(data.decode(errors="replace"))
            exec_line, name = fields.get("Exec", ""), fields.get("Name") or f.stem
            hidden = "true" in (fields.get("NoDisplay", "").lower(), fields.get("Hidden", "").lower())
            if "appimage" in exec_line.lower():
                self.add(Item(id=f"desktop:{f.name}", tab="apps", section="Not portable", kind="info",
                              label=name, selectable=False, default=False, tags=["not-portable"],
                              detail="AppImage launcher: install the app for the new machine, then it adds its own"))
                continue
            if BROWSER_APP.search(exec_line) or BROWSER_APP.search(f.name):
                self.add(Item(id=f"desktop:{f.name}", tab="apps", section="Not portable", kind="info",
                              label=name, selectable=False, default=False, tags=["not-portable"],
                              detail="Installed from the browser: install it again from there"))
                continue
            if "omarchy-launch-webapp" in exec_line or "omarchy-webapp-handler" in exec_line:
                section = "Web apps"
            elif "xdg-terminal-exec" in exec_line or "omarchy-launch-tui" in exec_line or "$TERMINAL" in exec_line:
                section = "Terminal apps (TUI)"
            elif hidden:
                section = "Hidden launcher entries"
            else:
                section = "Your launchers"
            self.add(Item(id=f"desktop:{f.name}", tab="apps", section=section, kind="files", label=name, detail=f.name,
                          entries=[Entry(path=f"home/.local/share/applications/{f.name}", src=src)]))
        if apps.is_dir() and not (self.home / self.rules.get("state", {}).get("preinstalls_removed", "-")).exists():
            for name in sorted(set(shipped) - present):
                self.add(Item(id=f"desktop-remove:{name}", tab="apps", section="Omarchy launchers you removed",
                              kind="remove-desktop", label=name.removesuffix(".desktop"),
                              detail="Removed on the new machine as well", data={"file": name}))

    def desktop_defaults(self) -> None:
        for d in self.rules.get("desktop", []):
            entries = self.gather(d.get("paths", []), exclude=d.get("exclude", []))
            if not entries:
                continue
            self.add(Item(id=f"desktopcfg:{d['id']}", tab="apps", section="Desktop", label=d.get("label", d["id"]),
                          entries=entries))

    def local_bin(self) -> None:
        for f in self.children(self.home / ".local/bin"):
            rel = f".local/bin/{f.name}"
            if self.is_excluded(rel) or f.is_dir() or str(f) in self.claimed:
                continue
            if f.is_symlink():
                target = os.readlink(f)
                self.add(Item(id=f"bin:{f.name}", tab="apps", section="Not portable", kind="info",
                              label=f.name, selectable=False, default=False, tags=["link"],
                              detail=f"Link to {target}: comes back with whatever installed it"))
                continue
            program = elf_info(f)
            if program:
                appimage = program["appimage"]
                self.add(Item(id=f"bin:{f.name}", tab="apps", section="Not portable", kind="info",
                              label=f.name, selectable=False, default=False, tags=["not-portable"],
                              detail=("AppImage: download the build for the new machine"
                                      if appimage else "Program built for this processor: install it again")))
                continue
            entry = self.entry_for(rel, f)
            if entry:
                self.script_refs(self.add(Item(id=f"bin:{f.name}", tab="apps", section="Your scripts (~/.local/bin)",
                                               label=f.name, entries=[entry])), f)
        # scripts in /usr/local/bin: programs for a processor there are apps you installed yourself
        for f in self.children(self.env.sys("/usr/local/bin")):
            path = f"/usr/local/bin/{f.name}"
            if (str(f) in self.claimed or f.is_symlink() or not f.is_file() or not os.access(f, os.R_OK)
                    or elf_info(f) or self.owned(path)):
                continue
            self.script_refs(self.add(Item(id=f"usrbin:{f.name}", tab="apps", section="Your scripts (/usr/local/bin)",
                                           label=f.name, detail="Your script; installed with sudo",
                                           data={"path": path}, entries=[Entry(path=f"root{path}", src=f)])), f)

    def script_refs(self, item: Item, f: Path) -> None:
        """Points out folders a script uses that do not travel; a wrapper that only starts a
        program from such a folder is dead without it and starts unticked."""
        data = (read_bytes(f) or b"") if item.size <= TEXT_LIMIT else b""
        text = data.decode(errors="replace") if is_text(data) else ""
        starts = "\n".join(l for l in text.splitlines() if l.startswith("#!") or re.match(r"\s*exec\s", l))
        program = "\n".join(re.findall(r"^(?:#!|\s*exec\s+[\"']?)([^\s\"']+)", text, re.M))
        needs = {*self.uncarried_refs(starts), *self.uncarried_refs(program, never=True)}
        missing = sorted({*needs, *self.uncarried_refs(text)})
        if missing:
            item.tags.append("needs-folder")
            item.warnings.append("Uses " + ", ".join(f"~/{m}" for m in missing) + ", which does not travel by default")
        if needs:       # all it does is start something that stays behind
            item.default = False

    def uncarried_refs(self, text: str, never: bool = False) -> list[str]:
        """Folders in the home folder that a script uses and the transfer does not carry by default.
        Caches, runtime state and folders of tools that install themselves again do not count, and
        those that never travel only on request: ~/.ssh is there on every machine."""
        home = re.escape(str(self.home))
        refs = set()
        for m in re.finditer(r'(?:\$HOME|\$\{HOME\}|~|' + home + r')/([^\s"\'`:;|&)(<>$*]+)', text):
            parts = Path(m.group(1)).parts
            depth = 3 if parts[:2] in ((".local", "share"), (".local", "state"), (".local", "opt")) \
                else 2 if parts[0] in (".config", ".local") or not parts[0].startswith(".") else 1
            if len(parts) >= depth:
                refs.add("/".join(parts[:depth]))
        tools = self.rules.get("handapps", {}).get("ignore", [])
        out = []
        for rel in sorted(refs):
            if rel.startswith((".cache/", ".local/state/")) or rel == ".cache":
                continue
            if any(rel == t or rel.startswith(t.rstrip("/") + "/") for t in tools):
                continue
            if (self.home / rel).exists() and (self.is_never(rel) if never else not self.covered(rel)):
                out.append(rel)
        return out

    def units(self) -> None:
        if not have(SYSTEMCTL):
            return
        custom = {}
        for f in self.children(self.home / ".config/systemd/user"):
            if UNIT_NAME.fullmatch(f.name) and not f.is_dir():
                src = self.real_file(f)
                if src:
                    custom[f.name] = src
                elif os.path.realpath(f) != "/dev/null":        # masked: a service switched off for good
                    self.notes.append(f"Left out ~/.config/systemd/user/{f.name}: a broken link or not readable")
        enabled = self.enabled_units("--user")
        for name, f in custom.items():
            entries = self.gather([f".config/systemd/user/{name}.d"], compare_default=False)
            entries.insert(0, Entry(path=f"home/.config/systemd/user/{name}", src=f))
            self.add(Item(id=f"unit:{name}", tab="apps", section="Your background services", kind="user-unit",
                          label=name, entries=entries, data={"unit": name, "enabled": name in enabled},
                          detail="enabled" if name in enabled else "not enabled"))
        if not self.user_packages:
            return
        # the units Omarchy enables itself on its first login
        first_run = read_text(self.env.omarchy / "install/user/first-run/enable-user-units.sh")
        omarchys = set(re.findall(r"[\w@.-]+\.(?:service|timer|socket|path)\b", first_run))
        for name in sorted(enabled - set(custom) - omarchys):
            owner, state = self.unit_owner(["--user"], name)
            if owner in self.user_packages:
                self.unit_item(Item(id=f"userunit:{name}", tab="apps", section="Services from your packages",
                                    kind="user-unit", label=name, detail=f"user service from {owner}",
                                    data={"unit": name, "enabled": True, "package": owner}), state)
        for name in sorted(self.enabled_units()):
            owner, state = self.unit_owner([], name)
            if owner in self.user_packages:
                self.unit_item(Item(id=f"sysunit:{name}", tab="apps", section="Services from your packages",
                                    kind="system-unit", label=name, detail=f"system service from {owner}",
                                    data={"unit": name, "package": owner}), state)

    @staticmethod
    def enabled_units(*scope) -> set:
        r = run([SYSTEMCTL, *scope, "list-unit-files", "--state=enabled", "--no-legend", "--no-pager"])
        return {name for name in (line.split()[0] for line in lines(r.stdout)) if UNIT_NAME.fullmatch(name)}

    def unit_owner(self, scope: list, name: str) -> tuple[str, str]:
        """The package a unit comes from, and its state here (active, failed, …)."""
        r = run([SYSTEMCTL, *scope, "show", "-p", "FragmentPath", "-p", "ActiveState", "--", name])
        props = dict(line.split("=", 1) for line in r.stdout.splitlines() if "=" in line)
        path, state = props.get("FragmentPath", ""), props.get("ActiveState", "")
        if not path.startswith("/usr/"):
            return "", state
        o = run([PACMAN, "-Qqo", "--", path])
        return (o.stdout.strip() if o.returncode == 0 else ""), state

    def unit_item(self, item: Item, state: str) -> None:
        """A service that fails here would fail on the new machine too: it starts unticked."""
        if state == "failed":
            item.default = False
            item.warnings.append("Failed on this machine, so it starts unticked: it may need settings "
                                 "that do not travel")
        self.add(item)

    # -- settings of your packages ---------------------------------------------

    def package_config(self) -> None:
        """Files in /etc that belong to the packages you installed: config files you changed
        (pacman keeps their original checksum) and files you added to the package's folder
        /etc/<name> that no package owns, such as Samba's smb.conf. Without them a service
        of the package starts on the new machine without its settings."""
        if not self.user_packages:
            return
        provides = {it.data["name"]: it.data.get("provides", []) for it in self.items if it.kind in ("package", "aur")}
        for d in self.children(self.env.sys("/var/lib/pacman/local")):
            name = d.name.rsplit("-", 2)[0]      # <name>-<version>-<release>
            if name not in self.user_packages or not (d / "files").is_file():
                continue
            files, backup = pacman_db_files(read_text(d / "files"))
            found: dict[str, str] = {}
            for path, md5 in sorted(backup.items()):
                data = read_bytes(self.env.sys(path)) if self.etc_file(path) else None
                if data is not None and is_text(data) and hashlib.md5(data, usedforsecurity=False).hexdigest() != md5:
                    found[path] = f"changed by you from the version of {name}"
            folders = {name, re.sub(r"-(?:bin|git)$", "", name), *provides.get(name, [])}
            seen = 0
            for folder in sorted(folders):
                base = self.env.sys(f"/etc/{folder}")
                if not base.is_dir() or base.is_symlink():
                    continue
                for root, dirs, names in os.walk(base):
                    here = "/" + Path(root).relative_to(self.env.root).as_posix()
                    dirs[:] = sorted(d for d in dirs if not self.is_never(f"{here}/{d}"))
                    for n in sorted(names):
                        seen += 1
                        if seen > PACKAGE_CONFIG_FILES:
                            break
                        p = Path(root) / n
                        path = "/" + p.relative_to(self.env.root).as_posix()
                        if path in files or path in found or not self.etc_file(path):
                            continue
                        try:
                            if p.stat().st_size > DEFAULT_COMPARE_LIMIT:
                                continue
                        except OSError:
                            continue
                        data = read_bytes(p)
                        if data is not None and is_text(data) and not self.owned(path):
                            found[path] = f"added for {name}: no package owns it"
            for path, why in sorted(found.items()):
                if f"etc:{path}" in self.etc_listed:
                    continue
                self.etc_listed.add(f"etc:{path}")
                self.add(Item(id=f"etc:{path}", tab="system", section="Settings of your packages", kind="etc",
                              label=path, detail=why[:1].upper() + why[1:], data={"path": path, "package": name},
                              entries=[Entry(path=f"root{path}", src=self.env.sys(path))]))

    def etc_file(self, path: str) -> bool:
        """A regular file in /etc that may travel: no link, no key, nothing about accounts or rights,
        and nothing Omarchy writes itself."""
        return (path.startswith("/etc/") and os.path.normpath(path) == path and self.env.sys(path).is_file()
                and not self.env.sys(path).is_symlink() and not self.key_file(Path(path).name)
                and not self.is_never(path) and not matches(path, self.rules.get("system", {}).get("omarchy", [])))

    def groups(self) -> None:
        try:
            own = pwd.getpwnam(self.env.user).pw_gid
            ids = set(os.getgrouplist(self.env.user, own)) - {own}
        except (KeyError, OSError):
            return
        names = []
        for i in ids:
            with contextlib.suppress(KeyError):     # one without a name
                names.append(grp.getgrgid(i).gr_name)
        for g in sorted(names):
            self.add(Item(id=f"group:{g}", tab="apps", section="Groups", kind="group", label=g,
                          detail="Added on the new machine if the group exists there", data={"group": g}))

    # -- Settings -----------------------------------------------------------

    def apps(self) -> None:
        for a in self.rules.get("apps", []):
            entries = self.gather(a.get("paths", []), exclude=a.get("exclude", []))
            if not entries:
                continue
            item = Item(id=f"app:{a['id']}", tab="settings", section="App settings", label=a.get("label", a["id"]),
                        entries=entries, data={"after": a["after"]} if a.get("after") else {})
            if a.get("todo"):
                item.data["todo"] = [str(t) for t in a["todo"]]
            if a.get("scan") == "drop":
                item.data["_drop"] = True
            for e in entries:
                if e.note:
                    item.warnings.append(e.note)
            self.add(item)
            if a.get("scan") == "drop" and item.size > AGENT_LIMIT:
                item.default = False
                item.warnings.append(f"Large ({human(item.size)}): tick it if you need it")
        code = vs_code()
        if code:
            r = run([code, "--list-extensions"], timeout=60)
            exts = [x for x in lines(r.stdout) if EXTENSION_NAME.fullmatch(x)] if r.returncode == 0 else []
            if exts:
                self.add(Item(id="vscode:extensions", tab="settings", section="App settings", kind="vscode-extensions",
                              label="VS Code extensions", detail=f"{len(exts)} extensions",
                              data={"extensions": exts}))

    def covered(self, rel: str) -> bool:
        paths = [".config/omarchy", ".config/hypr", ".local/share/applications", ".local/bin",
                 ".config/systemd/user"]
        for group in ("apps", "desktop", "plugin_state"):
            for a in self.rules.get(group, []):
                paths += a.get("paths", [])
        paths += self.rules.get("state", {}).get("paths", [])
        paths += self.rules.get("projects", {}).get("roots", [])
        if self.is_never(rel):
            return True
        parts = rel.split("/")
        for p in paths:
            pattern = p.strip("/").split("/")
            if pattern == [""]:
                continue
            # the same path, inside it, or a folder above it (patterns may hold * per part)
            n = min(len(parts), len(pattern))
            if all(fnmatch.fnmatchcase(a, b) for a, b in zip(parts[:n], pattern[:n])):
                return True
        return False

    def not_captured(self) -> None:
        ignore = self.rules.get("not_captured", {}).get("ignore", [])
        candidates = [f".config/{p.name}" for p in self.children(self.home / ".config")]
        candidates += [p.name for p in self.children(self.home) if p.name.startswith(".")]
        for rel in candidates:
            if matches(rel, ignore) or self.covered(rel) or self.is_excluded(rel) or rel in self.app_roots:
                continue
            path = self.home / rel
            if str(path) in self.mounts:
                continue
            if self.holds_login(path):
                self.logins.append(rel)
                continue
            size, capped = tree_size(path, mounts=self.mounts)
            shown = ("more than " if capped else "") + human(size)
            if capped or size > EXTRA_LIMIT:
                self.add(Item(id=f"extra:{rel}", tab="settings", section="Not captured", label=f"~/{rel}",
                              default=False, selectable=False, size=size, tags=["too-large"],
                              detail=f"{shown} · too large for the transfer file: copy it yourself if you need it"))
                continue
            entries = self.gather([rel], compare_default=False)
            if not entries:
                continue    # empty, or only junk and key files
            self.add(Item(id=f"extra:{rel}", tab="settings", section="Not captured", label=f"~/{rel}",
                          default=False, size=size, detail=f"{shown} · tick to carry it as is", entries=entries))

    def holds_login(self, folder: Path) -> bool:
        """The data of a browser, or of an app built on one: cookies, saved logins, web storage."""
        for root, dirs, files in os.walk(folder):
            if LOGIN_FILES.intersection(dirs) or LOGIN_FILES.intersection(files):
                return True
            level = root[len(str(folder)):].count("/")
            dirs[:] = [] if level >= 3 else [d for d in dirs if os.path.join(root, d) not in self.mounts]
        return False

    # -- System -------------------------------------------------------------

    def system(self) -> None:
        sysrules = self.rules.get("system", {})
        known = {k["path"]: k for k in sysrules.get("known", [])}
        candidates = set(known)
        for d in sysrules.get("scan", []):
            candidates |= {f"{d.rstrip('/')}/{f.name}" for f in self.children(self.env.sys(d))}
        for path in sorted(p for p in candidates if self.etc_file(p)):
            if matches(Path(path).name, self.exclude_names) or f"etc:{path}" in self.etc_listed:
                continue
            if path not in known and self.owned(path):
                continue
            self.etc_listed.add(f"etc:{path}")
            local, k = self.env.sys(path), known.get(path, {})
            item = Item(id=f"etc:{path}", tab="system", section="System files", kind="etc",
                        label=path, default=path in known,
                        detail=k.get("label", "Not owned by any package"),
                        data={"path": path, "when": k.get("when", "")})
            if os.access(local, os.R_OK):
                item.entries = [Entry(path=f"root{path}", src=local)]
            else:
                item.selectable = False
                item.default = False
                item.warnings.append("Only root can read it")
            if k.get("when"):
                item.tags.append(k["when"])
            self.add(item)
        cmdline = read_text(self.env.sys("/proc/cmdline")).split()
        for k in self.rules.get("kernel", {}).get("known", []):
            if k["param"] in cmdline:
                self.add(Item(id=f"kernel:{k['param']}", tab="system", section="Kernel parameters", kind="kernel",
                              label=k["param"], tags=["to-do", k.get("when", "")],
                              detail=f"{k.get('label', '')} · never changed automatically: the new machine gets a to-do",
                              data={"param": k["param"], "label": k.get("label", ""), "when": k.get("when", "")}))

    def owned(self, path: str) -> bool:
        return run([PACMAN, "-Qqo", "--", str(self.env.sys(path))]).returncode == 0

    # -- Excluded -----------------------------------------------------------

    def excluded(self) -> None:
        shown = set()
        own = {n.get("reason", "") for n in self.rules.get("never", []) if n.get("own")}
        for pattern, reason in [*self.never, *((r, "Login data of an app") for r in self.logins)]:
            if pattern.startswith("/"):
                found = [pattern] if os.path.lexists(self.env.sys(pattern)) else []
            else:
                found = [r for r in self.expand(pattern) if os.path.lexists(self.home / r)
                         and (self.is_never(r) or r in self.logins)]
            for path in found:
                if path not in shown:
                    shown.add(path)
                    self.add(Item(id=f"never:{path}", tab="excluded", section="Never carried", kind="never",
                                  label=path if path.startswith("/") else f"~/{path}", detail=reason,
                                  default=False, selectable=False,
                                  data={"path": path, "reason": reason, "own": reason in own}))

    # -- Secrets ------------------------------------------------------------

    def scan_secrets(self) -> None:
        """Checks what would go into the file: the ticked items (unticked ones are checked once ticked)."""
        todo = [it for it in self.items if it.entries and (self.selection.selected(it) if self.selection else it.default)]
        for n, item in enumerate(todo, 1):
            self.out.progress(n, len(todo), f"secrets: {item.label}")
            item.data["_scanned"] = True
            kept = [e for e in item.entries if self.scan_entry(item, e)]
            if len(kept) != len(item.entries):
                item.entries = kept
                item.size = sum(self._entry_size(e) for e in kept)

    def allowed(self, path: str) -> bool:
        rel = path[5:] if path.startswith("home/") else path
        return matches(rel, self.secret_allow)

    def scan_entry(self, item: Item, e: Entry) -> bool:
        """Looks for secrets in one file or folder of an item. False: it stays behind.

        A secret in a settings file blocks the export. Conversations of coding agents talk about
        passwords all the time, so there only hard evidence counts: tokens, keys and passwords in
        URLs are replaced by <hidden>, and a file with a private key stays behind."""
        if e.kind in ("tree", "project"):
            self.scan_folder(item, e)
            return True
        e.allowed = self.allowed(e.path)
        if e.kind != "file" or e.allowed:
            return True
        shown = shown_path(e.path)
        e.seen = file_id(e.src)
        data, why = (e.data, "") if e.data is not None else file_data(e.src)
        if item.data.get("_drop"):
            new, kinds, why = without_secrets(data) if data is not None else (None, [], why)
            if new is None:
                item.warnings.append(f"Left out: {shown} ({why})")
                return False
            if kinds:
                e.data, e.note = new, ", ".join(kinds) + " replaced with <hidden>"
                item.warnings.append(f"{shown}: {e.note}")
        elif data is None:
            item.warnings.append(f"Not looked at for secrets: {shown} ({why})")
        else:
            item.secrets += [{"file": shown, "line": line, "kind": kind} for kind, line in look(e.path, data)]
        return True

    def scan_folder(self, item: Item, e: Entry) -> None:
        """A project or a plugin. A token in a remote URL blocks. What git does not track (in a
        folder without git: everything), such as an agent's notes or a mirror of its conversations,
        travels like the conversations of coding agents: with <hidden> instead of tokens, keys and
        passwords in URLs, and without files that hold a private key. In files git tracks they are
        only pointed out: their history is in .git anyway, and a change would show up in git.
        Files and links that name this home folder are noted: the copy keeps them as they are, and
        another home folder lists them as a to-do. Records (.jsonl, .log) do not count: they tell
        what happened."""
        home = home_pattern(str(self.home))
        scan, shown = item.data["_scan"], shown_path(e.path)
        for rel in git_configs(e.src, scan.gits):
            data = read_bytes(e.src / rel) or b""
            if not self.allowed(f"{e.path}/{rel}"):
                item.secrets += [{"file": f"{shown}/{rel}", "line": line, "kind": k} for k, line in scan_bytes(data, STRICT)]
            if home.search(data):
                scan.home_refs.append(rel)
        kept, hidden, kinds, known, unchecked = [], [], set(), [], []
        for rel in (f"{g}/{name}" for g in scan.gits for name in ("logs/HEAD", "FETCH_HEAD")):   # older gits note whole addresses
            known += [f"{rel}:{line} ({kind})" for kind, line in scan_bytes(read_bytes(e.src / rel) or b"", (*TOKENS, URL_PASSWORD))]
        for rel in scan.files if not scan.bare else ():
            p = e.src / rel
            if p.is_symlink():
                if home.search(os.fsencode(os.readlink(p))):
                    scan.home_refs.append(rel)
                kept.append(rel)
                continue
            data, why = file_data(p)
            if rel in scan.tracked:
                known += [f"{rel}:{line} ({kind})" for kind, line in scan_bytes(data or b"", (PRIVATE_KEY, *TOKENS))]
            elif not self.allowed(f"{e.path}/{rel}"):
                new, found, why = without_secrets(data) if data is not None else (None, [], why)
                if new is None and (data is not None or rel.endswith(RECORD_SUFFIXES)):
                    item.warnings.append(f"Left out: {shown}/{rel} ({why})")
                    scan.dropped.append(rel)
                    continue
                if new is None:
                    unchecked.append(rel)
                elif is_text(new):
                    scan.clean.append(rel)
                if found:
                    hidden.append(rel)
                    kinds.update(found)
            if data and not rel.endswith(RECORD_SUFFIXES) and home.search(data):
                scan.home_refs.append(rel)
            kept.append(rel)
        scan.files = kept if not scan.bare else scan.files
        if hidden:
            item.warnings.append(f"{', '.join(sorted(kinds))} replaced with <hidden> in {count(len(hidden), 'file')}"
                                 + (" git does not track" if scan.gits else "") + ": " + some(hidden, 3))
        if known:
            item.warnings.append("Travels because git has it, look before you pass the file on: " + some(known, 3))
        if unchecked:
            item.warnings.append("Not looked at for secrets (too large to check): " + some(unchecked, 3))
        scan.home_refs.sort(key=lambda r: (r.count("/"), r.lower()))    # CLAUDE.md before notes/x/y.md
        if scan.home_refs:
            n = len(scan.home_refs)
            item.warnings.append(f"{count(n, 'file')} name{'' if n != 1 else 's'} {self.home}: "
                                 "copied unchanged, a machine with another user name lists them as a to-do")

    # -- run ----------------------------------------------------------------

    def collect(self) -> "Inventory":
        steps = [self.omarchy, self.state, self.cleanup_items, self.hyprland, self.plugins, self.plugin_state,
                 self.projects, self.packages, self.flatpaks, self.hand_apps, self.desktop_entries, self.desktop_defaults,
                 self.local_bin, self.units, self.package_config, self.groups, self.apps, self.not_captured,
                 self.system, self.excluded, self.scan_secrets]
        self.source_info = self.source()
        names = {"omarchy": "Omarchy settings", "state": "Omarchy state", "cleanup_items": "leftovers",
                 "hyprland": "Hyprland", "plugins": "plugins", "plugin_state": "plugin data", "projects": "projects",
                 "packages": "packages", "flatpaks": "Flatpak apps", "hand_apps": "apps you installed",
                 "desktop_entries": "launchers",
                 "desktop_defaults": "desktop settings", "local_bin": "your scripts", "units": "services",
                 "package_config": "settings of your packages", "groups": "groups", "apps": "app settings",
                 "not_captured": "other folders", "system": "system files", "excluded": "what never travels",
                 "scan_secrets": "secrets"}
        for i, step in enumerate(steps):
            self.out.progress(i, len(steps), names.get(step.__name__, step.__name__))
            step()
        self.out.progress(len(steps), len(steps), "done")
        if self.key_paths:
            self.notes.append("Left out, looks like a key or a login: " + some((f"~/{r}" for r in sorted(self.key_paths)), 20))
        for folder, names in sorted(self.broken.items()):
            self.notes.append(f"Left out {count(len(names), 'broken link')} in ~/{folder}: {some(names)}")
        return Inventory(source=self.source_info, items=self.items, notes=self.notes,
                         identical=self.identical, rules=self.rules)


def pacman_db_files(text: str) -> tuple[set, dict]:
    """The paths of a package (from its `files` entry in pacman's local database) and its
    config files with the checksum of the version it shipped."""
    files, backup, section = set(), {}, ""
    for line in text.splitlines():
        if line.startswith("%") and line.endswith("%"):
            section = line
        elif line and section == "%FILES%":
            files.add("/" + line.rstrip("/"))
        elif line and section == "%BACKUP%" and "\t" in line:
            path, md5 = line.rsplit("\t", 1)
            backup["/" + path] = md5
    return files, backup


def provided_names(text: str) -> list[str]:
    """The package names in a Provides field of `pacman -Qi`, without versions and libraries."""
    out = []
    for word in text.split():
        name = re.split(r"[<>=]", word, maxsplit=1)[0]
        if name != "None" and ".so" not in name and PACKAGE_NAME.fullmatch(name):
            out.append(name)
    return out


def unsatisfied(names) -> list[str]:
    """The ones of these packages (or of foo<2) that are not installed, and that no installed
    package stands in for."""
    names = sorted(names)
    r = run([PACMAN, "-T", "--", *names]) if names else None
    if r is None or r.returncode not in (0, 127):       # 127: there are some, and it names them
        return names
    missing = set(lines(r.stdout))
    return [n for n in names if n in missing]


def parse_size(text: str) -> int:
    m = re.match(r"([\d.,]+)\s*([KMGT]?i?B)", text.replace(",", "."))
    if not m:
        return 0
    factor = {"B": 1, "KiB": 1024, "MiB": 1024 ** 2, "GiB": 1024 ** 3, "TiB": 1024 ** 4,
              "KB": 1000, "MB": 1000 ** 2, "GB": 1000 ** 3}.get(m.group(2), 1)
    try:
        return int(float(m.group(1)) * factor)
    except ValueError:
        return 0


@dataclass
class Inventory:
    source: dict
    items: list
    notes: list
    identical: int
    rules: dict

    def to_json(self, selection: "Selection | None" = None) -> dict:
        items = []
        for it in self.items:
            d = it.public()
            d["selected"] = selection.selected(it) if selection else it.default
            items.append(d)
        return {
            "tool": NAME, "version": VERSION, "format": FORMAT,
            "source": self.source,
            "tabs": [{"id": t, "label": l} for t, l in TABS],
            "items": items, "notes": self.notes, "identical": self.identical,
            "selection": {"on": sorted(selection.on), "off": sorted(selection.off)} if selection else {"on": [], "off": []},
        }


# ---------------------------------------------------------------------------
# Selection
# ---------------------------------------------------------------------------

@dataclass
class Selection:
    on: set = field(default_factory=set)
    off: set = field(default_factory=set)

    def selected(self, item: Item) -> bool:
        if not item.selectable:
            return False
        if item.id in self.on:
            return True
        if item.id in self.off:
            return False
        return item.default

    @classmethod
    def load(cls, path: Path) -> "Selection":
        return cls.of(load_json(path))

    @classmethod
    def of(cls, data: dict) -> "Selection":
        def ids(key: str) -> set:
            value = data.get(key)
            return {str(x) for x in value} if isinstance(value, list) else set()
        return cls(on=ids("on"), off=ids("off"))

    def save(self, path: Path) -> None:
        data = {"version": 1, "on": sorted(self.on), "off": sorted(self.off)}
        atomic_write(path, (json.dumps(data, indent=2) + "\n").encode())


def selection_path(env: Env) -> Path:
    return env.home / ".config" / NAME / "selection.json"


# ---------------------------------------------------------------------------
# Projects and plugins: folders that travel whole
# ---------------------------------------------------------------------------

def shown_path(path: str) -> str:
    """A path of the transfer file as the person knows it."""
    return path[5:] if path.startswith("home/") else path.removeprefix("root")


def file_id(path: Path | None) -> tuple:
    """What changes when a file is written to."""
    try:
        s = os.stat(path) if path is not None else None
    except OSError:
        s = None
    return (s.st_ino, s.st_size, s.st_mtime_ns, s.st_ctime_ns) if s else ()


def branch_text(info: dict) -> str:
    if info.get("detached"):
        return f"detached at {info['head']}"
    return f"branch {info['branch']}" if info.get("branch") else ""


def is_bare(path: Path) -> bool:
    """A git repository without a working tree."""
    return (path / "HEAD").is_file() and (path / "objects").is_dir() and (path / "refs").is_dir()


def repo_state(path: Path) -> tuple[dict, list]:
    """Branch, commit, remotes and unsaved work of a git checkout, and the tags that sum it up."""
    status = git(path, "status", "--porcelain", "--ignore-submodules=all")
    if status.returncode != 0:
        why = (lines(status.stderr) or ["no reason given"])[0].removeprefix("fatal: ")
        return {"status": f"git cannot read it: {why}", "unreadable": True}, ["no-remote"]
    info, tags = {}, []
    info["head"] = git(path, "rev-parse", "--short", "-q", "--verify", "HEAD").stdout.strip()
    info["branch"] = git(path, "symbolic-ref", "--short", "-q", "HEAD").stdout.strip()
    if not info["branch"] and info["head"]:
        info["detached"] = True
    remotes = lines(git(path, "remote").stdout)
    info["remotes"] = remotes
    if not info["head"]:
        tags.append("no-remote")
        info["status"] = "No commits yet: this machine has the only copy"
    elif not remotes:
        tags.append("no-remote")
        info["status"] = "No remote: this machine has the only copy"
    else:       # every branch counts, and so do stashes: they exist nowhere else either
        ahead = git(path, "rev-list", "--count", "HEAD", "--branches", "--not", "--remotes", *fetched_tags(path)).stdout.strip()
        info["unpushed"] = int(ahead) if ahead.isdigit() else -1
        if info["unpushed"]:
            tags.append("local-commits")
            info["status"] = (f"{count(info['unpushed'], 'local commit')} beyond its remote" if info["unpushed"] > 0
                              else "git cannot compare it with its remote")
        else:
            tags.append("upstream")
            info["status"] = "Matches its remote"
    stashes = len(lines(git(path, "stash", "list", "--format=%H").stdout))
    if stashes:
        tags.append("stash")
        info["status"] += f", {stashes} stash{'es' if stashes != 1 else ''}"
    dirty = status.stdout.strip()
    if dirty:
        tags.append("uncommitted")
        info["uncommitted"] = len(dirty.splitlines())
    return info, tags


def fetched_tags(repo: Path) -> list[str]:
    """The tags a repository is set up to fetch by name, as after `git clone --depth 1 --branch v1.0`:
    its remote has what they stand for. Any other tag may exist only here."""
    refs = [line.rpartition(":")[2] for line in lines(git(repo, "config", "--get-regexp", r"^remote\..*\.fetch$").stdout)]
    return [r for r in refs if r.startswith("refs/tags/") and git(repo, "rev-parse", "-q", "--verify", r).returncode == 0]


def repo_warnings(repo: Path) -> list[str]:
    """What the copy of a repository would lack because git keeps it somewhere else."""
    git_dir = repo / ".git"
    if git_dir.is_symlink():
        return [f"Its .git is a link to {os.readlink(git_dir)}: the history travels only if that folder does"]
    if git_dir.is_file():
        where = read_text(git_dir).strip().removeprefix("gitdir:").strip()
        if "/modules/" in where:
            return ["A submodule: its history is in the repository around it, so that one has to travel as well"]
        return [f"A linked worktree: its history is in {where}, so that repository has to travel as well"] if where else []
    if read_text(git_dir / "objects/info/alternates").strip():
        return ["It borrows history from another repository, so its copy is not complete: "
                "run `git repack -a -d` and delete .git/objects/info/alternates first"]
    return []


def git_list(repo: Path, *args) -> set | None:
    """The paths `git ls-files` prints, relative to the repository; None when git cannot tell."""
    r = git(repo, "ls-files", "-z", *args)
    return set(filter(None, r.stdout.split("\0"))) if r.returncode == 0 else None


def git_refs(repo: Path) -> bytes:
    """Where HEAD, the branches, the tags and the stash point: equal in two copies of a repository."""
    head = git(repo, "rev-parse", "-q", "--symbolic-full-name", "HEAD").stdout + git(repo, "rev-parse", "-q", "--verify", "HEAD").stdout
    refs = git(repo, "for-each-ref", "--format=%(objectname) %(refname)", "refs/heads", "refs/tags", "refs/stash").stdout
    return (head + refs).encode(errors="surrogateescape")


def git_configs(path: Path, git_dirs) -> list[str]:
    """The settings files of the repositories in a folder: a remote URL in them can hold a token."""
    out = ["config"] if is_bare(path) else []
    for g in git_dirs:
        out += [f"{g}/{n}" for n in ("config", "config.worktree") if (path / g / n).is_file()]
        for sub, name in (("modules", "config"), ("worktrees", "config.worktree")):
            out += [p.relative_to(path).as_posix() for p in sorted((path / g / sub).rglob(name)) if p.is_file()]
    return out


@dataclass(frozen=True)
class FolderRules:
    """What stays behind when a folder travels, by the names of files and folders in it."""
    junk: tuple = ()
    keys: tuple = ()
    dependencies: tuple = ()
    rebuildable: tuple = ()
    whole: bool = False     # a plugin: with the repositories in it and with what a build made

    @classmethod
    def of(cls, rules: dict, whole: bool = False) -> "FolderRules":
        keys = tuple(rules.get("secrets", {}).get("names", []))
        if whole:
            return cls(tuple(rules.get("omarchy", {}).get("exclude", [])), keys, whole=True)
        p = rules.get("projects", {})
        return cls(tuple(p.get("junk", [])), keys, tuple(p.get("dependencies", [])), tuple(p.get("rebuildable", [])))


@dataclass
class ProjectScan:
    files: list = field(default_factory=list)      # files and links that travel, besides what is in `gits`
    size: int = 0                                  # their bytes plus those of `gits`
    left_out: list = field(default_factory=list)   # (path, why, bytes)
    nested: list = field(default_factory=list)     # repositories inside: projects of their own
    gits: list = field(default_factory=list)       # .git folders: they travel as they are
    tracked: set = field(default_factory=set)      # files git tracks: they travel whatever they are called
    bare: bool = False                             # a repository without a working tree: all of it travels
    dropped: list = field(default_factory=list)    # files that stay behind after a look at them
    home_refs: list = field(default_factory=list)  # files and links that name the home folder
    clean: list = field(default_factory=list)      # text files git does not track: packed with <hidden>


def scan_project(path: Path, rules: FolderRules, mounts=frozenset(), sizes: bool = True) -> ProjectScan:
    """What the copy of a folder holds. A git repository travels with its .git and with every file
    git tracks: without one of them it would look as if you had deleted it. What a build or an
    install makes again stays behind when git ignores it: dependency and build folders, and
    programs built for this processor. Outside git only dependency folders do."""
    scan = ProjectScan(bare=is_bare(path))
    ignored: set = set()
    folders: set = set()        # folders with a file in them that git tracks
    is_repo = os.path.lexists(path / ".git")

    def unreadable(e: OSError) -> None:
        scan.left_out.append((os.path.relpath(e.filename, path), "not readable", 0))

    for root, dirs, names in os.walk(path, onerror=unreadable):
        prefix = "" if root == str(path) else os.path.relpath(root, path) + "/"
        if (not prefix or rules.whole) and not scan.bare and (".git" in dirs or ".git" in names):
            for rel in git_list(Path(root)) or ():
                scan.tracked.add(prefix + rel)
                parent = (prefix + rel).rpartition("/")[0]
                while parent and parent not in folders:
                    folders.add(parent)
                    parent = parent.rpartition("/")[0]
            ignored |= {prefix + rel for rel in git_list(Path(root), "--others", "--ignored", "--exclude-standard",
                                                         "--directory") or ()}
            if ".git" in dirs and not os.path.islink(os.path.join(root, ".git")):
                scan.gits.append(prefix + ".git")
                dirs.remove(".git")
        keep = []
        for d in sorted(dirs):
            full, rel = os.path.join(root, d), prefix + d
            if scan.bare and not os.path.islink(full):
                keep.append(d)
            elif matches(d, rules.junk) and rel not in folders:
                continue
            elif os.path.islink(full):
                scan.files.append(rel)
            elif full in mounts:
                scan.left_out.append((rel, "another file system is mounted there", 0))
            elif not rules.whole and (os.path.lexists(os.path.join(full, ".git")) or is_bare(Path(full))):
                scan.nested.append(rel)
            elif (d in rules.dependencies and (not is_repo or rel + "/" in ignored)) \
                    or (d in rules.rebuildable and rel + "/" in ignored):
                scan.left_out.append((rel, "made again by a build or an install", 0))
            else:
                keep.append(d)
        dirs[:] = keep
        for n in sorted(names):
            full, rel = os.path.join(root, n), prefix + n
            try:
                info = os.lstat(full)
            except OSError:
                continue        # gone since the folder was read
            link = stat.S_ISLNK(info.st_mode)
            if not link and not stat.S_ISREG(info.st_mode):
                continue
            if not scan.bare and rel not in scan.tracked:
                if matches(n, rules.junk):
                    continue
                if key_name(n, rules.keys):
                    scan.left_out.append((rel, "looks like a key or a login", info.st_size))
                    continue
                if not rules.whole and rel in ignored and not link and elf_info(Path(full)):
                    scan.left_out.append((rel, "a program built for this processor", info.st_size))
                    continue
            if not link and not os.access(full, os.R_OK):
                scan.left_out.append((rel, "not readable", info.st_size))
                continue
            scan.files.append(rel)
            scan.size += info.st_size if sizes else 0
    if sizes:
        scan.size += sum(tree_size(path / g)[0] for g in scan.gits)
    return scan


def project_hash(path: Path, rules: FolderRules, dropped=(), redacted=()) -> str:
    """Hash of what the copy of a folder holds and of where its branches point: equal when the
    folder on this machine is the one in the transfer file. `dropped` are the files that stayed
    behind, `redacted` the ones packed with <hidden>: they count as they look after that (doing
    it twice changes nothing)."""
    h = hashlib.sha256()
    redacted = set(redacted)
    scan = scan_project(path, rules, sizes=False)
    for rel in sorted(set(scan.files) - set(dropped)):
        p = path / rel
        h.update(os.fsencode(rel) + b"\0")
        try:
            if p.is_symlink():
                h.update(os.fsencode(os.readlink(p)))
            elif rel in redacted:
                h.update(sha256_bytes(redact_secrets(p.read_bytes())[0]).encode())
            else:
                h.update(sha256_file(p).encode())
        except OSError:
            h.update(b"?")
    for g in scan.gits:
        h.update(git_refs((path / g).parent))
    return h.hexdigest()


def stage_project(src: Path, dest: Path, scan: ProjectScan, leave) -> list[str]:
    """Copies a project or a plugin. Text files git does not track are packed with <hidden> for
    tokens, keys and passwords in URLs; it returns those where that changed something. (They are
    looked at again here: a mirror of agent conversations may have grown since the scan.)
    `leave(path, why)` hears of files that could not be copied."""
    for g in scan.gits:
        copy_tree(src / g, dest / g, lambda rel, why, g=g: leave(f"{g}/{rel}", why),
                  skip=lambda rel, folder: not folder and rel.endswith(".lock"))
    folders = {""}
    for rel in scan.files:
        parent = rel.rpartition("/")[0]
        while parent and parent not in folders:
            folders.add(parent)
            parent = parent.rpartition("/")[0]
    for f in sorted(folders):
        (dest / f).mkdir(parents=True, exist_ok=True)
    clean_files, redacted = set(scan.clean), []
    for rel in scan.files:
        s, d = src / rel, dest / rel
        try:
            if s.is_symlink():
                os.symlink(os.readlink(s), d)
            elif rel in clean_files:
                info, data = s.stat(), s.read_bytes()
                new, _kinds, why = without_secrets(data)
                if new is None:
                    leave(rel, why)
                    scan.dropped.append(rel)
                    continue
                write_new(d, new)
                os.chmod(d, info.st_mode & 0o777)
                # the time of the original: a mirror of agent conversations on the new machine
                # takes a file only where it is newer than the one there
                os.utime(d, ns=(info.st_atime_ns, info.st_mtime_ns))
                if new != data:
                    redacted.append(rel)
            else:
                copy_file(s, d)
        except OSError as e:
            if e.errno in NO_SPACE:
                raise
            leave(rel, e.strerror or str(e))
            scan.dropped.append(rel)
    for f in sorted(folders, reverse=True):
        with contextlib.suppress(OSError):
            os.chmod(dest / f, (os.stat(src / f).st_mode & 0o777) | 0o700)
    return redacted


# ---------------------------------------------------------------------------
# Export
# ---------------------------------------------------------------------------

def build_report(inv: Inventory, chosen: list, extra: list[str]) -> str:
    src = inv.source
    out = [f"Move transfer file, created {time.strftime('%Y-%m-%d %H:%M')}",
           f"From {src['hostname']} ({src['model']}, {src['arch']}), Omarchy {src['omarchy_version']}", ""]
    by_tab: dict[str, list] = {}
    for it in chosen:
        by_tab.setdefault(it.tab, []).append(it)
    for tab, label in TABS:
        items = by_tab.get(tab)
        if not items:
            continue
        out.append(f"== {label} ({len(items)})")
        section = None
        for it in items:
            if it.section != section:
                section = it.section
                out.append(f"  {section}")
            size = f"  {human(it.size)}" if it.size and it.kind not in ("package", "aur") else ""
            note = f": {it.detail}" if it.detail else ""
            out.append(f"    • {it.label}{note}{size}")
            for w in it.warnings:
                out.append(f"        ! {w}")
        out.append("")
    picked = {it.id for it in chosen}
    skipped = [it for it in inv.items if it.selectable and it.id not in picked]
    if skipped:
        out.append(f"== Not selected ({len(skipped)})")
        out += [f"    - {it.label}" for it in skipped] + [""]
    info = [it for it in inv.items if not it.selectable]
    if info:
        out.append("== Not carried")
        out += [f"    - {it.label}: {it.detail}" for it in info] + [""]
    if inv.notes or extra:
        out.append("== Notes")
        out += [f"    - {n}" for n in [*inv.notes, *extra]] + [""]
    return "\n".join(clean(line) for line in out) + "\n"


def output_folder(path: Path) -> Path:
    """The folder for the transfer file, checked before the work starts. Nobody else can change it, or
    one of the folders above it: that would be enough to put another folder in its place."""
    try:
        path.mkdir(parents=True, exist_ok=True, mode=0o700)
        path = Path(os.path.realpath(path))
        with tempfile.NamedTemporaryFile(prefix=f".{NAME}-", dir=path) as f:
            if os.fstat(f.fileno()).st_mode & 0o777 != 0o600:       # a FAT or NTFS drive has no rights
                return path
        way = [(p, os.stat(p)) for p in (path, *path.parents)]
    except OSError as e:
        raise Problem(f"Cannot write to {path}: {e.strerror}") from e
    me, own = pwd.getpwuid(os.getuid()), None
    with contextlib.suppress(KeyError):     # a group of your own with nobody else in it is no other account
        group = grp.getgrgid(os.getgid())
        own = group.gr_gid if group.gr_name == me.pw_name and not {*group.gr_mem} - {me.pw_name} else None
    for p, info in way:
        if info.st_uid not in (me.pw_uid, 0):
            raise Problem(f"{p} belongs to another account, which could swap the transfer file: choose another folder")
        if info.st_mode & (0o002 if info.st_gid == own else 0o022) and not info.st_mode & stat.S_ISVTX:
            raise Problem(f"Other accounts can write to {p}, so they could swap the transfer file: choose another folder")
    return path


def ask_password() -> str:
    """A new password from the terminal, typed twice."""
    if not sys.stdin.isatty():
        raise Problem("--encrypt asks for a password, which needs a terminal")
    password = check_password(getpass.getpass("Password for the file (8 characters or more): "))
    if getpass.getpass("Repeat it: ") != password:
        raise Problem("The passwords differ")
    return password


def check_password(password: str) -> str:
    if len(password) < 8:
        raise Problem("The password needs 8 characters or more")
    if CONTROL.search(password):
        raise Problem("The password cannot hold control characters")
    return password


class Export:
    """Builds a transfer file in a private work folder: copies of what was picked, a list of
    them, and the engine that puts them in place."""

    def __init__(self, env: Env, inv: Inventory, chosen: list, work: Path, out: Out):
        self.env, self.inv, self.chosen, self.work, self.out = env, inv, chosen, work, out
        self.bundle = work / "bundle"
        self.files: list[dict] = []
        self.plugins: list[dict] = []
        self.projects: list[dict] = []
        self.notes: list[str] = []
        self.packed: set[str] = set()
        self.id = f"{time.strftime('%Y%m%d-%H%M%S')}-{pyrandom.token_hex(4)}"

    def stage(self) -> None:
        (self.bundle / "files").mkdir(parents=True)
        above = {p.as_posix() for it in self.chosen for e in it.entries for p in PurePosixPath(e.path).parents}
        for n, it in enumerate(self.chosen, 1):
            self.out.progress(n, len(self.chosen), it.label)
            for e in it.entries:
                if e.path in self.packed:           # two rules can name the same file
                    continue
                self.packed.add(e.path)
                if e.kind == "symlink" and e.path in above:
                    self.left(shown_path(e.path), f"a link to {e.link} here; what other items have below it travels as files")
                else:
                    self.stage_entry(e, it)

    def behind_link(self, dest: Path) -> bool:
        """The copies never lie behind a link: it would lead back into the home folder they come from."""
        return any((self.bundle / p).is_symlink() for p in dest.relative_to(self.bundle).parents)

    def left(self, path: str, why: str) -> None:
        self.notes.append(f"Left out {path}: {why}")
        self.out.warn(self.notes[-1])

    def stage_entry(self, e: Entry, it: Item) -> None:
        dest, shown = self.bundle / "files" / e.path, shown_path(e.path)
        if self.behind_link(dest):
            self.left(shown, "a folder above it is a link")
            return
        dest.parent.mkdir(parents=True, exist_ok=True)
        record = {"path": e.path, "item": it.id, "type": e.kind}
        if e.kind in ("project", "tree"):
            scan, plugin = it.data["_scan"], e.kind == "tree"
            redacted = stage_project(e.src, dest, scan, lambda rel, why: self.left(f"{shown}/{rel}", why))
            record["tree"] = project_hash(dest, FolderRules.of(self.inv.rules, whole=plugin))
            info = {"path": e.path, "item": it.id, "tree": record["tree"], "label": it.label, "dropped": scan.dropped,
                    "redacted": redacted, "home_refs": scan.home_refs}
            if plugin:
                self.plugins.append({**{k: v for k, v in it.data.items() if not k.startswith("_")}, **info})
            else:
                self.projects.append({**info, "git": it.data.get("git", False)})
        elif e.kind == "symlink":
            os.symlink(e.link, dest)
            record["link"] = e.link
        else:
            try:
                self.stage_file(e, it, dest)
            except OSError as err:
                if err.errno in NO_SPACE:
                    raise
                self.left(shown, err.strerror or str(err))
                return
            data = dest.read_bytes() if dest.stat().st_size <= TEXT_LIMIT else None
            record.update({"mode": dest.stat().st_mode & 0o777, "sha256": sha256_file(dest),
                           "text": bool(data is not None and is_text(data))})
            if e.note:
                record["note"] = e.note
        self.files.append(record)

    def stage_file(self, e: Entry, it: Item, dest: Path) -> None:
        if e.data is not None:
            write_new(dest, e.data)
            os.chmod(dest, (e.src.stat().st_mode & 0o777) if e.src is not None else 0o644)
        else:
            copy_file(Path(os.path.realpath(e.src)), dest)
            if not e.allowed and file_id(e.src) != e.seen:      # written to since the look for secrets
                self.look_again(e, it, dest)

    def look_again(self, e: Entry, it: Item, dest: Path) -> None:
        data, why = file_data(dest)
        if it.data.get("_drop"):
            new, kinds, why = without_secrets(data) if data is not None else (None, [], why)
            if new is None:
                dest.unlink()
                raise OSError(errno.EPERM, why)
            if kinds:
                dest.write_bytes(new)
        elif data is not None and (found := look(e.path, data)):
            raise Problem(f"{shown_path(e.path)} was changed while it was packed and now holds a {found[0][0]}: "
                          "look at it and start again")

    def write_list(self) -> None:
        """The engine and the list of what is in the file, with what its restore steps need."""
        rules = self.inv.rules
        keep = {k: rules.get(k) for k in ("machine_local", "hardware", "packages", "system", "kernel", "projects")}
        keep["secrets"] = {"names": rules.get("secrets", {}).get("names", [])}
        keep["omarchy"] = {"exclude": rules.get("omarchy", {}).get("exclude", [])}
        manifest = {
            "tool": NAME, "version": VERSION, "format": FORMAT, "id": self.id,
            "created": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
            "source": self.inv.source,
            "items": [it.record() for it in self.chosen],
            "files": self.files, "plugins": self.plugins, "projects": self.projects,
            "reminders": [{"label": clean(it.label), "detail": clean(it.detail)} for it in self.inv.items
                          if not it.selectable and "not-portable" in it.tags],
            "never": [{"label": clean(it.label), "reason": it.data["reason"]} for it in self.inv.items
                      if it.kind == "never" and not it.data["own"]],
            "rules": keep,
        }
        (self.bundle / "engine").mkdir()
        copy_file(ENGINE_DIR / "move.py", self.bundle / "engine/move.py")
        (self.bundle / "manifest.json").write_text(json.dumps(manifest, indent=1) + "\n", encoding="utf-8")

    def write_report(self) -> str:
        if any(it.kind in ("package", "aur") for it in self.chosen):
            self.notes.append("Packages are installed from the repositories of the new machine (current versions).")
        report = build_report(self.inv, self.chosen, self.notes)
        (self.bundle / "report.txt").write_text(report, encoding="utf-8")
        return report

    def header(self, digest: str, encrypted: bool) -> bytes:
        """The shell script in front of the packed files. An encrypted file says nothing about the
        machine it comes from."""
        s = self.inv.source
        origin = "" if encrypted else re.sub(r"[^\w .,()@/+-]", "", f"from {s['hostname']} ({s['model']}, {s['arch']}), "
                                                                    f"Omarchy {s['omarchy_version']}")
        values = {"@ID@": self.id, "@SHA256@": digest, "@ENCRYPTED@": "1" if encrypted else "0",
                  "@CREATED@": time.strftime("%Y-%m-%d %H:%M"), "@SOURCE@": origin or "encrypted"}
        stub = (ENGINE_DIR / "stub.sh").read_text(encoding="utf-8")
        for key, value in values.items():
            stub = stub.replace(key, value)
        return stub.rstrip("\n").encode() + f"\n{MARKER}\n".encode()

    def pack(self, folder: Path, password: str) -> tuple[Path, str, int]:
        """Writes the transfer file: (path, sha256, size). It gets its name once it is complete."""
        host = "" if password else re.sub(r"[^A-Za-z0-9_.-]", "-", self.inv.source["hostname"]).strip("-.") + "-"
        first = folder / f"{NAME}-{host}{time.strftime('%Y%m%d')}.run"
        # the header holds a checksum of what follows it: it is written last, into the room left for it
        blank = self.header("0" * 64, bool(password))
        fd, tmp = tempfile.mkstemp(prefix=f".{first.stem}-", suffix=".part", dir=folder)
        try:
            with os.fdopen(fd, "wb") as f:
                f.write(blank)
                digest = self.write_payload(f, password)
                f.seek(0)
                f.write(self.header(digest, bool(password)))
                f.flush()
                with contextlib.suppress(OSError):      # a FAT drive has no rights to set
                    os.fchmod(f.fileno(), 0o700)
                os.fsync(f.fileno())
            target, n = first, 2
            while True:         # takes the name first: a file with that name is never replaced
                try:
                    os.close(os.open(target, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600))
                    break
                except FileExistsError:
                    target = first.with_name(f"{first.stem}-{n}.run")
                    n += 1
            os.replace(tmp, target)
        except BaseException:
            with contextlib.suppress(OSError):
                os.unlink(tmp)
            raise
        return target, sha256_file(target), target.stat().st_size

    def write_payload(self, f, password: str) -> str:
        """tar and zstd, then gpg if there is a password: straight into the file, so no copy of
        the packed files is left anywhere. Returns the sha256 of what it wrote."""
        digest, procs = hashlib.sha256(), []
        with open(self.work / "errors", "w+b") as errors:
            # what --list and --rollback need comes first
            procs.append(subprocess.Popen(
                [TAR, "--use-compress-program", "/usr/bin/zstd -T0", "-cf", "-", "--owner=0", "--group=0", "--numeric-owner",
                 "-C", str(self.bundle), "./engine", "./manifest.json", "./report.txt", "./files"],
                stdout=subprocess.PIPE, stderr=errors))
            if password:
                home = self.work / "gpg"
                home.mkdir(mode=0o700)
                r, w = os.pipe()        # not in the arguments, where every process could read it
                procs.append(subprocess.Popen(
                    [GPG, "--homedir", str(home), "--no-options", "--batch", "--quiet", "--no-symkey-cache", "--pinentry-mode",
                     "loopback", "--passphrase-fd", str(r), "--symmetric", "--cipher-algo", "AES256", "--s2k-digest-algo",
                     "SHA512", "--s2k-count", "65011712", "--compress-algo", "none", "-o", "-"],
                    stdin=procs[0].stdout, stdout=subprocess.PIPE, stderr=errors, pass_fds=(r,)))
                procs[0].stdout.close()
                os.close(r)
            try:
                if password:
                    with contextlib.suppress(BrokenPipeError), os.fdopen(w, "wb") as pw:    # gpg says why it ended
                        pw.write(password.encode() + b"\n")
                while chunk := procs[-1].stdout.read(1 << 20):
                    digest.update(chunk)
                    f.write(chunk)
            except BaseException:
                for p in procs:
                    p.kill()
                raise
            finally:
                procs[-1].stdout.close()
                codes = [p.wait() for p in procs]
            if any(codes):
                errors.seek(0)
                said = lines(errors.read().decode(errors="replace"))
                raise Problem("Packing failed: " + (said[0] if said else f"exit codes {codes}"))
        return digest.hexdigest()


def do_export(env: Env, args, out: Out) -> int:
    request = load_request() if args.request_stdin else {}
    rules = load_rules(ENGINE_DIR, env.home)
    if isinstance(request.get("selection"), dict):
        sel = Selection.of(request["selection"])
    else:
        sel = Selection.load(Path(args.selection) if args.selection else selection_path(env))
    folder = output_folder(Path(args.out or env.home / NAME).expanduser().absolute()) if not args.dry_run else None
    password = ""
    if request.get("password"):
        password = check_password(str(request["password"]))
    elif args.encrypt and not args.dry_run:
        password = ask_password()
    if password and not have(GPG):
        raise Problem("gpg is missing, which encrypts the file")
    cleanup_off = {i.split(":", 1)[1] for i in sel.off if i.startswith("cleanup:")}
    out.heading("Collecting")
    inv = Collector(env, rules, cleanup_off, out, selection=sel).collect()
    chosen = [it for it in inv.items if sel.selected(it)]
    if isinstance(request.get("known"), list):      # what the panel listed: nothing travels that it did not show
        known = {str(i) for i in request["known"]}
        for it in chosen:
            if it.id not in known:
                inv.notes.append(f"Left out {it.label}: new since the list was made")
                out.warn(inv.notes[-1])
        chosen = [it for it in chosen if it.id in known]
    blocking = [it for it in chosen if it.secrets]
    for it in blocking:
        for s in it.secrets:
            out.error(f"{it.label}: {s['kind']} in {s['file']}" + (f":{s['line']}" if s["line"] else ""))
    if blocking:
        out.error("Untick these items, or list the file under [secrets] allow in rules.local.toml.")
        return 2
    if not chosen:
        raise Problem("Nothing is ticked")
    behind = [it.label for it in inv.items if it.selectable and not sel.selected(it) and ONLY_HERE.intersection(it.tags)]
    if behind:
        inv.notes.append("Not ticked, though this machine may have the only copy: " + some(behind, 20))
        out.warn(inv.notes[-1])
    if args.dry_run:
        text = build_report(inv, chosen, [])
        if out.porcelain:
            out.emit("report", json.dumps(text))
        else:
            print(text)
        return 0
    try:
        with work_folder(env.home) as work:
            job = Export(env, inv, chosen, work, out)
            out.heading("Packing")
            job.stage()
            job.write_list()
            report = job.write_report()
            out.heading("Encrypting" if password else "Compressing")
            target, digest, size = job.pack(folder, password)
            report_path = ""
            if not password:    # an encrypted file keeps its report to itself: --list shows it
                report_path = target.with_name(target.stem + "-report.txt")
                atomic_write(report_path, report.encode())
    except OSError as e:
        if e.errno == errno.EFBIG:
            raise Problem(f"The drive with {folder} takes no file this large (FAT32: up to 4 GB): "
                          "use an exFAT drive, or untick something large") from e
        if e.errno in NO_SPACE:
            raise Problem(f"No space left for {e.filename or folder}: free some, or untick something large") from e
        raise
    if out.porcelain:
        out.emit("result", target, size, digest, report_path)
    else:
        out.ok(f"{target} ({human(size)})")
        out.info(f"sha256 {digest}")
        if report_path:
            out.info(f"Report: {report_path}")
        out.info(f"On the new machine: bash {target.name} --dry-run, then bash {target.name}")
    return 0


def load_request() -> dict:
    """What the panel asks for: the password must not be an argument, where every process could read it."""
    try:
        request = json.loads(sys.stdin.buffer.readline(16 * MB))
    except ValueError as e:
        raise Problem("No valid request on stdin") from e
    return request if isinstance(request, dict) else {}


# ---------------------------------------------------------------------------
# Restore
# ---------------------------------------------------------------------------

# System files come before services: a service of a package should start with its settings.
STEPS = ["preflight", "remove", "packages", "reinstall", "plugins", "projects", "files", "desktop", "appearance",
         "system", "services", "extras", "verify", "report"]


def toml_drop_keys(text: str, table: str, keys: list[str]) -> tuple[str, list[str]]:
    out, dropped, current = [], [], ""
    for line in text.splitlines(keepends=True):
        stripped = line.strip()
        m = re.match(r"^\[([^\[\]]+)\]\s*(#.*)?$", stripped)
        if m:
            current = m.group(1).strip()
        else:
            km = re.match(r"^([A-Za-z0-9_-]+)\s*=", stripped)
            if km and current == table and km.group(1) in keys:
                dropped.append(f"{table}.{km.group(1)} = {stripped.split('=', 1)[1].strip()}")
                continue
        out.append(line)
    return "".join(out), dropped


def shell_json_drop_plugins(text: str, ids: set) -> tuple[str, list[str]]:
    try:
        data = json.loads(text)
    except (ValueError, RecursionError):
        return text, []
    if not isinstance(data, dict):
        return text, []
    removed = []

    def gone(entry) -> bool:
        ident = entry.get("id") if isinstance(entry, dict) else entry
        return isinstance(ident, str) and ident in ids

    def strip(entry):
        if not isinstance(entry, dict):
            return entry
        for key in ("widgets", "hidden", "pinned"):
            if isinstance(entry.get(key), list):
                kept = [w for w in entry[key] if not gone(w)]
                if len(kept) != len(entry[key]):
                    removed.append(f"{entry.get('id', '?')}.{key}")
                    entry[key] = kept
        for key in ("labels", "icons", "widgetSettings"):
            if isinstance(entry.get(key), dict):
                for pid in ids:
                    entry[key].pop(pid, None)
        return entry

    bar = data.get("bar")
    layout = bar.get("layout") if isinstance(bar, dict) else None
    if isinstance(layout, dict):
        for section, entries in layout.items():
            if isinstance(entries, list):
                kept = []
                for entry in entries:
                    if isinstance(entry, dict) and gone(entry):
                        removed.append(f"bar.{section}")
                        continue
                    kept.append(strip(entry))
                layout[section] = kept
    if isinstance(data.get("plugins"), list):
        data["plugins"] = [strip(p) for p in data["plugins"] if not (isinstance(p, dict) and gone(p))]
    if not removed:
        return text, []
    return json.dumps(data, indent=2, ensure_ascii=False) + "\n", removed


def comment_bindings(text: str, ids: set, reason: str) -> tuple[str, int]:
    out, n = [], 0
    for line in text.splitlines(keepends=True):
        stripped = line.strip()
        single = (stripped.startswith(("o.bind(", "hl.bind(")) and stripped.endswith(")")
                  and stripped.count("(") == stripped.count(")"))
        if single and any(pid in stripped for pid in ids):
            indent = line[:len(line) - len(line.lstrip())]
            out.append(f"{indent}-- {NAME}: off, needs {reason}: {stripped}\n")
            n += 1
        else:
            out.append(line)
    return "".join(out), n


def copy_any(src: Path, dest: Path) -> None:
    """Copies a file, a link or a folder with all in it; an error means it is not complete."""
    if src.is_symlink():
        os.symlink(os.readlink(src), dest)
    elif src.is_dir():
        copy_tree(src, dest)
    else:
        copy_file(src, dest)


def move_any(src: Path, dest: Path) -> None:
    """Moves a file, a link or a folder. To another file system it goes as a copy, which gets its
    name when it is complete, and the old one loses its name before it is deleted: whenever this is
    cut off, what has one of the two names is whole."""
    real = os.path.join(os.path.realpath(src.parent), src.name)
    mounted = mount_points(Path("/proc/self/mountinfo").read_text(errors="replace"))
    if any(under(m, (real,)) for m in mounted):     # what is on it would be moved or deleted as well
        raise OSError(errno.EBUSY, "another file system is mounted in it", str(src))
    try:
        os.rename(src, dest)
        return
    except OSError as e:
        if e.errno != errno.EXDEV:
            raise
    with folder_beside(src) as old, folder_beside(dest) as new:
        copy_any(src, new / "copy")
        os.rename(new / "copy", dest)
        os.rename(src, old / "original")


def same_content(a: Path, b: Path) -> bool:
    """Two links to the same place, or two files with the same content and rights."""
    if a.is_symlink() or b.is_symlink():
        return a.is_symlink() and b.is_symlink() and os.readlink(a) == os.readlink(b)
    if not a.is_file() or not b.is_file():
        return False
    x, y = a.stat(), b.stat()
    return x.st_size == y.st_size and (x.st_mode ^ y.st_mode) & 0o777 == 0 and sha256_file(a) == sha256_file(b)


class Journal:
    """What was in the home folder before a restore changed it. Each entry is written before its
    change, so a run that was cut off can be undone too. Nothing is ever deleted: a version that
    makes room is moved to the state folder, when changing something and when undoing it.

    Days can lie between a change and its undoing, and what was a folder can be a link to another
    drive by then. So an entry says where the change really happened, without the links that led
    there, and it is undone in that very place, on a way without links, or not at all."""

    def __init__(self, home: Path, state: Path):
        self.home, self.state, self.file = home, state, state / "journal.jsonl"
        # a run that was cut off, or undone, can have left a version that no entry names any more
        kept = [int(p.name) for p in (state / "kept").glob("*") if p.name.isdecimal()]
        self.last = max([e["n"] for e in self.read()] + kept, default=0)

    def read(self) -> list[dict]:
        try:
            text = self.file.read_bytes().decode(errors="replace")
        except FileNotFoundError:
            return []
        out = []
        for line in text.splitlines():
            try:
                e = json.loads(line)
            except (ValueError, RecursionError):    # cut off while it was written: its change never came
                continue
            if not self.sound(e):
                raise Problem(f"{self.file} holds a line that Move did not write. Nothing was changed.")
            out.append(e)
        return out

    @staticmethod
    def sound(e) -> bool:
        """An entry as it is written here: about a path below the home folder, with the version from
        before in the one place it has for that."""
        if not isinstance(e, dict) or type(e.get("n")) is not int or e["n"] < 1 or not isinstance(e.get("path"), str):
            return False
        return (in_places("~/" + e["path"], ("~/",))
                and e.get("kept", "") in ("", f"kept/{e['n']}/{PurePosixPath(e['path']).name}"))

    def open(self) -> list[dict]:
        """The changes that are not undone yet, oldest first."""
        entries = self.read()
        undone = {e["n"] for e in entries if e.get("undone")}
        return [e for e in entries if e["n"] not in undone]

    def write(self, entry: dict) -> None:
        with open(self.file, "a+b") as f:
            os.fchmod(f.fileno(), 0o600)
            whole = f.tell() == 0 or os.pread(f.fileno(), 1, f.tell() - 1) == b"\n"
            f.write((b"" if whole else b"\n") + json.dumps(entry).encode() + b"\n")
            f.flush()
            os.fsync(f.fileno())

    def place(self, path: Path, undoing: bool = False):
        """The way to a place in the home folder: for a change to it, or for undoing one."""
        return way_to(path, self.home, "your home folder", links=not undoing)

    def drawer(self, folder: str, n: int, name: str):
        """The way to the place in the state folder for the version that a change took away."""
        return way_to(private_folder(private_folder(self.state / folder) / str(n)) / name, self.state)

    def make_folders(self, path: Path, undoing: bool = False) -> None:
        """Makes the folders a path needs, each noted, so that undoing leaves no empty ones behind."""
        for p in reversed([p for p in path.parents if not os.path.lexists(p)]):
            with self.place(p, undoing) as (place, real):
                if not undoing:
                    self.last += 1
                    self.write({"n": self.last, "path": real, "folder": True})
                with contextlib.suppress(FileExistsError):
                    os.mkdir(place)

    def keep(self, place: Path, real: str, move: bool = False) -> None:
        """Keeps what is at a place and notes that it changes. A file or a link stays where it is until
        the new one takes its place, unless it is to be moved away as everything else is."""
        self.last += 1
        entry = {"n": self.last, "path": real, "time": time.strftime("%F %T")}
        if not os.path.lexists(place):
            self.write(entry)
            return
        entry["kept"] = f"kept/{self.last}/{place.name}"
        with self.drawer("kept", self.last, place.name) as (kept, _):
            if move or not is_regular_or_link(place):
                self.write({**entry, "inode": os.lstat(place).st_ino})
                move_any(place, kept)
            else:
                copy_any(place, kept)
                self.write({**entry, "inode": os.lstat(kept).st_ino})

    @contextlib.contextmanager
    def change(self, path: Path, move: bool = False):
        """Keeps and notes what is at a path, and gives the way to it for what comes instead."""
        self.make_folders(path)
        with self.place(path) as (place, real):
            self.keep(place, real, move)
            yield place

    def undo(self, tell) -> int:
        """Puts everything back, newest change first. Returns how many could not be put back."""
        aside, bad = free_name(self.state / f"undone-{time.strftime('%Y%m%d-%H%M%S')}").name, 0
        for e in reversed(self.open()):
            try:
                self.undo_change(e, self.home / e["path"], aside)
                self.write({"n": e["n"], "path": e["path"], "undone": True})
            except (OSError, Problem) as err:
                if e.get("folder"):     # one with something of yours in it stays, and one that is elsewhere by now
                    continue
                why = getattr(err, "strerror", None) or str(err)
                if isinstance(err, Outside):
                    why += ", left as it is" + (f". The version from before: {self.state / e['kept']}" if e.get("kept") else "")
                tell(f"~/{e['path']}: {why}")
                bad += 1
        return bad

    def undo_change(self, e: dict, path: Path, aside: str) -> None:
        kept = self.state / e["kept"] if e.get("kept") else None
        if e.get("folder"):
            with self.place(path, undoing=True) as (place, _):
                os.rmdir(place)
        elif kept is None:
            if not gone(path):
                with self.place(path, undoing=True) as (place, _):
                    self.put_aside(place, e["n"], aside)
        elif gone(kept):
            # it never left when the run was cut off, or is back already when the undoing was
            if gone(path) or os.lstat(path).st_ino != e.get("inode"):
                raise OSError(errno.ENOENT, "the version from before is gone")
        else:
            self.make_folders(path, undoing=True)
            with self.place(path, undoing=True) as (place, _), self.drawer("kept", e["n"], path.name) as (kept, _):
                if not same_content(place, kept):
                    self.put_aside(place, e["n"], aside)
                    move_any(kept, place)

    def put_aside(self, place: Path, n: int, folder: str) -> None:
        if os.path.lexists(place):
            with self.drawer(folder, n, place.name) as (there, _):
                move_any(place, there)


def current_look(env: Env) -> dict:
    """The theme, the background, the font and the icon set (since Omarchy 4.6) this machine uses."""
    state = env.home / ".local/state/omarchy/current"
    link = state / "background"
    r = run(["fc-match", "monospace", "-f", "%{family}\n"])
    icons = run(["omarchy-icons-current", "--id"])
    return {"theme": read_text(state / "theme.name").strip(),
            "background": os.path.realpath(link) if link.is_symlink() else "",
            "font": r.stdout.splitlines()[0].split(",")[0].strip() if r.returncode == 0 and r.stdout.strip() else "",
            "icons": icons.stdout.strip() if icons.returncode == 0 else ""}


def unpack_archive(archive: Path, dest: Path) -> Path:
    """Unpacks a tar archive (nothing outside dest, no devices, no special rights) and returns its
    single top folder, or dest when there are several."""
    dest.mkdir(parents=True)
    size = n = 0
    with tarfile.open(archive) as tar:
        for member in tar:
            size, n = size + member.size, n + 1
            if size > UNPACKED_LIMIT or n > 100_000:
                raise ValueError(f"unpacks to more than {human(UNPACKED_LIMIT)} or 100,000 files")
            tar.extract(member, dest, filter="data")
    entries = list(dest.iterdir())
    return entries[0] if len(entries) == 1 and entries[0].is_dir() and not entries[0].is_symlink() else dest


def for_root(info: tarfile.TarInfo) -> tarfile.TarInfo | None:
    """What root unpacks of an app: plain files, folders and links that stay inside, owned by root
    and without special rights."""
    if info.issym():        # a hard link only names a file that was unpacked just before
        where = os.path.normpath(os.path.join(os.path.dirname(info.name), info.linkname))
        if info.linkname.startswith("/") or where == ".." or where.startswith("../"):
            return None
    elif not info.isreg() and not info.isdir() and not info.islnk():
        return None
    info.uid = info.gid = 0
    info.uname = info.gname = "root"
    info.mode = 0o755 if info.isdir() or info.mode & 0o100 else 0o644
    return info


# What a value from the transfer file has to look like before a command gets it.
ITEM_NAMES = {
    "package": ("name", PACKAGE_NAME), "aur": ("name", PACKAGE_NAME), "remove-package": ("name", PACKAGE_NAME),
    "flatpak": ("app", FLATPAK_NAME), "user-unit": ("unit", UNIT_NAME), "system-unit": ("unit", UNIT_NAME),
    "group": ("group", re.compile(r"[A-Za-z_][A-Za-z0-9_.-]*")),
    "remove-desktop": ("file", LAUNCHER_NAME),
}


def check_app(d: dict) -> None:
    """The paths of an app somebody installed by hand: root writes some of them later on."""
    paths = [(d["root"], APP_PLACES), (d["main"], APP_PLACES)]
    paths += [(link["path"], LINK_PLACES) for link in d["links"]] + [(link["target"], APP_PLACES) for link in d["links"]]
    paths += [(x["path"], ("~/",)) for x in d["icons"]] + [(x["entry"], ("handapp/",)) for x in d["icons"] + d["launchers"]]
    for path, places in paths:
        if not in_places(path, places):
            raise ValueError(f"unexpected path {clean(path)}")
    for x in d["launchers"]:
        if not LAUNCHER_NAME.fullmatch(x["file"]):
            raise ValueError(f"unexpected name {clean(x['file'])}")


def load_manifest(bundle: Path) -> dict:
    """The list of what is in a transfer file, checked for what the steps rely on."""
    m = load_json(bundle / "manifest.json")
    if m.get("tool") != NAME or m.get("format") != FORMAT or not re.fullmatch(r"[A-Za-z0-9][\w-]*", str(m.get("id"))):
        raise Problem("This transfer file cannot be read: its list of contents is missing or from another version")
    try:
        for rec in m["files"] + m["plugins"] + m["projects"]:
            path = rec["path"]
            if os.path.normpath(path) != path or not path.startswith(("home/", "root/etc/", "root/usr/local/bin/", "handapp/")):
                raise ValueError(f"unexpected path {clean(path)}")
        for it in m["items"]:
            key, rx = ITEM_NAMES.get(it["kind"], ("", None))
            if rx and not rx.fullmatch(str(it["data"].get(key))):
                raise ValueError(f"unexpected name {clean(it['data'].get(key))}")
            if it["kind"] == "handapp":
                check_app(it["data"])
    except (KeyError, TypeError, AttributeError, ValueError) as e:
        raise Problem(f"This transfer file cannot be read: {e if isinstance(e, ValueError) else 'its list is damaged'}") from e
    return m


class Restore:
    """Puts a transfer file in place on this machine, one step after the other. What it changes in
    the home folder goes through the journal, so --rollback can put it back."""

    def __init__(self, env: Env, bundle: Path, args, out: Out):
        self.env, self.home, self.bundle, self.args, self.out = env, env.home, bundle, args, out
        self.real_home = Path(os.path.realpath(env.home))
        self.m = load_manifest(bundle)
        self.rules = self.m.get("rules", {})
        self.src = self.m["source"]
        self.hw = probe_hardware(env)
        self.dry = bool(args.dry_run)
        self.only, self.skip = step_names(args.only), step_names(args.skip)
        self.tty = sys.stdin.isatty()
        self.same_model = self.hw["model"] == self.src["model"] != "unknown" and self.hw["arch"] == self.src["arch"]
        self.same_platform = self.hw["platform"] == self.src["platform"]
        self.items = {it["id"]: it for it in self.m["items"]}
        self.state = self.home / ".local/state" / NAME / self.m["id"]
        self.journal = Journal(self.home, self.state)
        self.session = bool(os.environ.get("HYPRLAND_INSTANCE_SIGNATURE"))
        self.manual: list[str] = []
        self.skipped: list[str] = []
        self.changed: list[str] = []
        self.expected: dict[str, str] = {}
        self.unavailable: set[str] = set()     # packages neither in the repositories nor in the AUR
        self.renamed: dict[str, str] = {}       # old package name -> the name it has now
        self.declined: list[str] = []           # projects that stay as they are here, with all inside
        self.done_earlier = False               # a dry run went through steps an earlier run did
        self.told = False                       # said that nobody can answer questions
        self.reboot = False
        self.relogin = False
        self.runs = 1
        self.missing_hw = self.missing_hardware()
        self.src_user_home = self.src.get("home", "")

    # -- helpers -------------------------------------------------------------

    def kinds(self, *kinds) -> list[dict]:
        return [it for it in self.m["items"] if it["kind"] in kinds]

    def confirm(self, question: str, default: bool = False, sensitive: bool = False) -> bool:
        """Yes or no. --yes only answers what --rollback can undo and what installs from the
        repositories; without a terminal every answer is no."""
        if self.dry:
            return False
        if self.args.yes and not sensitive:
            return True
        answer = self.ask(f"{question} {'[Y/n]' if default else '[y/N]'} ")
        return default if not answer else answer in ("y", "yes", "j", "ja")

    def ask(self, question: str) -> str:
        if not self.tty:
            if not self.told:
                self.told = True
                self.out.warn("No terminal to ask on: every question counts as answered with no")
            return "no"
        try:
            return input("  " + CONTROL.sub("\ufffd", question)).strip().lower()
        except EOFError:
            print()
            return "no"

    def done(self, step: str) -> bool:
        return (self.state / "steps" / step).exists()

    def mark(self, step: str) -> None:
        if not self.dry:
            private_folder(self.state / "steps")
            atomic_write(self.state / "steps" / step, time.strftime("%F %T\n").encode())

    def sudo(self, argv: list[str], data: bytes | None = None) -> bool:
        """Runs a command as root. What it writes comes over stdin: root never opens a file that
        another program of yours could swap in the meantime."""
        return run([SUDO, "--", *argv], input=data, capture=False).returncode == 0

    def not_for_root(self, dest: Path) -> str:
        """Why root does not write to a place, if there is a reason. Every folder on the way has to be a
        real one that only root can change. Then the place is where its name says, and nobody else can
        lead root to another one between this look and the writing. Folders that are missing are made
        by root."""
        path = "/" + dest.relative_to(self.env.root).as_posix()
        if not in_places(path, ROOT_PLACES):
            return "not a place Move writes to"
        for folder in ("/", *(str(p) for p in reversed(PurePosixPath(path).parents[:-1]))):
            there = self.env.sys(folder)
            try:
                info = os.lstat(there)
            except FileNotFoundError:
                return ""
            except OSError:
                return f"behind {folder}, which you cannot look at"
            if stat.S_ISLNK(info.st_mode):
                return f"behind {folder}, a link to {os.readlink(there)}"
            if not stat.S_ISDIR(info.st_mode):
                return f"behind {folder}, which is no folder"
            if info.st_uid != self.env.root_uid or info.st_mode & 0o022:
                return f"in {folder}, which others than root can change"
        return ""

    def write_as_root(self, dest: Path, *commands: list[str], data: bytes | None = None) -> bool:
        """Runs the commands that make a file, a link or a folder outside the home folder. The way there
        was looked at before you were asked, and is again now: a question can stay open for long."""
        return not self.not_for_root(dest) and all(self.sudo(argv, data) for argv in commands)

    def file_as_root(self, dest: Path, data: bytes, mode: int) -> bool:
        return self.write_as_root(dest, ["/usr/bin/install", "-D", "-T", "-m", f"{mode:o}", "-o", "root", "-g", "root",
                                         "/dev/stdin", str(dest)], data=data)

    def installed(self) -> set:
        """The names of the installed packages."""
        r = run([PACMAN, "-Qq"])
        if r.returncode != 0:
            raise Problem(f"pacman does not answer: {(lines(r.stderr) or ['no reason given'])[0]}")
        return set(lines(r.stdout))

    @functools.cached_property
    def unread_repos(self) -> list[str]:
        """The repositories this machine has no package list of. A new Omarchy can lack all of them
        until its first update: pacman would then say of every package that there is none."""
        repos = lines(run([PACMAN_CONF, "--repo-list"]).stdout)
        return [r for r in repos if not self.env.sys(f"/var/lib/pacman/sync/{r}.db").is_file()]

    def put_file(self, dest: Path, data: bytes, mode: int) -> None:
        with self.journal.change(dest) as place:
            atomic_write(place, data, mode)

    def put_link(self, dest: Path, target: str) -> None:
        with self.journal.change(dest, move=True) as place:
            os.symlink(target, place)

    def put_folder(self, src: Path, dest: Path) -> None:
        """Moves a folder of the transfer file to its place. What is there goes to the state folder.
        From another file system it is copied next to its place first: it is there whole or not at all."""
        self.journal.make_folders(dest)
        with self.journal.place(dest) as (place, real):
            if os.stat(src).st_dev == os.stat(place.parent).st_dev:
                self.journal.keep(place, real, move=True)
                os.rename(src, place)
                return
            with folder_beside(place) as tmp:
                copy_tree(src, tmp / "new")
                self.journal.keep(place, real, move=True)
                os.rename(tmp / "new", place)

    def outside(self, dest: Path) -> str:
        """Why nothing can be put at a place in the home folder: it lies behind a link that leads out
        of it, or behind something that is no folder. The journal looks again when it is written."""
        real = Path(os.path.realpath(dest.parent))
        if not real.is_relative_to(self.real_home):
            return f"in {real}, outside your home folder"
        there = next(p for p in dest.parents if os.path.lexists(p))
        return "" if there.is_dir() else f"behind {there}, which is no folder"

    def not_ours(self, dest: Path) -> str:
        """Why a place in the home folder is left alone: it is a link, or it lies behind one that
        leads out of the home folder. Writing there would change something else."""
        return f"a link to {os.readlink(dest)}" if dest.is_symlink() else self.outside(dest)

    def missing_hardware(self) -> dict:
        missing = {}
        for req in (self.rules.get("hardware") or {}).get("plugin_requires", []):
            if not self.env.sys(req["path"]).exists():
                missing[req["plugin"]] = req.get("label", req["path"])
        return missing

    def machine_local(self, rel: str) -> bool:
        return rel in (self.rules.get("machine_local") or {}).get("paths", [])

    def rewrite(self, data: bytes) -> bytes:
        old, new = self.src_user_home, str(self.home)
        if not old or old == new:
            return data
        return home_pattern(old).sub(lambda _m: os.fsencode(new), data)

    def place_rel(self, rel: str) -> str:
        """Where a file of the old home folder goes in this one. Claude Code keeps the state of each
        folder in ~/.claude/projects/<the folder's path, every other character a ->: with another
        home folder those names change too, or Claude would not find its memory and conversations."""
        old, new = self.src_user_home, str(self.home)
        if not old or old == new or not rel.startswith(".claude/projects/"):
            return rel
        key_old, key_new = re.sub(r"[^A-Za-z0-9]", "-", old), re.sub(r"[^A-Za-z0-9]", "-", new)
        parts = rel.split("/", 3)
        if len(parts) > 2 and (parts[2] == key_old or parts[2].startswith(key_old + "-")):
            parts[2] = key_new + parts[2][len(key_old):]
        return "/".join(parts)

    def final_content(self, rec: dict) -> tuple[bytes, list[str]]:
        """What a file becomes on this machine, and why it changed."""
        rel = rec["path"][5:]
        data = (self.bundle / "files" / rec["path"]).read_bytes()
        notes = [rec["note"]] if rec.get("note") else []
        if not rec.get("text"):
            return data, notes
        new = self.rewrite(data)
        if new != data:
            notes.append("home folder path adjusted")
        text = new.decode(errors="surrogateescape")
        if not self.same_model:
            for tk in (self.rules.get("machine_local") or {}).get("toml_keys", []):
                if tk["file"] == rel:
                    text, dropped = toml_drop_keys(text, tk["table"], tk["keys"])
                    if dropped:
                        notes.append("left out for this model: " + ", ".join(dropped))
        if self.missing_hw:
            ids = set(self.missing_hw)
            if rel == ".config/omarchy/shell.json":
                text, removed = shell_json_drop_plugins(text, ids)
                if removed:
                    notes.append("took " + ", ".join(sorted(ids)) + " off the bar (hardware missing)")
            if rel.startswith(".config/hypr/") and rel.endswith(".lua"):
                text, n = comment_bindings(text, ids, "; ".join(sorted(set(self.missing_hw.values()))))
                if n:
                    notes.append(f"{count(n, 'binding')} switched off (hardware missing)")
        return text.encode(errors="surrogateescape"), notes

    def file_records(self) -> list[dict]:
        recs = [r for r in self.m["files"] if r["path"].startswith("home/") and r["type"] in ("file", "symlink")]

        def order(r):
            rel = r["path"][5:]
            if rel == ".config/omarchy/shell.json":
                return 2
            if rel.startswith(".config/hypr/"):
                return 1
            return 0
        return sorted(recs, key=order)

    def planned_files(self) -> list[tuple[dict, Path, bytes, list[str], str]]:
        """(record, destination, content, notes, status) for every file: same, write (nothing is
        there), change, machine-local (this machine keeps its own), held (not ours to change) or
        no-target (a link to something that is not here)."""
        plan = []
        for rec in self.file_records():
            rel = rec["path"][5:]
            dest = self.home / self.place_rel(rel)
            if self.machine_local(rel) and not self.same_model:
                plan.append((rec, dest, b"", [], "machine-local"))
                continue
            if rec["type"] == "symlink":
                link = self.rewrite(os.fsencode(rec["link"]))
                if dest.is_symlink() and os.readlink(dest) == os.fsdecode(link):
                    status = "same"
                elif held := self.outside(dest):
                    plan.append((rec, dest, link, [held], "held"))
                    continue
                elif not self.will_exist(dest.parent / os.fsdecode(link)):
                    status = "no-target"
                else:
                    status = "change" if os.path.lexists(dest) else "write"
                plan.append((rec, dest, link, [], status))
                continue
            data, notes = self.final_content(rec)
            held = self.not_ours(dest)
            if read_bytes(dest) == data:
                status = "same"
            elif held:
                status, notes = "held", [held]
            else:
                status = "change" if os.path.lexists(dest) else "write"
            plan.append((rec, dest, data, notes, status))
        return plan

    def will_exist(self, path: Path) -> bool:
        """Something is there, or this transfer file brings it."""
        path = Path(os.path.normpath(path))
        return path.exists() or (path.is_relative_to(self.home)
                                 and os.path.lexists(self.bundle / "files/home" / path.relative_to(self.home)))

    # -- steps ---------------------------------------------------------------

    def step_preflight(self) -> bool:
        o = self.out
        o.heading("Checking this machine")
        if not (self.env.omarchy / "version").is_file():
            o.error("This is not an Omarchy system (no Omarchy version file found).")
            return False
        if os.geteuid() == 0:
            o.error("Run this as your normal user, not as root. It asks for sudo when it needs it.")
            return False
        new_account = not (self.home / ".local/state/omarchy/done/first-run-user").exists()
        if new_account:     # it still writes settings of its own
            o.warn("Omarchy's setup at the first login is not finished here. Log in to the desktop and wait for its welcome "
                   "message, then start again.")
        if not self.session:
            o.warn("Not inside a Hyprland session: theme, shell and Hyprland reloads are skipped.")
        here = omarchy_version(self.env)
        there = self.src.get("omarchy_version", "")
        o.info(f"From:  {self.src['hostname']}, {self.src['model']} ({self.src['arch']}), Omarchy {there}")
        o.info(f"To:    {socket.gethostname()}, {self.hw['model']} ({self.hw['arch']}), Omarchy {here}")
        vh, vt = version_tuple(here), version_tuple(there)
        if vh and vt and vh != vt:
            if vh < vt:
                o.warn(f"This machine runs an older Omarchy ({here}) than the old one ({there}). "
                       "Run `omarchy update` first, then start again.")
            else:
                o.warn(f"This machine runs a newer Omarchy ({here}). Settings from {there} still apply, "
                       "but compare once more after the transfer.")
        if self.same_model:
            o.ok("Same model: machine-specific settings (display layout, bar size) come along too.")
        else:
            o.info("Different model: this machine keeps its own display layout and bar size.")
        if not self.same_platform:
            o.info(f"Different platform ({self.src['platform']} → {self.hw['platform']}): "
                   "hardware-specific packages are left out.")
        for p in self.m["plugins"]:
            if p.get("pluginId") in self.missing_hw:
                o.info(f"Missing {self.missing_hw[p['pluginId']]}: {p['pluginId']} is restored but taken off the bar.")
        plan = self.planned_files()
        counts = {s: sum(1 for p in plan if p[4] == s) for s in ("write", "change", "same", "machine-local", "held")}
        o.info(f"Files: {counts['write']} new, {counts['change']} changed, {counts['same']} already identical"
               + (f", {counts['machine-local']} kept as they are (machine-specific)" if counts["machine-local"] else "")
               + (f", {counts['held']} left alone (links)" if counts["held"] else ""))
        o.info(f"Plugins: {len(self.m['plugins'])}   Projects: {len(self.m['projects'])}   "
               f"Packages: {len(self.kinds('package', 'aur'))}   "
               f"Flatpaks: {len(self.kinds('flatpak'))}   Apps you installed yourself: {len(self.kinds('handapp'))}")
        wanted = {it["data"]["name"] for it in self.kinds("package", "aur")} if self.runs_step("packages") else set()
        missing = wanted - self.installed() if wanted else set()
        if missing and self.unread_repos:
            o.error("This machine has not downloaded the package lists yet: run `omarchy update` first, then start again. "
                    "(Without packages: --skip packages,reinstall)")
            if not self.dry:
                return False
        pending = lines(run([PACMAN, "-Qu"]).stdout) if missing else []
        if pending:     # installing now would mix new packages with old libraries
            o.warn(f"{count(len(pending), 'update')} pending: run `omarchy update` first, so that new packages fit the "
                   "installed ones. (Without packages: --skip packages,reinstall)")
        if self.dry:
            return True
        if pending and not self.confirm("Go on without the update?", sensitive=True):
            return False
        if new_account and not self.confirm("Go on before the setup is finished?", sensitive=True):
            return False
        if not self.tty and not self.args.yes:
            o.error("This asks questions, so it needs a terminal. Without one: --yes, which leaves out what needs your answer.")
            return False
        return self.confirm("Start the transfer?", default=True)

    def launchers_and_icons(self) -> list[Path]:
        """The launchers in the home folder and the icons that go by their names, as Omarchy names them."""
        def plain(f: Path) -> str:
            return re.sub(r"[\W_]+", "-", f.stem.lower()).strip("-")

        share = self.home / ".local/share"
        launchers = sorted(share.glob("applications/*.desktop"))
        names = {plain(f) for f in launchers}
        icons = [f for folder in ("applications/icons", "icons/hicolor/256x256/apps") for f in sorted(share.glob(folder + "/*"))
                 if plain(f) in names]
        return [f for f in launchers + icons if is_regular_or_link(f)]

    def step_remove(self) -> bool:
        o = self.out
        o.heading("Removing what you removed")
        if "flag:preinstalls-removed" in self.items:
            marker = self.home / ".local/state/omarchy/preinstalls-removed"
            text = "Omarchy's “Remove preinstalls”: web apps, TUIs and the preinstalled desktop apps, also ones you added here"
            todo = "Remove the preinstalled apps, as on the old machine: omarchy-remove-preinstalls"
            files = [*self.launchers_and_icons(), marker]
            held = next(filter(None, map(self.outside, files)), "")
            if marker.exists():
                o.ok("Preinstalled apps are already removed")
            elif held:
                o.warn(f"Preinstalled apps: some of their files are {held}, left as they are")
                self.manual.append(todo)
            elif self.dry:
                o.info(f"Would run {text}")
            elif self.confirm(f"Run {text}?", sensitive=True):
                for f in files:     # what it deletes and makes, kept and noted for --rollback first
                    with self.journal.change(f):
                        pass
                run(["omarchy-remove-preinstalls"], capture=False)
                if marker.exists():
                    self.changed.append("removed the preinstalled apps")
                else:
                    self.skipped.append("preinstalled apps: not removed")
            else:
                self.manual.append(todo)
        drops = [it["data"]["name"] for it in self.kinds("remove-package") if not self.boot_package(it["data"]["name"])]
        drops = sorted(set(drops) & self.installed()) if drops else []
        if drops:
            o.info("Packages you removed on the old machine: " + " ".join(drops))
            if not self.dry:
                if self.confirm("Remove them here too, with what only they need (sudo)?", sensitive=True):
                    run(["omarchy-pkg-drop", *drops], capture=False)
                still = sorted(set(drops) & self.installed())
                gone = [d for d in drops if d not in still]
                if gone:
                    self.changed.append("removed packages: " + " ".join(gone))
                if still:
                    self.manual.append("Remove packages, as on the old machine: omarchy-pkg-drop " + " ".join(still))
        return True

    def boot_package(self, name: str) -> bool:
        return matches(name, boot_patterns(self.rules, self.hw))

    def in_repos(self, names) -> dict:
        """name -> what it cannot be installed next to, for the packages of these names the
        repositories have."""
        if not names:
            return {}
        r = run([PACMAN, "-Si", "--", *names], env=dict(os.environ, LC_ALL="C"))
        out, name = {}, ""
        for line in r.stdout.splitlines():
            key, _, value = line.partition(":")
            if key.strip() == "Name":
                name = value.strip()
                if name in names:
                    out.setdefault(name, [])
            elif key.strip() == "Conflicts With" and name in out:
                out[name] += [w for w in value.split() if w != "None"]
        return out

    def in_the_way(self, conflicts: dict) -> dict:
        """name -> what this machine has that the package cannot be installed next to."""
        every = {c for some in conflicts.values() for c in some if CONFLICT.fullmatch(c)}
        here = every - set(unsatisfied(every))
        return {n: found for n, some in conflicts.items() if (found := [c for c in some if c in here])}

    def aur_lookup(self, names: list[str]) -> dict | None:
        """name -> {"arch": [...], "about": who maintains it and when it changed} for the packages the
        AUR has. None when it did not answer: then nobody knows."""
        out: dict[str, dict] = {}
        end = time.monotonic() + 120
        try:
            for i in range(0, len(names), 50):
                query = "&".join("arg[]=" + urllib.parse.quote(n) for n in names[i:i + 50])
                answer = json.loads(fetch(f"https://aur.archlinux.org/rpc/v5/info?{query}", AUR_HOSTS, 4 * MB, seconds=30))
                for res in answer["results"]:
                    changed = time.strftime("%Y-%m-%d", time.gmtime(int(res.get("LastModified") or 0)))
                    by = f"maintained by {res['Maintainer']}" if res.get("Maintainer") else "without a maintainer"
                    out[res["Name"]] = {"arch": [], "base": res.get("PackageBase") or res["Name"],
                                        "conflicts": [str(c) for c in res.get("Conflicts") or []],
                                        "about": f"{res.get('Version', '')}, {by}, last changed {changed}"}
        except (OSError, ValueError, KeyError, TypeError) as e:
            self.out.warn(f"The AUR did not answer ({clean(e)})")
            return None
        for info in out.values():
            with contextlib.suppress(OSError, ValueError):      # unknown processors: yay says so when it builds
                if time.monotonic() < end:
                    url = f"https://aur.archlinux.org/cgit/aur.git/plain/.SRCINFO?h={urllib.parse.quote(info['base'])}"
                    srcinfo = fetch(url, AUR_HOSTS, MB, seconds=20).decode(errors="replace")
                    info["arch"] = sorted({m.group(1) for m in re.finditer(r"^\s*arch = (\S+)", srcinfo, re.M)})
        return {n: out[n] for n in names if n in out}

    def builds_here(self, info: dict) -> bool:
        return not info["arch"] or bool({"any", self.hw["arch"]} & set(info["arch"]))

    def find_renamed(self, names: list[str], installed: set) -> dict:
        """old name -> (new name, "installed" | "repo" | "aur") for packages that neither the
        repositories nor the AUR have under their old name any more. Tried: the names the
        package provided on the old machine (librewolf-bin provides librewolf), then the name
        without -bin, -git or -appimage, or with -bin. A guess, so nothing is installed for it
        without asking."""
        provides = {it["data"]["name"]: it["data"].get("provides", []) for it in self.kinds("package", "aur")}
        options = {}
        for n in names:
            base = re.sub(r"-(?:bin|git|appimage)$", "", n)
            tries = provides.get(n, []) + ([base] if base != n else [f"{n}-bin"])
            options[n] = [c for c in dict.fromkeys(tries) if c != n and PACKAGE_NAME.fullmatch(c)
                          and not self.boot_package(c) and not self.hardware_packages([c])]
        out = {n: (next(c for c in tries if c in installed), "installed")
               for n, tries in options.items() if any(c in installed for c in tries)}
        rest = sorted({c for n, tries in options.items() if n not in out for c in tries})
        in_repo = self.in_repos(rest)
        others = [c for c in rest if c not in in_repo]
        aur = self.aur_lookup(others) if others else {}
        for n, tries in options.items():
            for c in tries if n not in out else ():
                if c in in_repo or (c in (aur or {}) and self.builds_here(aur[c])):
                    out[n] = (c, "repo" if c in in_repo else "aur")
                    break
        return out

    def step_packages(self) -> bool:
        o = self.out
        o.heading("Installing apps")
        self.boot_todo()
        names = [it["data"]["name"] for it in self.kinds("package", "aur")]
        wanted = [n for n in names if not self.boot_package(n)]
        self.skipped += [f"package {n}: part of how this machine starts" for n in names if n not in wanted]
        left = self.hardware_packages(wanted)
        if left:
            o.info("Hardware-specific, left out here: " + " ".join(left))
            self.skipped += [f"package {n}: hardware-specific" for n in left]
        installed = self.installed() if wanted else set()
        missing = [n for n in dict.fromkeys(wanted) if n not in left and n not in installed]
        if missing:
            self.install_packages(missing, installed)
        elif wanted:
            o.ok("All packages are already installed")
        self.install_flatpaks()
        return True

    def install_packages(self, wanted: list[str], installed: set) -> None:
        o, arch = self.out, self.hw["arch"]
        if self.unread_repos:
            o.info(f"Packages ({len(wanted)}), what there is of them shows after `omarchy update`: " + " ".join(wanted))
            self.manual.append("Install your packages: run `omarchy update`, then this file again with --only packages")
            return
        found = self.in_repos(wanted)
        in_repo = [n for n in wanted if n in found]
        others = [n for n in wanted if n not in in_repo]
        aur = self.aur_lookup(others) if others else {}
        if aur is None:
            self.manual.append("Install these later, the AUR did not answer: " + " ".join(others)
                               + " (run this file again with --only packages)")
            aur, others = {}, []
        build = [n for n in others if n in aur and self.builds_here(aur[n])]
        gone = [n for n in others if n not in aur]
        self.unavailable |= {n for n in others if n not in build}
        for n in others:
            if n in aur and n not in build:
                o.warn(f"Not available: {n} (AUR, not built for {arch})")
                self.skipped.append(f"package {n} (AUR, not built for {arch})")
        # one package that takes the place of another would make pacman refuse all of them
        taken = self.in_the_way({**found, **{n: aur[n]["conflicts"] for n in build}})
        if taken:
            what = ", ".join(f"{n} (here: {' '.join(there)})" for n, there in taken.items())
            o.info(f"Left out, this machine has another package in their place: {what}")
            command = "sudo pacman -S " if set(taken) <= set(found) else "yay -S "
            self.manual.append(f"These would replace packages this machine has: {what}. To switch: {command}"
                               + " ".join(taken))
            self.unavailable |= set(taken)
            in_repo = [n for n in in_repo if n not in taken]
            build = [n for n in build if n not in taken]
        renamed = self.find_renamed(gone, installed) if gone else {}
        for n in gone:
            new, where = renamed.get(n, ("", ""))
            if where == "installed":
                self.renamed[n] = new
                o.ok(f"{n} is not available any more; {new}, which seems to follow it, is installed")
            elif where == "repo":
                o.info(f"{n} is not available any more; the repositories have {new}, which seems to follow it")
                if self.dry or self.confirm(f"Install {new} instead?", sensitive=True):
                    self.renamed[n] = new
                    in_repo += [new] if new not in in_repo else []
                else:
                    self.manual.append(f"{n} is not available any more: look whether {new} from the repositories follows it")
            elif where == "aur":
                o.info(f"{n} is not available any more; the AUR has {new} (to-do in the report)")
                self.manual.append(f"{n} is not available any more: look whether {new} from the AUR follows it, "
                                   f"https://aur.archlinux.org/packages/{new}")
            else:
                o.warn(f"Not available: {n} (not in the repositories or the AUR)")
                self.skipped.append(f"package {n} (not in the repositories or the AUR)")
        if in_repo:
            o.info(f"From the repositories ({len(in_repo)}): " + " ".join(in_repo))
            if not self.dry:
                if self.confirm("Install them (sudo)?", default=True):
                    self.tell_installed(in_repo, self.install(["omarchy-pkg-add"], in_repo), "installed")
                else:
                    self.manual.append("Install later: omarchy-pkg-add " + " ".join(in_repo))
        if build:
            o.info(f"From the AUR ({len(build)}):")
            for n in build:
                o.info(f"  {n} {aur[n]['about']}")
            if not self.dry:
                command = self.ask_aur()
                if command:
                    self.tell_installed(build, self.install(command, build), "built from the AUR:")
                else:
                    self.manual.append("Install from the AUR later: " + " ".join(build))

    def tell_installed(self, names: list[str], failed: list[str], how: str) -> None:
        done = [n for n in names if n not in failed]
        if done:
            self.changed.append(f"{how} {count(len(done), 'package')}: " + " ".join(done))
        if failed:
            self.skipped += [f"package {n}: installation failed" for n in failed]
            self.manual.append("Some packages could not be installed: run `omarchy update`, then this file again with --only packages")

    def install(self, command: list[str], names: list[str]) -> list[str]:
        """Installs packages; returns the ones that are not there afterwards."""
        run([*command, *names], capture=False)
        missing = [n for n in names if n not in self.installed()]
        if missing and len(names) > 1:
            self.out.warn("Installing them together failed; trying one by one")
            for n in missing:
                run([*command, n], capture=False)
            missing = [n for n in missing if n not in self.installed()]
        return missing

    def ask_aur(self) -> list[str]:
        """The command to build AUR packages with, or none. --yes does not answer this."""
        if self.tty:
            print("\n  AUR packages are built on this machine from scripts (PKGBUILDs) that nobody signs.")
        answer = self.ask("[y] build them   [r] review each PKGBUILD first   [N] skip  ")[:1]
        return {"y": ["omarchy-pkg-aur-add"], "r": [YAY, "-S", "--needed", "--"]}.get(answer, [])

    def package_here(self, name: str) -> bool:
        """Whether a package is on this machine (under its new name, or as something that
        provides it), or in a dry run will be after the packages step."""
        provided = next((it["data"].get("provides", []) for it in self.kinds("package", "aur")
                         if it["data"]["name"] == name), [])
        if {name, self.renamed.get(name, name), *provided} & self.installed():
            return True
        if not self.dry:
            return False
        wanted = {it["data"]["name"] for it in self.kinds("package", "aur")}
        return name in self.renamed or (name in wanted and name not in self.unavailable
                                        and not self.hardware_packages([name]))

    def hardware_packages(self, names: list[str]) -> list[str]:
        """Packages never installed on a different platform: kernels, firmware, drivers."""
        if self.same_platform:
            return []
        return [n for n in names if matches(n, (self.rules.get("packages") or {}).get("platform", []))]

    def boot_todo(self) -> None:
        """Kernel and boot loader stay as this machine has them; a different choice becomes a to-do."""
        it = next(iter(self.kinds("boot")), None)
        if not it:
            return
        d = it.get("data") or {}
        if not self.same_platform:
            self.skipped.append("kernel and boot loader: this machine keeps its own")
            return
        installed = self.installed()
        missing = [n for n in d.get("packages", []) if n not in installed]
        still = [n for n in d.get("replaced", []) if n in installed]
        if not missing and not still:
            self.out.ok("Kernel and boot loader as on the old machine")
            return
        text = "The old machine boots with " + (" ".join(d.get("packages", [])) or "Omarchy's packages")
        if d.get("replaced"):
            text += " instead of Omarchy's " + " ".join(d["replaced"])
        text += (". Move never changes how a machine starts: switch by hand only if you need it, "
                 "and keep a way to start the current kernel.")
        self.out.info("Kernel and boot loader: left as they are (to-do in the report)")
        self.manual.append(text)

    # -- Flatpak ---------------------------------------------------------------

    def flatpaks_here(self) -> set:
        return set(lines(run([FLATPAK, "list", "--app", "--columns=application"]).stdout))

    def install_flatpaks(self) -> None:
        o, apps = self.out, self.kinds("flatpak")
        if not apps:
            return
        if not have(FLATPAK):
            o.warn("Flatpak is not installed: its apps are a to-do")
            self.manual.append("Install flatpak, then: flatpak install " + " ".join(it["data"]["app"] for it in apps))
            return
        here = self.flatpaks_here()
        todo = [it["data"] for it in apps if it["data"]["app"] not in here]
        if not todo:
            o.ok("All Flatpak apps are already installed")
            return
        o.info(f"Flatpak apps ({len(todo)}): " + " ".join(d["app"] for d in todo))
        if self.dry:
            return
        if not self.confirm("Install them?", default=True):
            self.manual.append("Install later: flatpak install flathub " + " ".join(d["app"] for d in todo))
            return
        for d in todo:
            self.install_flatpak(d.get("origin") or "flathub", d["app"])

    def install_flatpak(self, origin: str, app: str) -> bool:
        if not FLATPAK_NAME.fullmatch(origin) or not self.ensure_remote(origin):
            self.skipped.append(f"Flatpak {app}: the remote {origin} is not set up here")
            self.manual.append(f"Add the Flatpak remote {origin}, then: flatpak install {origin} {app}")
            return False
        run([FLATPAK, "install", "-y", "--noninteractive", origin, app], capture=False)
        if app not in self.flatpaks_here():
            self.skipped.append(f"Flatpak {app}: installation failed")
            return False
        self.changed.append(f"installed Flatpak {app}")
        return True

    def ensure_remote(self, origin: str) -> bool:
        """The Flatpak remote an app comes from; Flathub is added when it is missing."""
        if origin in run([FLATPAK, "remotes", "--columns=name"]).stdout.split():
            return True
        if origin != "flathub" or not self.confirm("Add Flathub, the usual source of Flatpak apps (sudo)?", default=True, sensitive=True):
            return False
        return self.sudo([FLATPAK, "remote-add", "--if-not-exists", "flathub",
                          "https://dl.flathub.org/repo/flathub.flatpakrepo"])

    # -- apps installed by hand ------------------------------------------------

    def place(self, where: str) -> Path:
        return self.home / where[2:] if where.startswith("~/") else self.env.sys(where)

    def github_asset(self, repo: str, pattern: str, skip: list) -> dict | None:
        """The file of the newest release that fits: tag, name, url, size and sha256. GitHub knows
        the checksum of what was uploaded; a file without one is not downloaded."""
        release = json.loads(fetch(f"https://api.github.com/repos/{repo}/releases/latest", GITHUB_API_HOSTS, 8 * MB))
        tag = str(release.get("tag_name", ""))
        for asset in release.get("assets", []):
            name, url = str(asset.get("name", "")), str(asset.get("browser_download_url", ""))
            if not fnmatch.fnmatchcase(name, pattern) or matches(name, skip):
                continue
            digest = re.fullmatch(r"sha256:([0-9a-f]{64})", str(asset.get("digest")))
            size = asset.get("size")
            if not re.fullmatch(r"[A-Za-z0-9][\w.+-]*", name) or not isinstance(size, int):
                raise ValueError("unexpected answer")
            if not url.startswith(f"https://github.com/{repo}/releases/download/"):
                raise ValueError("the file is somewhere else")
            if not digest:
                raise ValueError(f"no checksum for {name}")
            if size > DOWNLOAD_LIMIT:
                raise ValueError(f"{name} is larger than {human(DOWNLOAD_LIMIT)}")
            return {"tag": tag, "name": name, "url": url, "size": size, "sha256": digest.group(1)}
        return None

    def step_reinstall(self) -> bool:
        self.out.heading("Apps you installed yourself")
        apps = self.kinds("handapp")
        arch = norm_arch(self.hw["arch"])
        back = {it["id"] for it in apps if self.reinstall(it, arch)}
        mime = self.bundle / "files/home/.config/mimeapps.list"
        if apps and mime.is_file():
            text = read_text(mime)
            names = sorted({it["data"].get("name") or it["label"] for it in apps if it["id"] not in back
                            and any(x["file"] in text for x in it["data"].get("launchers", []))})
            if names:
                self.manual.append(f"Choose {', '.join(names)} as default app again where you had it "
                                   "(for example for mail links): the old launcher is not on this machine.")
        return True

    def reinstall(self, it: dict, arch: str) -> bool:
        """Offers an app in the build for this machine. True when it is back in its old place."""
        o, d = self.out, it["data"]
        name = d.get("name") or it["label"]
        if d.get("main") and (elf_info(self.place(d["main"])) or {}).get("arch") == arch:
            o.ok(f"{name}: already in {d['main'] if d.get('kind') == 'appimage' else d['root']}")
            self.put_back(d, name)
            return True
        recipe = d.get("recipe") or {}
        step = recipe.get(arch) or recipe.get("any")
        if not step:
            what = {"appimage": "an AppImage", "folder": "a program folder"}.get(d.get("kind"), "a program")
            o.warn(f"{name}: no known source for {arch}")
            shadows = "".join(f" It took the place of {s['path']}" + (f" (package {s['package']})" if s["package"] else "")
                              + "." for s in d.get("shadows", []))
            self.manual.append(f"Install {name} yourself. On the old machine it was {what} for "
                               f"{d.get('arch') or 'its processor'} in {d.get('root')}.{shadows}")
            return False
        if step.get("todo"):
            o.info(f"{name}: {step['todo']}")
            self.manual.append(step["todo"])
            return False
        if step.get("github"):
            return self.reinstall_github(d, name, step, arch)
        label = step.get("label") or name
        if step.get("flatpak"):
            self.reinstall_flatpak(name, label, step["flatpak"])
        elif step.get("aur") or step.get("repo"):
            self.reinstall_package(name, label, step, arch)
        return False

    def reinstall_package(self, name: str, label: str, step: dict, arch: str) -> None:
        o, aur = self.out, bool(step.get("aur"))
        pkg = step.get("aur") or step.get("repo")
        if pkg in self.installed():
            o.ok(f"{name}: {label} is already installed")
            return
        info = {}
        if self.unread_repos:
            self.manual.append(f"Install {name} after `omarchy update`: {pkg}{' from the AUR' if aur else ''}.")
            return
        if aur:
            answer = self.aur_lookup([pkg])
            if answer is None:
                self.manual.append(f"Install {name} later: {pkg} from the AUR.")
                return
            info = answer.get(pkg)
            fits = info is not None and self.builds_here(info)
        else:
            fits = pkg in self.in_repos([pkg])
        if not fits:
            where = f"the AUR has no {pkg} for {arch}" if aur else f"the repositories have no {pkg}"
            o.warn(f"{name}: {where}")
            self.manual.append(f"Install {name} yourself: {where}.")
            return
        o.info(f"{name} → {label} ({pkg}{' ' + info['about'] if aur else ''})")
        if self.dry:
            return
        if aur:
            command = self.ask_aur()
        else:
            command = ["omarchy-pkg-add"] if self.confirm(f"Install {pkg} for {name} (sudo)?", default=True) else []
        if not command:
            self.manual.append(f"Install {name} later: {pkg}{' from the AUR' if aur else ''}.")
        elif self.install(command, [pkg]):
            self.skipped.append(f"{name}: {pkg} could not be installed")
        else:
            self.changed.append(f"installed {pkg} for {name}; it brings its own launcher")

    def reinstall_flatpak(self, name: str, label: str, app: str) -> None:
        o = self.out
        if not have(FLATPAK):
            o.warn(f"{name}: {label} needs Flatpak, which is not installed")
            self.manual.append(f"Install Flatpak, then {name}: flatpak install flathub {app}")
            return
        if app in self.flatpaks_here():
            o.ok(f"{name}: {label} is already installed")
            return
        o.info(f"{name} → {label} ({app})")
        if self.dry:
            return
        if not self.confirm(f"Install {app} from Flathub for {name}?", default=True):
            self.manual.append(f"Install {name} later: flatpak install flathub {app}")
            return
        self.install_flatpak("flathub", app)

    def reinstall_github(self, d: dict, name: str, step: dict, arch: str) -> bool:
        o, repo = self.out, step["github"]
        single = d.get("kind") in ("appimage", "program")     # the download is the program itself
        shown = d["main"] if single else d["root"]
        target, system = self.place(shown), not shown.startswith("~/")
        releases = f"https://github.com/{repo}/releases/latest"
        held = self.not_for_root(target) if system else self.not_ours(target)
        if os.path.lexists(target) or held:
            o.warn(f"{name}: {shown} {'is ' + held if held else 'holds something else'}; left as it is")
            self.manual.append(f"Install {name} yourself from {releases}: {shown} is {held or 'in the way'}.")
            return False
        pattern = step.get("asset", "*").replace("{arch}", arch)
        try:
            found = self.github_asset(repo, pattern, step.get("skip", []))
        except (OSError, ValueError, AttributeError, TypeError) as e:
            o.warn(f"{name}: no download from GitHub ({clean(e)})")
            self.manual.append(f"Install {name} yourself: {pattern} from {releases}, to {shown}.")
            return False
        if not found:
            o.warn(f"{name}: the newest release of {repo} has no file like {pattern}")
            self.manual.append(f"Install {name}: look for a build for {arch} on {releases}.")
            return False
        o.info(f"{name} → {found['name']} ({found['tag']}, {human(found['size'])}) from github.com/{repo}, "
               f"to {shown}{' (sudo)' if system else ''}")
        o.info(f"    sha256 {found['sha256']}")
        if self.dry:
            return True
        if not self.confirm(f"Download it and set {name} up as before?", default=True, sensitive=True):
            self.manual.append(f"Install {name} later: {found['name']} from {releases}, to {shown}.")
            return False
        try:
            with work_folder(self.home) as work:
                problem = self.download_app(d, found, arch, single, target, system, work)
        except (OSError, ValueError, tarfile.TarError) as e:
            problem = f"download or unpacking failed ({clean(e)})"
        if problem:
            o.warn(f"{name}: {problem}")
            self.manual.append(f"Install {name} yourself from {releases}, to {shown}.")
            return False
        self.changed.append(f"installed {name} ({found['name']}) in {shown}")
        self.put_back(d, name)
        return True

    def download_app(self, d: dict, found: dict, arch: str, single: bool, target: Path, system: bool, work: Path) -> str:
        """Downloads an app, checks it and puts it in place. Returns what went wrong, if anything did."""
        file = work / found["name"]
        with open(file, "xb") as f:
            fetch(found["url"], GITHUB_FILE_HOSTS, found["size"], seconds=60 + found["size"] / (100 * 1024), sink=f)
        if file.stat().st_size != found["size"] or sha256_file(file) != found["sha256"]:
            return "the download is not the file GitHub lists (checksum mismatch); deleted"
        ready = file if single else unpack_archive(file, work / "unpacked")
        program = file if single else ready / Path(d["main"]).relative_to(d["root"])
        info = elf_info(program)
        if not info or info["arch"] != arch or not Path(os.path.realpath(program)).is_relative_to(os.path.realpath(ready)):
            return f"{found['name']} has no program for {arch} where it is needed; left out"
        os.chmod(program, 0o755)
        if not system:
            self.put_new(ready, target)
            return ""
        ok = self.file_as_root(target, file.read_bytes(), 0o755) if single else self.folder_as_root(ready, target)
        return "" if ok else f"could not write {target}"

    def put_new(self, src: Path, dest: Path) -> None:
        """Puts a downloaded file or folder where nothing is."""
        with self.journal.change(dest) as place:
            move_any(src, place)

    def folder_as_root(self, source: Path, target: Path) -> bool:
        """Unpacks an app as root into a new folder, from a stream with nothing but plain files,
        folders and links that stay inside (see for_root)."""
        if not self.write_as_root(target, ["/usr/bin/mkdir", "-p", str(target.parent)], ["/usr/bin/mkdir", "-m", "755", str(target)]):
            return False
        with subprocess.Popen([SUDO, "--", TAR, "-x", "-p", "-C", str(target)], stdin=subprocess.PIPE) as p:
            with contextlib.suppress(BrokenPipeError), tarfile.open(fileobj=p.stdin, mode="w|") as tar:
                tar.add(source, arcname=".", filter=for_root)
            with contextlib.suppress(BrokenPipeError):
                p.stdin.close()
            return p.wait() == 0

    def put_back(self, d: dict, name: str) -> None:
        """The links, launchers and icons of an app that is back in its old place."""
        if self.dry:
            return
        for link in d.get("links", []):
            path, target = self.place(link["path"]), self.place(link["target"])
            if path.is_symlink() and os.readlink(path) == str(target):
                continue
            if os.path.lexists(path):
                self.skipped.append(f"{link['path']}: something is in the way of the link to {name}")
                continue
            home = link["path"].startswith("~/")
            held = self.outside(path) if home else self.not_for_root(path)
            if held:
                self.skipped.append(f"{link['path']}: {held}, left as it is")
                continue
            if home:
                self.put_link(path, str(target))
            elif not (self.confirm(f"Link {link['path']} to {link['target']} (sudo)?", default=True, sensitive=True)
                      and self.write_as_root(path, ["/usr/bin/mkdir", "-p", str(path.parent)],
                                             ["/usr/bin/ln", "-sT", str(target), str(path)])):
                self.manual.append(f"Link {name}: sudo ln -s {shlex.quote(link['target'])} {shlex.quote(link['path'])}")
                continue
            self.changed.append(f"{link['path']} → {link['target']}")
        files = [(f".local/share/applications/{x['file']}", x["entry"]) for x in d.get("launchers", [])]
        files += [(x["path"][2:], x["entry"]) for x in d.get("icons", []) if x["path"].startswith("~/")]
        for rel, entry in files:
            src, dest = self.bundle / "files" / entry, self.home / rel
            if not src.is_file():
                continue
            data = src.read_bytes()
            if is_text(data):
                data = self.rewrite(data)
            if read_bytes(dest) == data:
                continue
            if held := self.not_ours(dest):
                self.skipped.append(f"~/{rel}: {held}, left as it is")
                continue
            self.expected[rel] = sha256_bytes(data)
            self.put_file(dest, data, 0o644)
            self.changed.append(f"~/{rel}")

    # -- plugins and projects ----------------------------------------------------

    def folder_status(self, p: dict, dest: Path, plugin: bool) -> str:
        """same (here already, nothing to do), new (nothing is there), replace or held."""
        if not os.path.lexists(dest):
            return "new" if not self.not_ours(dest) else "held"
        if dest.is_dir() and project_hash(dest, FolderRules.of(self.rules, whole=plugin), p.get("dropped", []),
                                          p.get("redacted", [])) == p["tree"]:
            return "same"
        return "held" if self.not_ours(dest) else "replace"

    def step_plugins(self) -> bool:
        o, changed = self.out, 0
        o.heading("Restoring plugins")
        for p in self.m["plugins"]:
            dest = self.home / p["path"][5:]
            name = p.get("pluginId") or dest.name
            status = self.folder_status(p, dest, plugin=True)
            if status == "same":
                continue
            if status == "held":
                o.warn(f"{name}: {self.not_ours(dest)}, left as it is")
                self.skipped.append(f"plugin {name}: {self.not_ours(dest)}, left as it is")
                continue
            changed += 1
            o.info(name + (f" ({p['status']})" if p.get("status") else "") + ("  (replaces the one here)" if status == "replace" else ""))
            if not self.dry:
                self.put_folder(self.bundle / "files" / p["path"], dest)
                self.changed.append(f"plugin {name}")
        if not changed:
            o.ok("All plugins are already in place")
        elif not self.dry and self.session:
            run(["omarchy-shell", "shell", "rescanPlugins"])
        self.home_refs_todo("plugins")
        return True

    def step_projects(self) -> bool:
        o, changed = self.out, 0
        o.heading("Restoring projects")
        for p in sorted(self.m["projects"], key=lambda p: p["path"]):
            # parents first, and each one checked only now: a nested one may have come with its parent
            rel = p["path"][5:]
            dest = self.home / rel
            if under(rel, self.declined):
                continue
            status = self.folder_status(p, dest, plugin=False)
            if status == "same":
                continue
            changed += 1
            if status == "held":
                o.warn(f"~/{rel}: {self.not_ours(dest)}, left as it is")
                self.declined.append(rel)
                self.manual.append(f"Project ~/{rel}: {self.not_ours(dest)}. The copy from the old machine was not used.")
                continue
            o.info(f"~/{rel}" + ("  (a different folder is there: you are asked whether to replace it)"
                                 if status == "replace" and self.dry else ""))
            if self.dry:
                continue
            if status == "replace" and not self.confirm(f"~/{rel} is here already and differs. Put it aside and use the one "
                                                        "from the old machine?", sensitive=True):
                self.declined.append(rel)
                self.manual.append(f"Project ~/{rel} differs from the one on the old machine and was left as it is. "
                                   "To take that one: run the file again with --only projects")
                continue
            self.put_folder(self.bundle / "files" / p["path"], dest)
            self.changed.append(f"project ~/{rel}" + (" (the one that was here is in the kept versions)" if status == "replace" else ""))
            if (dest / ".git/worktrees").is_dir() and self.src_user_home != str(self.home):
                self.manual.append(f"Linked worktrees of ~/{rel}: git -C {shlex.quote(str(dest))} worktree repair")
        if not changed:
            o.ok("All projects are already in place")
        self.home_refs_todo("projects")
        return True

    def home_refs_todo(self, group: str) -> None:
        """Projects and plugins are copied as they are, so that git sees no change. With another
        home folder, the files in them that still name the old one become a to-do."""
        old, new = self.src_user_home, str(self.home)
        if not old or old == new:
            return
        rx = home_pattern(old)
        found, roots = [], []
        for p in sorted(self.m[group], key=lambda p: p["path"]):
            base = self.home / p["path"][5:]
            # after a real run the folder here is the copy; a dry run looks at the copy in the file
            folder = self.bundle / "files" / p["path"] if self.dry else base
            hits = []
            for rel in p.get("home_refs", []):
                f = folder / rel
                hit = False
                with contextlib.suppress(OSError):
                    if f.is_symlink():
                        hit = bool(rx.search(os.fsencode(os.readlink(f))))
                    elif f.is_file() and f.stat().st_size <= SCAN_LIMIT:
                        hit = bool(rx.search(f.read_bytes()))
                if hit:
                    hits.append(f"~/{p['path'][5:]}/{rel}")
            if hits:
                found += hits
                if not any(base.is_relative_to(r) for r in roots):
                    roots.append(base)
        if not found:
            return
        text = f"{count(len(found), 'file')} in your {group} still name{'' if len(found) != 1 else 's'} the old home folder {old}"
        self.out.warn(text)
        self.manual.append(f"{text}: {some(found)}. They were copied unchanged so that git sees no change; change {old} to {new} "
                           f"where it matters. List them: grep -rlI --exclude-dir=.git -F {shlex.quote(old)} "
                           + " ".join(shlex.quote(str(r)) for r in roots))

    # -- settings ----------------------------------------------------------------

    def step_files(self) -> bool:
        o = self.out
        o.heading("Restoring settings")
        for it in self.kinds("remove-desktop"):
            f = self.home / ".local/share/applications" / it["data"]["file"]
            if os.path.lexists(f) and (held := self.outside(f)):
                self.skipped.append(f"launcher {it['label']}: {held}, left as it is")
            elif os.path.lexists(f):
                o.info(f"Remove launcher {it['label']}")
                if not self.dry:
                    with self.journal.change(f, move=True):
                        self.changed.append(f"removed launcher {it['label']}")
        for rec, dest, data, notes, status in self.planned_files():
            rel = dest.relative_to(self.home).as_posix()
            if status == "machine-local":
                self.skipped.append(f"~/{rel}: kept this machine's own (different model)")
            elif status == "no-target":
                self.skipped.append(f"~/{rel}: a link to {os.fsdecode(data)}, which is not here")
            elif status == "held":
                o.warn(f"~/{rel}: {notes[0]}, left as it is")
                if rec["type"] == "symlink":
                    self.skipped.append(f"~/{rel}: {notes[0]}, left as it is")
                else:
                    self.hand_over(rel, data, notes[0])
            else:
                if rec["type"] != "symlink":
                    self.expected[rel] = sha256_bytes(data)
                if status != "same":
                    o.info(("New " if status == "write" else "Update ") + f"~/{rel}" + (f"  ({'; '.join(notes)})" if notes else ""))
                    self.skipped += [f"~/{rel}: {n[len('left out'):].lstrip(': ')}" for n in notes if n.startswith("left out")]
                    if not self.dry:
                        if rec["type"] == "symlink":
                            self.put_link(dest, os.fsdecode(data))
                        else:
                            self.put_file(dest, data, rec.get("mode", 0o644))
                        self.changed.append(f"~/{rel}")
        return True

    def hand_over(self, rel: str, data: bytes, why: str) -> None:
        """A file that was not put in place is laid out for the person to compare."""
        text = f"~/{rel} is {why} and stays as it is. "
        if not self.dry:
            private_folder(self.state / "not-placed")
            place = self.state / "not-placed" / rel
            atomic_write(place, data)
            text += f"The version from the old machine: {place}"
        self.manual.append(text)

    def step_desktop(self) -> bool:
        self.out.heading("Refreshing launchers, icons and fonts")
        if self.dry:
            self.out.info("Would refresh the launcher, icon and font caches")
            return True
        apps = self.home / ".local/share/applications"
        if apps.is_dir():
            run(["update-desktop-database", str(apps)])
        icons = self.home / ".local/share/icons/hicolor"
        if icons.is_dir():
            run(["gtk-update-icon-cache", "-f", "-t", str(icons)])
        if (self.home / ".local/share/fonts").is_dir():
            run(["fc-cache", "-f"])
        self.out.ok("Done")
        return True

    def step_appearance(self) -> bool:
        o = self.out
        o.heading("Theme, background, font and icons")
        if "appearance" not in self.items:
            o.info("Not selected")
            return True
        want = {k: str(self.src.get(k) or "") for k in ("theme", "background", "font", "icons")}
        if not self.session:
            self.manual.append(f"Set the theme: omarchy theme set {shlex.quote(want['theme'])}" if want["theme"] else "Set your theme")
            o.warn("No Hyprland session: set the theme later")
            return True
        if want["background"]:
            name, theme = Path(want["background"]).name, want["theme"]
            places = [Path(os.fsdecode(self.rewrite(os.fsencode(want["background"])))),
                      self.home / ".local/state/omarchy/current/theme/backgrounds" / name,
                      self.home / ".config/omarchy/themes" / theme / "backgrounds" / name,
                      self.home / ".config/omarchy/backgrounds" / theme / name,
                      self.env.omarchy / "themes" / theme / "backgrounds" / name]
            want["background"] = str(next((p for p in places if p.is_file()), ""))
            if not want["background"]:
                self.skipped.append(f"background {name}: not found")
        if not self.dry and not (self.state / "look.json").exists():
            atomic_write(self.state / "look.json", json.dumps(current_look(self.env)).encode())    # for --rollback
        self.set_look(want)
        return True

    def set_look(self, want: dict) -> None:
        """Sets the theme, then the background, the font and the icons, where they differ from now."""
        for what, command in (("theme", "omarchy-theme-set"), ("background", "omarchy-theme-bg-set"),
                              ("font", "omarchy-font-set"), ("icons", "omarchy-icons-set")):
            value = want.get(what) or ""
            # the theme brings a background of its own, so what is set now is looked up each time
            now = current_look(self.env)[what]
            if not value or value == now or (what == "background" and os.path.realpath(value) == now):
                continue
            shown = Path(value).name if what == "background" else value
            self.out.info(f"{what.capitalize()} {shown}")
            if self.dry:
                continue
            if value.startswith("-") or run([command, value], capture=False).returncode != 0:
                self.skipped.append(f"{what} {shown}: could not be set")
            else:
                self.changed.append(f"{what} {shown}")

    # -- system --------------------------------------------------------------------

    def step_system(self) -> bool:
        o = self.out
        o.heading("System settings")
        etc = [r for r in self.m["files"] if r["path"].startswith("root/")]
        kernel = self.kinds("kernel")
        if not etc and not kernel:
            o.ok("Nothing selected")
            return True
        apple = self.hw["apple_silicon"]
        for rec in etc:
            path = "/" + rec["path"][5:]
            it = self.items.get(rec["item"], {})
            when, package = it.get("data", {}).get("when", ""), it.get("data", {}).get("package", "")
            if when == "apple-silicon" and not apple:
                self.skipped.append(f"{path}: only for Apple Silicon")
            elif package and not self.package_here(package):
                self.skipped.append(f"{path}: only with {package}, which is not installed here")
            else:
                self.system_file(rec, path, it.get("detail", ""))
        for it in kernel:
            param, when = it["data"]["param"], it["data"].get("when", "")
            if when == "apple-silicon" and not apple:
                self.skipped.append(f"kernel parameter {param}: only for Apple Silicon")
            elif param not in read_text(self.env.sys("/proc/cmdline")).split():
                o.info(f"Kernel parameter {param}: to-do in the report")
                self.manual.append(f"Kernel parameter {param} ({it['data'].get('label') or 'set on the old machine'}): "
                                   "add it to the boot loader's settings yourself if you want it here")
        return True

    def system_now(self, dest: Path) -> tuple[bytes | None, str]:
        """What is at the place of a system file, and why it has to stay, if there is a reason."""
        if why := self.not_for_root(dest):
            return None, why
        try:
            info = os.lstat(dest)
        except FileNotFoundError:
            return None, ""
        except OSError:
            return None, "not readable for you"
        if stat.S_ISLNK(info.st_mode):
            return None, f"a link to {os.readlink(dest)}"
        data = read_bytes(dest)
        return data, "" if data is not None else "not readable for you"

    def system_file(self, rec: dict, path: str, detail: str) -> None:
        """Offers one system file, with what it changes, and writes it as root."""
        o, dest = self.out, self.env.sys(path)
        source = (self.bundle / "files" / rec["path"]).read_bytes()
        data = self.rewrite(source) if rec.get("text") else source
        if read_bytes(dest) == data:
            return
        before, why = self.system_now(dest)
        if why:
            o.warn(f"{path}: {why}, left as it is")
            self.skipped.append(f"{path}: {why}, left as it is")
            return
        mode = 0o755 if rec.get("mode", 0o644) & 0o100 else 0o644
        o.info(f"{path}: {detail}" + ("  (home folder path adjusted)" if data != source else ""))
        new = data.decode(errors="replace").splitlines()
        view = list(difflib.unified_diff((before or b"").decode(errors="replace").splitlines(), new, "here", "from the old machine",
                                         lineterm="")) if before is not None else new
        if not is_text(data) or not is_text(before or b""):
            view = [f"a binary file, {human(len(data))}"]
        for line in view[:20]:
            o.info(f"    {line}")
        if len(view) > 20:
            o.info(f"    … {len(view) - 20} more lines")
        if self.dry:
            return
        hint = "[y] install (sudo)   [N] skip" + ("   [v] view all  " if len(view) > 20 else "  ")
        answer = self.ask(hint)
        if answer[:1] == "v" and len(view) > 20:
            for line in view[20:]:
                o.info(f"    {line}")
            answer = self.ask("[y] install (sudo)   [N] skip  ")
        if answer not in ("y", "yes", "j", "ja"):
            self.skipped.append(f"{path}: not installed")
            return
        if self.system_now(dest) != (before, ""):
            self.skipped.append(f"{path}: it changed while you were asked, left as it is")
            return
        old = ""
        if before is not None:      # not part of --rollback, but there to go back to
            kept = free_name(private_folder(self.state / "system-files") / path.lstrip("/"))
            atomic_write(kept, before)
            old = f" (the version from before: {kept})"
        if self.file_as_root(dest, data, mode) and read_bytes(dest) == data:
            self.changed.append(path + old)
            self.reboot = self.reboot or not path.startswith("/usr/local/")
        else:
            self.skipped.append(f"{path}: could not be installed")

    def step_services(self) -> bool:
        o = self.out
        o.heading("Services and groups")
        if have(SYSTEMCTL):
            if self.kinds("user-unit") and not self.dry:
                run([SYSTEMCTL, "--user", "daemon-reload"])
            for user in (True, False):
                units = [it["data"]["unit"] for it in self.kinds("user-unit" if user else "system-unit")
                         if (not user or it["data"].get("enabled")) and self.unit_present(it, user)
                         and self.unit_needs_start(it["data"]["unit"], user)]
                if not units:
                    continue
                o.info(f"{'Background' if user else 'System'} services: " + " ".join(units))
                if self.confirm("Enable and start them?" if user else "Enable and start them (sudo)?", default=True, sensitive=not user):
                    for unit in units:
                        self.start_unit(unit, user)
                elif not self.dry:
                    self.manual.append(f"Start services, as on the old machine: {'systemctl --user' if user else 'sudo systemctl'} "
                                       "enable --now " + " ".join(units))
        groups = [it["data"]["group"] for it in self.kinds("group") if self.group_missing(it["data"]["group"])]
        if groups:
            o.info("Groups: " + " ".join(groups) + ("  (some give root rights, such as wheel and docker)"
                                                    if ROOT_GROUPS & set(groups) else ""))
            if self.confirm(f"Add {self.env.user} to them (sudo)?", sensitive=True) \
                    and self.sudo(["/usr/bin/usermod", "-aG", ",".join(groups), self.env.user]):
                self.relogin = True
                self.changed.append("added to the groups " + " ".join(groups))
            elif not self.dry:
                self.manual.append(f"Groups you had on the old machine: sudo usermod -aG {','.join(groups)} {self.env.user}")
        return True

    def group_missing(self, name: str) -> bool:
        """The group exists here and does not have this account."""
        try:
            group = grp.getgrnam(name)
            return self.env.user not in group.gr_mem and pwd.getpwnam(self.env.user).pw_gid != group.gr_gid
        except KeyError:
            return False

    def unit_needs_start(self, unit: str, user: bool) -> bool:
        """Not enabled yet, or enabled but failed: it may have started before its settings came."""
        scope = ["--user"] if user else []
        if run([SYSTEMCTL, *scope, "is-enabled", "--", unit]).stdout.strip() != "enabled":
            return True
        return run([SYSTEMCTL, *scope, "is-failed", "--quiet", "--", unit]).returncode == 0

    def start_unit(self, unit: str, user: bool) -> None:
        scope, what = (["--user"], "service") if user else ([], "system service")
        argv = [SYSTEMCTL, *scope, "enable", "--now", "--", unit]
        if (run(argv).returncode == 0) if user else self.sudo(argv):
            self.changed.append(f"enabled and started {what} {unit}")
        elif run([SYSTEMCTL, *scope, "is-enabled", "--", unit]).stdout.strip() == "enabled":
            self.skipped.append(f"{what} {unit}: enabled, but it does not start "
                                f"(see journalctl {'--user ' if user else ''}-b -u {unit})")
        else:
            self.skipped.append(f"{what} {unit}: could not be enabled")

    def unit_present(self, it: dict, user: bool) -> bool:
        """A service can only be enabled when its unit file is on this machine. A dry run on a
        fresh machine cannot know yet, unless its package is one this run leaves out."""
        unit = it["data"]["unit"]
        name = re.sub(r"@[^.]+\.", "@.", unit)     # an instance of a template unit
        dirs = ([self.home / ".config/systemd/user", self.env.sys("/etc/systemd/user"),
                 self.env.sys("/usr/lib/systemd/user")] if user
                else [self.env.sys("/etc/systemd/system"), self.env.sys("/usr/lib/systemd/system")])
        if any((d / n).exists() for d in dirs for n in {unit, name}):
            return True
        package = it["data"].get("package")
        if self.dry and not (package and (self.hardware_packages([package]) or package in self.unavailable)):
            return True
        self.skipped.append(f"service {unit}: not on this machine" + (f" ({package} is not installed)" if package else ""))
        return False

    def step_extras(self) -> bool:
        o = self.out
        o.heading("App extras")
        settings = [it.get("data", {}) for it in self.kinds("files")]
        for d in settings:
            self.manual += d.get("todo", [])
        if any(d.get("after") == "mise" for d in settings) and have("mise"):
            o.info("mise install: the tools in your mise settings, for this processor")
            if self.confirm("Run it?", default=True, sensitive=True):
                if run(["mise", "install"], capture=False).returncode != 0:
                    self.skipped.append("mise install failed; run it again later")
                else:
                    self.changed.append("mise tools installed for this processor")
            elif not self.dry:
                self.manual.append("Install your tools: mise install")
        exts = [e for it in self.kinds("vscode-extensions") for e in it["data"]["extensions"] if EXTENSION_NAME.fullmatch(e)]
        code = vs_code()
        if exts and not code:
            self.manual.append("Install VS Code, then its extensions: " + " ".join(exts))
        elif exts:
            here = {e.lower() for e in lines(run([code, "--list-extensions"]).stdout)}
            todo = [e for e in exts if e.lower() not in here]
            if todo:
                o.info(f"VS Code extensions ({len(todo)}): " + " ".join(todo))
                if self.confirm("Install them?", default=True, sensitive=True):
                    for e in todo:
                        ok = run([code, "--install-extension", e], timeout=600).returncode == 0
                        (self.changed if ok else self.skipped).append(f"VS Code extension {e}" + ("" if ok else ": not installed"))
                elif not self.dry:
                    self.manual.append("Install the VS Code extensions: " + " ".join(todo))
        return True

    # -- the end ---------------------------------------------------------------------

    def step_verify(self) -> bool:
        o = self.out
        o.heading("Checking the result")
        if self.dry:
            o.info("Skipped in a dry run")
            return True
        bad = [rel for rel, digest in self.expected.items() if sha256_bytes(read_bytes(self.home / rel) or b"") != digest]
        for rel in bad:
            o.warn(f"Differs after writing: ~/{rel}")
        if not bad:
            o.ok(f"{count(len(self.expected), 'file')} match{'' if len(self.expected) != 1 else 'es'}")
        if not self.session:
            return True
        self.reload()
        errors = run(["hyprctl", "configerrors"]).stdout.strip()
        if errors and "no errors" not in errors.lower():
            o.warn("Hyprland reports config errors:")
            for line in errors.splitlines()[:10]:
                o.warn("  " + line)
        else:
            o.ok("Hyprland config loads without errors")
        ids = [p["pluginId"] for p in self.m["plugins"] if p.get("pluginId")]
        listed = ""
        for _try in range(10):      # the shell takes a moment to answer
            listed = run(["omarchy-shell", "shell", "listPlugins"]).stdout
            if all(i in listed for i in ids):
                break
            time.sleep(2)
        missing = [i for i in ids if i not in listed]
        if missing:
            o.warn("Plugins the shell does not list yet: " + ", ".join(missing))
        else:
            o.ok(f"The shell lists all {len(ids)} plugins")
        return True

    def reload(self) -> None:
        run(["hyprctl", "reload"])
        # its output goes nowhere: the new shell would keep a pipe open, and nobody would see the end
        with contextlib.suppress(OSError, subprocess.TimeoutExpired):
            subprocess.run(["omarchy-restart-shell"], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                           stderr=subprocess.DEVNULL, timeout=180)

    def step_report(self) -> bool:
        o = self.out
        o.heading("Report")
        manual = list(self.manual)
        manual += [f"Install again by hand: {r['label']} ({r['detail']})" for r in self.m.get("reminders", [])]
        never: dict[str, list] = {}
        for n in self.m.get("never", []):
            never.setdefault(n["reason"], []).append(n["label"])
        if never:
            manual.append("These were on the old machine and never travel. Sign in again, or copy what you need yourself: "
                          + "; ".join(f"{reason} ({', '.join(paths)})" for reason, paths in never.items()))
        if self.relogin:
            manual.append("Log out and in again so the new group memberships apply.")
        if self.reboot:
            manual.append("Reboot so the system settings take effect.")
        text = ["Move restore report", f"Transfer {self.m['id']}"]
        if self.runs > 1:
            text.append(f"Run {self.runs} times; the lists cover all runs.")
        text.append("")
        if self.dry:
            text += [("Dry run: nothing was changed. A real run skips the steps marked “done in an earlier run” "
                      "(--restart repeats them); the others show what it does." if self.done_earlier else
                      "Dry run: nothing was changed. The steps above show what a real run does."), ""]
        else:
            text += ["Changed:"] + [f"  - {c}" for c in dict.fromkeys(self.changed) or ["nothing"]] + [""]
        text += ["Left out:"] + [f"  - {s}" for s in dict.fromkeys(self.skipped) or ["nothing"]] + [""]
        text += ["To do by hand:"] + [f"  - {m}" for m in dict.fromkeys(manual) or ["nothing"]] + [""]
        if not self.dry and self.journal.open():
            text += [f"What was in your home folder before is in {self.state / 'kept'}; --rollback puts it back. "
                     f"Once all is well you can delete {self.state}.", ""]
        text = [clean(line) for line in text]
        for line in text:
            print("  " + line if line else "")
        if not self.dry:
            atomic_write(self.state / "report.txt", ("\n".join(text) + "\n").encode())
            o.info(f"Saved to {self.state / 'report.txt'}")
        return True

    def load_record(self) -> None:
        """What earlier runs of this file did, so that the report covers all of them."""
        record = load_json(self.state / "record.json")
        self.runs = int(record.get("runs") or 0) + 1
        for key in ("changed", "skipped", "manual"):
            getattr(self, key)[:0] = record.get(key) or []

    def save_record(self) -> None:
        if not self.dry:
            record = {"runs": self.runs, **{k: list(dict.fromkeys(getattr(self, k))) for k in ("changed", "skipped", "manual")}}
            atomic_write(self.state / "record.json", (json.dumps(record, indent=1) + "\n").encode())

    @contextlib.contextmanager
    def alone(self):
        """One run at a time, in a state folder nobody else can look into."""
        private_folder(self.state.parent)
        private_folder(self.state)
        with open(self.state / "lock", "a") as lock:
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError as e:
                raise Problem("This transfer is already running in another window") from e
            self.journal = Journal(self.home, self.state)       # as it is now that nobody else writes to it
            yield

    def runs_step(self, step: str) -> bool:
        if step in ("preflight", "report"):
            return True
        return step not in self.skip and (not self.only or step in self.only)

    def run(self) -> int:
        if self.dry:
            return self.run_steps()
        with self.alone():
            if self.args.restart:
                if (self.state / "steps").exists():
                    remove_tree(self.state / "steps")
                (self.state / "record.json").unlink(missing_ok=True)
            self.load_record()
            return self.run_steps()

    def run_steps(self) -> int:
        for step in STEPS:
            if not self.runs_step(step):
                continue
            if step not in ("preflight", "report", "verify") and step not in self.only and self.done(step):
                if not self.dry:
                    self.out.info(f"{step}: done in an earlier run")
                    continue
                # a dry run still compares, but says that a real run skips the step
                self.out.mark = "  (done in an earlier run: a real run skips it)"
                self.done_earlier = True
            try:
                ok = getattr(self, f"step_{step}")()
            except Exception as e:      # say where it stopped
                said = str(e) if isinstance(e, (Problem, Outside)) else f"{type(e).__name__}: {e}"
                self.out.error(f"Stopped at {step}: {said}")
                self.out.error("Run the file again to continue. If it stops here again, send this message along.")
                return 1
            finally:                    # also when it was stopped from outside: the report knows what was done
                self.out.mark = ""
                if step != "preflight":
                    self.save_record()
            if step == "preflight" and not ok:
                return 1
            if step != "report" and self.out.lines == 0:
                self.out.ok("Nothing to do")
            if step not in ("preflight", "report", "verify"):
                self.mark(step)
        return 0

    def rollback(self) -> int:
        o = self.out
        o.heading("Rolling back")
        if not self.state.is_dir() or not (self.journal.open() or (self.state / "look.json").exists()):
            o.error("This transfer changed nothing on this machine, or it was rolled back already.")
            return 1
        with self.alone():
            changes = [c for c in self.journal.open() if not c.get("folder")]
            o.info(f"{count(len(changes), 'change')} in your home folder. The versions of now are moved to "
                   f"{self.state}, not deleted.")
            if not self.confirm("Put your home folder back the way it was before the transfer?"):
                return 1
            bad = self.journal.undo(o.warn)
            look = {what: v for what, v in load_json(self.state / "look.json").items() if isinstance(v, str)}
            if look and self.session:
                self.set_look(look)
            elif look.get("theme"):
                o.warn(f"No Hyprland session: set the theme from before yourself: omarchy theme set {shlex.quote(look['theme'])}")
            if bad:
                o.error(f"{count(bad, 'change')} could not be undone. Fix the problem and run --rollback again.")
                return 1
            for name in ("look.json", "record.json"):
                (self.state / name).unlink(missing_ok=True)
            if self.journal.file.exists():
                self.journal.file.rename(free_name(self.state / f"journal-{time.strftime('%Y%m%d-%H%M%S')}.jsonl"))
            if (self.state / "steps").exists():
                remove_tree(self.state / "steps")
            o.ok("Settings, plugins, projects, launchers and downloaded apps are back as they were.")
            o.info(f"Installed packages, services, groups and system files stay: {self.state / 'report.txt'} lists them.")
            if self.session:
                self.reload()
        return 0


# ---------------------------------------------------------------------------
# Command line
# ---------------------------------------------------------------------------

def step_names(text: str | None) -> set:
    names = {n.strip() for n in (text or "").split(",") if n.strip()}
    if unknown := names - set(STEPS):
        raise Problem(f"Unknown step: {', '.join(sorted(unknown))}. The steps are {', '.join(STEPS)}")
    return names


def do_inventory(env: Env, args) -> int:
    out = Out(porcelain=args.porcelain, stream=sys.stderr)
    clear_leftovers(env.home / ".cache" / NAME)
    rules = load_rules(ENGINE_DIR, env.home)
    sel = Selection.load(Path(args.selection) if args.selection else selection_path(env))
    cleanup_off = {i.split(":", 1)[1] for i in sel.off if i.startswith("cleanup:")}
    inv = Collector(env, rules, cleanup_off, out, selection=sel).collect()
    if args.json:
        json.dump(inv.to_json(sel), sys.stdout)
        print()
        return 0
    for it in inv.items:
        print(clean(f"[{'x' if sel.selected(it) else ' '}] {it.tab:9} {it.section:28} {it.label}  {it.detail}"))
    return 0


def main(argv: list[str] | None = None, env: Env | None = None) -> int:
    p = argparse.ArgumentParser(prog=NAME, description="Move an Omarchy setup to another machine.")
    p.add_argument("--version", action="version", version=f"{NAME} {VERSION}")
    sub = p.add_subparsers(dest="command", required=True)

    s = sub.add_parser("inventory", help="list what this machine has")
    s.add_argument("--json", action="store_true")
    s.add_argument("--selection", help=f"selection file (default ~/.config/{NAME}/selection.json)")
    s.add_argument("--porcelain", action="store_true", help="progress lines on stderr")

    s = sub.add_parser("export", help="build the transfer file")
    s.add_argument("--out", help=f"folder for the file (default ~/{NAME})")
    s.add_argument("--selection", help=f"selection file (default ~/.config/{NAME}/selection.json)")
    s.add_argument("--encrypt", action="store_true", help="protect the file with a password (gpg)")
    s.add_argument("--request-stdin", action="store_true",
                   help="read one line of JSON from stdin: password, selection and known (the ids that may travel)")
    s.add_argument("--dry-run", action="store_true", help="only show the report")
    s.add_argument("--porcelain", action="store_true", help="tab-separated lines for the panel")

    s = sub.add_parser("save-selection", help="store a selection read as JSON from stdin")
    s.add_argument("--selection", help=f"selection file (default ~/.config/{NAME}/selection.json)")

    s = sub.add_parser("run", help="restore from an unpacked transfer file")
    s.add_argument("--bundle", required=True)
    s.add_argument("--dry-run", action="store_true", help="show what would change, change nothing")
    s.add_argument("--yes", action="store_true",
                   help="answer yes, except for AUR builds, downloads (also mise tools and VS Code extensions), "
                        "removing packages, replacing a project, system files and services, and groups")
    s.add_argument("--only", metavar="STEPS", help="run only these steps, separated by commas: " + ", ".join(STEPS))
    s.add_argument("--skip", metavar="STEPS", help="leave these steps out")
    s.add_argument("--restart", action="store_true", help="start over instead of continuing")
    s.add_argument("--rollback", action="store_true", help="put the home folder back as it was before")

    args = p.parse_args(argv)
    env = env or Env.here()
    if args.command == "inventory":
        return do_inventory(env, args)
    if args.command == "export":
        return do_export(env, args, Out(porcelain=args.porcelain))
    if args.command == "save-selection":
        try:
            data = json.load(sys.stdin)
        except ValueError as e:
            raise Problem("No valid selection on stdin") from e
        Selection.of(data if isinstance(data, dict) else {}).save(Path(args.selection) if args.selection else selection_path(env))
        return 0
    clear_leftovers(env.home / ".cache" / NAME)
    restore = Restore(env, Path(args.bundle), args, Out())
    return restore.rollback() if args.rollback else restore.run()


def start(argv: list[str] | None = None, env: Env | None = None) -> int:
    """main() with one line instead of a traceback for what the person can act on."""
    for sig in (signal.SIGTERM, signal.SIGHUP):     # stopped from outside: tidy up on the way out
        signal.signal(sig, lambda n, _frame: sys.exit(128 + n))
    words = sys.argv[1:] if argv is None else argv
    out = Out(porcelain="--porcelain" in words, stream=sys.stderr if "inventory" in words[:1] else None)
    for stream in (sys.stdout, sys.stderr):     # a terminal without UTF-8 shows ? for what it does not know
        stream.reconfigure(errors="replace")
    try:
        return main(argv, env)
    except Problem as e:
        out.error(str(e))
    except KeyboardInterrupt:
        print("\nStopped. Run the same command again to continue.", file=sys.stderr)
        return 130
    except OSError as e:
        out.error(f"{e.strerror or e}: {e.filename}" if e.filename else str(e))
    return 1


if __name__ == "__main__":
    sys.exit(start())
