"""What must never happen again: each test stands for a bug or a weakness Move once had, or for
something its README promises.

Run: python3 -m unittest discover -s tests -v
"""

import ast
import contextlib
import fcntl
import http.server
import io
import json
import os
import pty
import pwd
import re
import select
import shutil
import signal
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import unittest
import urllib.request
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from test_move import DRIVER, ENGINE, FAKE_KEY, FAKE_TOKEN, FAKE_URL_SECRET, PWA, SHIMS, YES, World, elf, git, make_plugin, write

import move

ESCAPES = "\x1b]0;owned\x07\x1b[2J\u202egnp"


def tree(folder: Path) -> dict:
    """What is in a folder: files with their text, links with where they lead, folders."""
    return {p.relative_to(folder).as_posix(): os.readlink(p) if p.is_symlink() else p.read_text() if p.is_file() else None
            for p in folder.rglob("*")}


def fake(start: str, n: int, chars: str = "aB3dE5gH7") -> str:
    """Something that looks like a token, put together here so that this file holds none."""
    return start + (chars * n)[:n]


class SmallWorld(World):
    """Two machines with next to nothing on them: each test adds what it is about."""

    def build_source(self):
        h, r, d = self.src_home, self.src_root, self.src_data
        write(r / "proc/cmdline", "quiet\n")
        write(h / ".config/hypr/bindings.lua", "-- mine\n")
        for name in ("native", "foreign", "installed"):
            write(d / name, "")
        for name in ("unit_paths.json", "owners.json", "provides.json"):
            write(d / name, "{}")

    def build_downloads(self):
        self.github = write(self.tmp / "github.json", "{}")

    def unpack(self, run_file: Path, password: str = "") -> bytes:
        payload = run_file.read_bytes().partition(b"\n__OMARCHY_MOVE_PAYLOAD__\n")[2]
        if password:
            home = Path(tempfile.mkdtemp(dir=self.tmp))
            payload = subprocess.run(["gpg", "--homedir", str(home), "--batch", "--quiet", "--pinentry-mode", "loopback",
                                      "--passphrase", password, "-d"], input=payload, capture_output=True, check=True).stdout
        return subprocess.run(["zstd", "-dc"], input=payload, capture_output=True, check=True).stdout

    def names(self, run_file: Path, password: str = "") -> list[str]:
        """The paths of what is in a transfer file."""
        with tarfile.open(fileobj=io.BytesIO(self.unpack(run_file, password))) as tar:
            return tar.getnames()

    def contents(self, run_file: Path, password: str = "") -> bytes:
        """Everything in a transfer file, unpacked, to look for what must not be in it."""
        return self.unpack(run_file, password)


class Case(unittest.TestCase):
    def folder(self) -> Path:
        tmp = Path(tempfile.mkdtemp(prefix="move-test-"))
        self.addCleanup(move.remove_tree, tmp)
        return tmp

    def world(self) -> SmallWorld:
        return SmallWorld(self.folder())

    def machine(self) -> move.Restore:
        """The restore of an empty transfer file on a machine with nothing on it, without a terminal."""
        self.tmp = self.folder()
        self.home, self.root, self.other = self.tmp / "home", self.tmp / "root", self.tmp / "other"
        for folder in (self.home, self.root / "etc", self.other):
            folder.mkdir(parents=True)
        write(self.tmp / "bundle/manifest.json", json.dumps({
            "tool": move.NAME, "format": move.FORMAT, "id": "t", "items": [], "files": [], "plugins": [], "projects": [],
            "source": {"model": "Mac", "arch": "aarch64", "platform": "aarch64/apple", "home": "/home/x"}}))
        return move.Restore(move.Env(home=self.home, omarchy=self.tmp, root=self.root, root_uid=os.getuid(), user="t"),
                            self.tmp / "bundle", SimpleNamespace(dry_run=False, yes=False, only="", skip=""),
                            move.Out(porcelain=True, stream=io.StringIO()))


# ---------------------------------------------------------------------------
# Pure functions
# ---------------------------------------------------------------------------

class TestSecrets(Case):
    HEX, UPPER, DIGITS = "0a1b2c3d4e5f", "A1B2C3D4E5F6G7H8", "9876543210"

    def test_tokens_are_found_everywhere(self):
        tokens = {
            "GitHub token": [fake("ghp_", 36), fake("gho_", 36), fake("github_pat_", 60)],
            "GitLab token": [fake("glpat-", 20), fake("glrt-", 24)],
            "Slack token": [fake("xoxb-", 40, self.DIGITS), fake("xapp-1-", 40, self.UPPER)],
            "API key": [fake("sk-ant-api03-", 60), fake("sk-proj-", 48), fake("sk-or-v1-", 64, self.HEX)],
            "AWS key": [fake("AKIA", 16, self.UPPER)],
            "Google API key": [fake("AIza", 35), fake("GOCSPX-", 28), fake("ya29.", 60)],
            "access token": [fake("npm_", 36), fake("pypi-", 80), fake("hf_", 34), fake("dckr_pat_", 27), fake("sk_live_", 24),
                             fake("tskey-auth-", 24), fake("dop_v1_", 64, self.HEX), fake("glsa_", 41), fake("hvs.", 30),
                             fake("SG.", 22) + "." + fake("", 43)],
            "bot token": [fake("", 9, self.DIGITS) + ":AA" + fake("", 33)],
            "login token": [fake("eyJ", 20) + "." + fake("eyJ", 40) + "." + fake("", 43)],
            "WireGuard key": ["PrivateKey = " + fake("", 43) + "=", "presharedkey=" + fake("", 43) + "="],
            "login header": ["Authorization: Bearer " + fake("", 32), '"authorization": "Basic ' + fake("", 24) + '"'],
            "password in a URL": [FAKE_URL_SECRET, "postgres://app:" + "S3cretPw" + "@db.example:5432/x",
                                  "redis://:" + "S3cretPw" + "@localhost:6379/0"],
            "private key": [FAKE_KEY, json.dumps(FAKE_KEY), FAKE_KEY.replace("OPENSSH ", ""),
                            fake("AGE-SECRET-KEY-1", 58, self.UPPER)],
        }
        for kind, samples in tokens.items():
            for text in samples:
                for around in ("{}", "x = '{}';\n", '{{"text": "see {} there"}}\n'):
                    hits = [k for k, _line in move.scan_bytes(around.format(text).encode(), move.STRICT)]
                    self.assertIn(kind, hits, around.format(text))
                if kind != "private key":
                    new, kinds = move.redact_secrets(f"a {text} b".encode())
                    self.assertIn(b"<hidden>", new, text)
                    self.assertEqual(move.scan_bytes(new, move.STRICT), [], new)
                    self.assertEqual(move.redact_secrets(new), (new, []))     # a second time changes nothing

    def test_passwords_in_settings_are_found(self):
        for text in ('password = "hunter22"', "passwd: hunter22", "pass=hunter22", "<password>hunter22</password>",
                     "sshpass -p hunter22 ssh nas", "--password=hunter22", "--token hunter22x", 'api_key = "abcd1234efgh"',
                     '"clientSecret": "abcd1234efgh"', "psk=abcd1234efgh", "encryption-key: abcd1234efgh"):
            self.assertTrue(move.look(".config/app/settings.ini", text.encode()), text)
            self.assertEqual(move.look(".config/app/README.md", text.encode()), [], text)     # a text that only talks

    def test_settings_that_are_no_secrets(self):
        for text in ('key = "SUPER + K"', "keyboard = us", "api_key = ${API_KEY}", 'token = "<your token>"', 'password = "********"',
                     "password-store=basic", 'password_command = "pass show mail"', "max_tokens: 8192", "key: ctrl+shift+a",
                     "secret-service = true", "askpass = /usr/bin/ksshaskpass", "sshpass -p $PW ssh x", "--password=$(pass show x)",
                     "identityfile = ~/.ssh/id_ed25519", "password: !secret wifi", "passphrase = cmd:rbw get x", "tokens = 1234567890",
                     "apiKey: process.env.KEY", "key_bindings = normal", "pwd = /home/ann", "password = prompt", "token: null",
                     "passcode = 0", "secretKey: getSecret()", "password = none", "https://user:password@host/"):
            self.assertEqual(move.look(".config/app/settings.ini", text.encode()), [], text)

    def test_text_about_private_keys_is_no_key(self):
        head = FAKE_KEY.split("\n")[0]
        for text in (f"grep -q '{head}' file", f"{head}\n...\n", f"starts with {head} and ends"):
            self.assertEqual(move.scan_bytes(text.encode(), (move.PRIVATE_KEY,)), [], text)

    def test_binary_files_are_left_alone_or_left_out(self):
        self.assertEqual(move.without_secrets(b"\0\1data"), (b"\0\1data", [], ""))
        new, _kinds, why = move.without_secrets(b"SQLite\0" + FAKE_TOKEN.encode())
        self.assertIsNone(new)          # <hidden> would break it
        self.assertEqual(why, "holds a GitHub token")

    def test_search_is_not_slowed_down_by_a_hostile_file(self):
        for text in (b"sk-", b"-eyJ", b"password", b"://a:", b"authorization:", b"<pass", b"-----BEGIN ", b"token=a."):
            data = text * (3 * move.MB // len(text))
            start = time.monotonic()
            move.scan_bytes(data, move.STRICT + move.SETTINGS)
            self.assertLess(time.monotonic() - start, 12, text)

    def test_unreadable_rsync_jobs_do_not_travel(self):
        self.assertEqual(move.omarsync_redact(b"{broken --password=hunter2"), (None, 0))
        self.assertEqual(move.omarsync_redact(b"[1]"), (None, 0))
        self.assertEqual(move.omarsync_redact(b'{"last": 5, "profiles": [3, {"job": null}]}')[1], 0)


class TestNamesAndPlaces(Case):
    def test_terminal_control_characters_never_get_out(self):
        text = move.clean(f"plugin{ESCAPES}\nnext line\tx\udc80")
        self.assertIsNone(move.CONTROL.search(text))
        self.assertIn("plugin", text)
        out = io.StringIO()
        o = move.Out(porcelain=True, stream=out)
        o.info(f"a{ESCAPES}\nresult\t/tmp/evil.run")
        self.assertEqual(len(out.getvalue().splitlines()), 1)       # no line of its own, no field of its own
        self.assertEqual(out.getvalue().count("\t"), 1)

    def test_home_folder_in_a_longer_path(self):
        rx = move.home_pattern("/home/ann")
        for text in (b"/home/ann", b"cd /home/ann/x", b"file:///home/ann/x", b"'/home/ann'", b"/home/ann:", b"/home/ann."):
            self.assertTrue(rx.search(text), text)
        for text in (b"/home/anna", b"/home/ann-old", b"/home/ann.old", b"/mnt/home/ann", b"backup/home/ann", b"/home/ann\xc3\xa9"):
            self.assertFalse(rx.search(text), text)

    def test_what_never_travels(self):
        rx = move.never_pattern([".ssh", ".config/google-chrome-*", ".*_history", ".local/share/*/Cookies"])
        for path in (".ssh", ".ssh/config", ".config/google-chrome-beta/Default/x", ".bash_history", ".local/share/app/Cookies"):
            self.assertTrue(rx.match(path), path)
        for path in (".sshx", "x/.ssh", ".config/google-chrome", ".local/share/a/b/Cookies", "notes/.bash_history"):
            self.assertFalse(rx.match(path), path)
        self.assertFalse(move.never_pattern([]).match(""))

    def test_rules_say_why(self):
        rules = move.load_rules(ENGINE.parent, self.folder())
        pairs = move.never_rules(rules)
        self.assertGreater(len(pairs), 250)
        self.assertEqual([p for p, why in pairs if not why], [])
        paths = {p for p, _why in pairs}
        for path in (".ssh", ".gnupg", ".aws", ".kube", ".config/gcloud", ".password-store", ".mozilla", ".config/chromium",
                     ".config/BraveSoftware", ".thunderbird", ".local/share/keyrings", ".config/gh"):
            self.assertIn(path, paths)

    def test_names_of_keys(self):
        names = move.load_rules(ENGINE.parent, self.folder())["secrets"]["names"]
        for name in (".env", ".env.local", "server.key", "id_ed25519", "id_ed25519.pub", "auth.json", "vault.kdbx", ".netrc"):
            self.assertTrue(move.key_name(name, names), name)
        for name in (".env.example", "keys.md", "auth.py", "credentials.json.template", "monkey.txt"):
            self.assertFalse(move.key_name(name, names), name)

    def test_unknown_steps_are_an_error(self):
        self.assertEqual(move.step_names("files, projects"), {"files", "projects"})
        with self.assertRaisesRegex(move.Problem, "Unknown step: flies"):
            move.step_names("flies")

    def test_names_from_the_file_are_checked_before_a_command_gets_them(self):
        tmp = self.folder()
        base = {"tool": move.NAME, "format": move.FORMAT, "id": "x", "files": [], "plugins": [], "projects": [], "items": []}

        def load(**change):
            write(tmp / "manifest.json", json.dumps({**base, **change}))
            return move.load_manifest(tmp)

        self.assertEqual(load()["id"], "x")
        for kind, key, bad in (("package", "name", "--config=/tmp/x"), ("aur", "name", "a b"), ("flatpak", "app", "-y"),
                               ("system-unit", "unit", "--now"), ("system-unit", "unit", "x.conf"), ("group", "group", "a,wheel"),
                               ("remove-desktop", "file", "../x.desktop")):
            with self.assertRaises(move.Problem, msg=bad):
                load(items=[{"kind": kind, "data": {key: bad}}])
        for path in ("home/../../etc/passwd", "root/usr/bin/sudo", "root/etc/../usr/bin/x", "/etc/passwd"):
            with self.assertRaises(move.Problem, msg=path):
                load(files=[{"path": path}])
        for change in ({"id": "../x"}, {"format": 1}, {"items": [{}]}, {"files": None}):
            with self.assertRaises(move.Problem, msg=change):
                load(**change)
        app = {"root": "/opt/app", "main": "/opt/app/app", "links": [{"path": "/usr/bin/app", "target": "/opt/app/app"}],
               "icons": [{"path": "~/.icons/app.png", "entry": "handapp/x/icons/0-app.png"}],
               "launchers": [{"file": "app.desktop", "entry": "handapp/x/applications/app.desktop"}]}
        load(items=[{"kind": "handapp", "data": app}])
        for change in ({"root": "/etc"}, {"root": "/opt/../etc"}, {"main": "/usr/bin/sudo"}, {"main": "~/../../etc/x"}, {"main": None},
                       {"links": [{"path": "/etc/profile.d/x.sh", "target": "/opt/app/app"}]},
                       {"links": [{"path": "/usr/bin/app", "target": "/etc/shadow"}]}, {"links": None},
                       {"icons": [{"path": "/etc/x.png", "entry": "handapp/x/icons/0-app.png"}]},
                       {"icons": [{"path": "~/x.png", "entry": "handapp/../../x"}]},
                       {"launchers": [{"file": "../x.desktop", "entry": "handapp/x/applications/app.desktop"}]},
                       {"launchers": [{"file": "x.desktop", "entry": "/etc/passwd"}]}):
            with self.assertRaises(move.Problem, msg=change):
                load(items=[{"kind": "handapp", "data": {**app, **change}}])

    def test_nothing_in_the_environment_changes_what_it_trusts(self):
        source = ENGINE.read_text()
        names = set(re.findall(r"os\.environ(?:\.get\(|\[)\"(\w+)\"", source))
        self.assertEqual(names, {"HOME", "OMARCHY_PATH", "HYPRLAND_INSTANCE_SIGNATURE", "NO_COLOR"})
        for tool in ("sudo", "git", "tar", "gpg", "pacman", "yay", "flatpak", "systemctl"):
            self.assertNotRegex(source, rf"(?:run|Popen|sudo)\(\[\"{tool}\"", f"{tool} by its name alone, whichever comes first in PATH")


class TestNetwork(Case):
    """fetch() against a server here; which addresses count is checked on its own."""

    @classmethod
    def setUpClass(cls):
        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                if self.path == "/elsewhere":
                    self.send_response(302)
                    self.send_header("Location", f"http://localhost:{cls.port}/ok")
                    self.end_headers()
                    return
                self.send_response(200)
                self.end_headers()
                with contextlib.suppress(OSError):
                    if self.path == "/slow":
                        for _ in range(100):
                            self.wfile.write(b"x")
                            self.wfile.flush()
                            time.sleep(0.1)
                    else:
                        self.wfile.write(b"x" * (1000 if self.path == "/ok" else 200_000))

            def log_message(self, *args):
                pass

        cls.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        cls.port = cls.server.server_address[1]
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def fetch(self, path, limit=100_000, **more):
        def here(url, hosts):
            if not url.startswith(f"http://127.0.0.1:{self.port}/"):
                raise ValueError("unexpected address")
        with mock.patch.object(move, "check_url", here), mock.patch.dict(os.environ, {"no_proxy": "*"}):
            return move.fetch(f"http://127.0.0.1:{self.port}{path}", (), limit, **more)

    def test_limits(self):
        self.assertEqual(self.fetch("/ok"), b"x" * 1000)
        with self.assertRaisesRegex(ValueError, "more than"):
            self.fetch("/large")
        start = time.monotonic()
        with self.assertRaises(TimeoutError):
            self.fetch("/slow", seconds=1)
        self.assertLess(time.monotonic() - start, 5)

    def test_redirects_only_to_known_hosts(self):
        with self.assertRaisesRegex(ValueError, "unexpected address"):
            self.fetch("/elsewhere")

    def test_addresses(self):
        for hosts in (move.AUR_HOSTS, move.GITHUB_API_HOSTS, move.GITHUB_FILE_HOSTS):
            for host in hosts:
                move.check_url(f"https://{host}/x", hosts)
        for url in ("http://github.com/x", "https://github.com.evil.example/x", "https://github.com@evil.example/", "file:///etc/passwd",
                    "https://user:pw@github.com/x", "https://github.com:8443/x", "https://evil.example/github.com", "ftp://github.com/"):
            with self.assertRaises(ValueError, msg=url):
                move.check_url(url, move.GITHUB_FILE_HOSTS)

    def test_a_broken_answer_is_an_ordinary_error(self):
        with mock.patch.object(urllib.request.OpenerDirector, "open", side_effect=move.http.client.BadStatusLine("x")):
            with self.assertRaises(OSError):
                move.fetch("https://github.com/x", move.GITHUB_FILE_HOSTS, 10)


# ---------------------------------------------------------------------------
# Files and folders
# ---------------------------------------------------------------------------

class TestFiles(Case):
    def test_only_looking_has_a_time_limit(self):
        """A program that never answers cannot stall the list; packing takes as long as it takes."""
        self.assertEqual(move.run(["sleep", "5"], timeout=0.1).returncode, 124)
        self.assertEqual(move.run(["sleep", "0.2"], timeout=0.1, capture=False).returncode, 0)
        for call in ast.walk(ast.parse(ENGINE.read_text())):
            if isinstance(call, ast.Call) and getattr(call.func, "id", "") == "run":
                names = {n.id for n in ast.walk(call) if isinstance(n, ast.Name)}
                self.assertFalse(names & {"TAR", "GPG"}, f"line {call.lineno}")

    def test_copies_only_regular_files(self):
        tmp = self.folder()
        src = write(tmp / "a", "text", 0o640)
        os.utime(src, ns=(1_700_000_000_000_000_000,) * 2)
        move.copy_file(src, tmp / "b")
        info = (tmp / "b").stat()
        self.assertEqual((info.st_mode & 0o777, info.st_mtime_ns), (0o640, 1_700_000_000_000_000_000))
        os.mkfifo(tmp / "fifo")
        os.symlink(src, tmp / "link")
        for name in ("fifo", "link"):
            with self.assertRaises(OSError, msg=name):
                move.copy_file(tmp / name, tmp / "c")
            self.assertFalse((tmp / "c").exists())
        with self.assertRaises(FileExistsError):        # never writes into something that is there
            move.copy_file(src, tmp / "b")
        self.assertIsNone(move.read_bytes(tmp / "fifo"))     # would wait forever
        self.assertEqual(move.load_json(tmp / "fifo"), {})

    def test_copies_folders_with_odd_things_in_them(self):
        tmp = self.folder()
        src = tmp / "src"
        write(src / "closed/file", "x")
        write(src / "readonly/file", "x")
        write(src / "secret", "x", 0)
        os.mkfifo(src / "fifo")
        os.symlink("nowhere", src / "dangling")
        os.chmod(src / "closed", 0)
        os.chmod(src / "readonly", 0o555)
        self.addCleanup(os.chmod, src / "closed", 0o700)
        left = []
        move.copy_tree(src, tmp / "dest", lambda rel, why: left.append(rel))
        self.assertEqual(sorted(left), ["closed", "secret"])
        self.assertEqual(os.readlink(tmp / "dest/dangling"), "nowhere")
        self.assertEqual((tmp / "dest/readonly/file").read_text(), "x")
        self.assertFalse((tmp / "dest/fifo").exists())
        with self.assertRaises(OSError):                # without a listener nothing is lost quietly
            move.copy_tree(src, tmp / "dest2")
        os.chmod(tmp / "dest/readonly", 0o555)
        move.remove_tree(tmp / "dest")
        self.assertFalse((tmp / "dest").exists())

    def test_files_are_private_from_the_start(self):
        tmp = self.folder()
        modes = []
        real = os.replace
        with mock.patch.object(os, "replace", lambda a, b: (modes.append(os.stat(a).st_mode & 0o777), real(a, b))):
            move.atomic_write(tmp / "x", b"1")
            move.atomic_write(tmp / "y", b"1", 0o4755)
        self.assertEqual(modes, [0o600, 0o755])         # and never a special right
        self.assertEqual(sorted(p.name for p in tmp.iterdir()), ["x", "y"])

    def test_private_folder_refuses_what_is_not_ours(self):
        tmp = self.folder()
        (tmp / "elsewhere").mkdir()
        os.symlink(tmp / "elsewhere", tmp / "link")
        write(tmp / "file", "")
        for name in ("link", "file"):
            with self.assertRaises(move.Problem, msg=name):
                move.private_folder(tmp / name)
        (tmp / "open").mkdir(mode=0o755)
        os.chmod(tmp / "open", 0o755)
        self.assertEqual(move.private_folder(tmp / "open").stat().st_mode & 0o777, 0o700)

    def test_work_folders_of_dead_programs_are_cleared(self):
        home = self.folder()
        base = move.private_folder(home / ".cache" / move.NAME)
        write(base / "work-dead/bundle/secret", "x")
        write(base / "work-dead/busy", "")
        write(base / "work-busy/busy", "")
        with open(base / "work-busy/busy") as busy:
            fcntl.flock(busy, fcntl.LOCK_EX)
            with move.work_folder(home) as work:
                self.assertEqual(work.stat().st_mode & 0o777, 0o700)
                self.assertEqual({p.name for p in base.glob("work-*")}, {"work-busy", work.name})
        self.assertEqual({p.name for p in base.glob("work-*")}, {"work-busy"})

    def test_output_folder_others_can_write_to(self):
        tmp = self.folder()
        (tmp / "shared").mkdir()
        os.chmod(tmp / "shared", 0o777)
        with self.assertRaisesRegex(move.Problem, "Other accounts can write"):
            move.output_folder(tmp / "shared")
        os.chmod(tmp / "shared", 0o1777)                # as /tmp: nobody can replace the files of others
        move.output_folder(tmp / "shared")
        self.assertEqual(move.output_folder(tmp / "new").stat().st_mode & 0o777, 0o700)
        with self.assertRaisesRegex(move.Problem, "Cannot write"):
            move.output_folder(write(tmp / "file", "") / "x")

    def test_output_folder_of_another_account(self):
        """Its owner can swap a file in it, whatever the rights say."""
        folder = self.folder() / "out"
        folder.mkdir(mode=0o755)
        real = os.stat
        for owner, fine in ((os.getuid(), True), (0, True), (os.getuid() + 1, False)):
            def seen(path, *args, owner=owner, **more):
                info = real(path, *args, **more)
                return os.stat_result((*info[:4], owner, *info[5:10])) if path == folder else info
            with mock.patch.object(move.os, "stat", seen):
                if fine:
                    self.assertEqual(move.output_folder(folder), folder)
                else:
                    with self.assertRaisesRegex(move.Problem, "belongs to another account"):
                        move.output_folder(folder)

    def test_output_folder_below_one_of_others(self):
        """Who can change a folder above it can put another one in its place."""
        tmp = self.folder()
        inner = tmp / "open/mine"
        inner.mkdir(parents=True)
        os.symlink(inner, tmp / "link")
        os.chmod(tmp / "open", 0o777)
        for path in (inner, tmp / "link", inner / "new"):
            with self.assertRaisesRegex(move.Problem, f"Other accounts can write to {tmp}/open,"):
                move.output_folder(path)
        os.chmod(tmp / "open", 0o1777)
        self.assertEqual(move.output_folder(tmp / "link"), inner)       # the real one: the link may change

    def test_output_folder_of_your_group(self):
        """With umask 002 your files belong to a group of your own. Once somebody else is in it, it is not."""
        folder = self.folder() / "out"
        folder.mkdir()
        os.chmod(folder, 0o770)
        me = pwd.getpwuid(os.getuid()).pw_name
        for name, members, fine in ((me, [], True), (me, [me], True), (me, [me, "eve"], False), ("users", [], False)):
            group = SimpleNamespace(gr_name=name, gr_mem=members, gr_gid=folder.stat().st_gid)
            with mock.patch.object(move.grp, "getgrgid", lambda _i, group=group: group):
                if fine:
                    self.assertEqual(move.output_folder(folder), folder)
                else:
                    with self.assertRaisesRegex(move.Problem, "Other accounts can write", msg=(name, members)):
                        move.output_folder(folder)

    def on_two_drives(self, folder: Path):
        """As if a folder were on another file system than the rest."""
        real = os.rename

        def rename(src, dest):
            if len({os.path.realpath(os.path.dirname(p)).startswith(str(folder)) for p in (src, dest)}) == 2:
                raise OSError(move.errno.EXDEV, "Invalid cross-device link", str(src))
            real(src, dest)
        return mock.patch.object(move.os, "rename", rename)

    def test_moving_to_another_drive_is_all_or_nothing(self):
        tmp = self.folder()
        there = tmp / "drive"
        there.mkdir()
        write(tmp / "a/x", "1")
        write(tmp / "a/y", "2")
        os.symlink("x", tmp / "a/link")
        before, real = tree(tmp), move.copy_file

        def full(src, dest):
            if src.name == "y":
                raise OSError(move.errno.ENOSPC, "No space left on device")
            real(src, dest)
        with self.on_two_drives(there):
            with mock.patch.object(move, "copy_file", full), self.assertRaisesRegex(OSError, "No space left"):
                move.move_any(tmp / "a", there / "a")
            self.assertEqual(tree(tmp), before)                         # nothing half done, and nothing left over
            move.move_any(tmp / "a", there / "a")
        self.assertEqual(tree(tmp), {"drive": None, "drive/a": None, "drive/a/x": "1", "drive/a/y": "2", "drive/a/link": "x"})

    def test_what_is_mounted_in_a_folder_is_not_moved(self):
        """It would go to the state folder with it, or be deleted after a copy."""
        tmp = self.folder()
        write(tmp / "a/usb/x", "on a drive")
        for mounted in (tmp / "a", tmp / "a/usb"):
            with mock.patch.object(move, "mount_points", lambda _table, mounted=mounted: {str(mounted)}), \
                    self.assertRaisesRegex(OSError, "another file system is mounted in it"):
                move.move_any(tmp / "a", tmp / "b")
        self.assertEqual(tree(tmp), {"a": None, "a/usb": None, "a/usb/x": "on a drive"})

    def test_archives_stay_inside(self):
        tmp = self.folder()

        def pack(name, members):
            with tarfile.open(tmp / name, "w:gz") as tar:
                for path, kind, link in members:
                    info = tarfile.TarInfo(path)
                    info.type, info.linkname, info.mode = kind, link, 0o4755
                    tar.addfile(info)
            return tmp / name

        for n, members in enumerate(([("../evil", tarfile.REGTYPE, "")], [("/etc/evil", tarfile.LNKTYPE, "/etc/passwd")],
                                     [("x", tarfile.SYMTYPE, "../../outside")], [("x", tarfile.CHRTYPE, "")])):
            with self.assertRaises(tarfile.TarError, msg=members):
                move.unpack_archive(pack(f"{n}.tar.gz", members), tmp / f"out{n}")
        self.assertFalse((tmp / "evil").exists())
        out = move.unpack_archive(pack("good.tar.gz", [("App/bin", tarfile.REGTYPE, "")]), tmp / "good")
        self.assertEqual((out.name, (out / "bin").stat().st_mode & 0o7000), ("App", 0))
        with mock.patch.object(move, "UNPACKED_LIMIT", -1), self.assertRaisesRegex(ValueError, "unpacks to more than"):
            move.unpack_archive(tmp / "good.tar.gz", tmp / "large")

    def test_what_root_unpacks(self):
        def info(name, kind=tarfile.REGTYPE, link="", mode=0o6777):
            t = tarfile.TarInfo(name)
            t.type, t.linkname, t.mode, t.uid = kind, link, mode, 1000
            return t
        plain = move.for_root(info("./bin/app"))
        self.assertEqual((plain.mode, plain.uid, plain.uname), (0o755, 0, "root"))
        self.assertEqual(move.for_root(info("./lib/x", mode=0o600)).mode, 0o644)
        self.assertIsNotNone(move.for_root(info("./bin/a", tarfile.SYMTYPE, "../lib/a")))
        self.assertIsNotNone(move.for_root(info("./bin/b", tarfile.LNKTYPE, "./bin/a")))
        for link in ("/etc/passwd", "../../etc/passwd", ".."):
            self.assertIsNone(move.for_root(info("./x", tarfile.SYMTYPE, link)), link)
        for kind in (tarfile.CHRTYPE, tarfile.BLKTYPE, tarfile.FIFOTYPE):
            self.assertIsNone(move.for_root(info("./x", kind)))


class TestJournal(Case):
    """Nothing is lost: what was there before a change, and what came after it. And nothing happens
    outside the home folder, or where the change was not made."""

    def setUp(self):
        self.tmp = self.folder()
        self.home = self.tmp / "home"
        self.state = self.home / "state"
        self.state.mkdir(parents=True)
        self.journal = move.Journal(self.home, self.state)

    def keep(self, path: Path, move: bool = False) -> None:
        """A change up to where something new takes its place."""
        with self.journal.change(path, move):
            pass

    def undo(self) -> list[str]:
        told = []
        self.failed = move.Journal(self.home, self.state).undo(told.append)
        return told

    def every_change(self, folder: Path) -> dict:
        """Makes each kind of change there is in a folder. Returns what was in it before."""
        write(folder / "file", "before")
        write(folder / "tree/x", "before")
        write(folder / "removed", "before")
        os.symlink("before", folder / "link")
        before = tree(folder)
        with self.journal.change(folder / "file") as place:
            move.atomic_write(place, b"after")
        with self.journal.change(folder / "tree", move=True) as place:
            write(place / "x", "after")
        with self.journal.change(folder / "removed", move=True):
            pass
        with self.journal.change(folder / "link", move=True) as place:
            os.symlink("after", place)
        with self.journal.change(folder / "new/deep/file") as place:
            move.atomic_write(place, b"after")
        self.assertEqual(tree(folder), {"file": "after", "tree": None, "tree/x": "after", "link": "after",
                                        "new": None, "new/deep": None, "new/deep/file": "after"})
        return before

    def test_changes_are_undone_in_reverse(self):
        a, folder = write(self.home / "a", "one"), self.home / "proj"
        write(folder / "x", "before")
        self.keep(a)
        move.atomic_write(a, b"two")
        self.keep(a)
        move.atomic_write(a, b"three")
        self.keep(folder, move=True)
        write(folder / "x", "after")
        new = self.home / "new/deep/file"
        self.keep(new)
        move.atomic_write(new, b"new")
        self.assertEqual(self.undo(), [])
        self.assertEqual((a.read_text(), (folder / "x").read_text()), ("one", "before"))
        self.assertFalse((self.home / "new").exists())
        kept = {p.read_text() for p in self.state.glob("undone-*/**/*") if p.is_file()}
        self.assertLessEqual({"after", "new", "three"}, kept)       # moved away, not deleted
        self.assertEqual(self.undo(), [])                           # once is enough
        self.assertEqual(a.read_text(), "one")

    def test_undoing_happens_where_the_change_was_or_not_at_all(self):
        """What was a folder can be a link by the time you undo, out of the home folder or not."""
        for n, there in enumerate((self.tmp / "drive", self.home / "moved")):
            folder = self.home / f"settings{n}"
            before = self.every_change(folder)
            os.rename(folder, there)
            os.symlink(there, folder)
            after = tree(there)
            told = self.undo()
            self.assertEqual(tree(there), after)
            self.assertEqual((self.failed, len(told)), (5, 5))
            for name, line in zip(("new/deep/file", "link", "removed", "tree", "file"), told):
                self.assertRegex(line, f"^~/settings{n}/{name}: in {there}.* now, left as it is")
                self.assertEqual("The version from before: " in line, name != "new/deep/file")
            kept = Path(told[-1].partition("The version from before: ")[2])
            self.assertEqual(kept.read_text(), "before")
            folder.unlink()
            os.rename(there, folder)                                # back in its place, it can go on
            self.assertEqual(self.undo(), [])
            self.assertEqual(tree(folder), before)

    def test_a_change_behind_a_link_is_undone_where_it_was(self):
        """Dotfiles: ~/.config/app leads to ~/dotfiles/app, and somewhere else by the time you undo."""
        app, link, other = self.home / "dotfiles/app", self.home / ".config/app", self.tmp / "other"
        app.mkdir(parents=True)
        link.parent.mkdir()
        os.symlink(app, link)
        before = self.every_change(link)
        self.assertTrue(all(e["path"].startswith("dotfiles/app/") for e in self.journal.open()))
        write(other / "file", "not yours")
        write(other / "tree/x", "not yours")
        after = tree(other)
        link.unlink()
        os.symlink(other, link)
        self.assertEqual(self.undo(), [])
        self.assertEqual((tree(app), tree(other)), (before, after))

    def test_no_change_behind_a_link_that_leads_out(self):
        other = self.tmp / "other"
        write(other / "file", "not yours")
        os.symlink(other, self.home / "app")
        after = tree(other)
        for path in ("app/file", "app/new", "app/new/deep/file"):
            for away in (False, True):
                with self.assertRaisesRegex(move.Outside, f"^{self.home}/app/\\w+: in {other}, outside your home folder$"):
                    self.keep(self.home / path, away)
        self.assertEqual((tree(other), self.journal.open()), (after, []))

    def test_a_folder_that_is_swapped_at_the_last_moment(self):
        """The change goes to the folder that was looked at, not to what goes by its name a moment later."""
        folder, seen, other = self.home / "app", self.home / "seen", self.tmp / "other"
        write(folder / "file", "before")
        write(other / "file", "not yours")

        def swap(*_a) -> bool:
            os.rename(folder, seen)
            os.symlink(other, folder)
            return False
        with self.journal.change(folder / "file") as place:
            swap()
            move.atomic_write(place, b"after")
        self.assertEqual((tree(seen), tree(other)), ({"file": "after"}, {"file": "not yours"}))
        folder.unlink()
        os.rename(seen, folder)
        with mock.patch.object(move, "same_content", swap):
            self.assertEqual(self.undo(), [])
        self.assertEqual((tree(seen), tree(other)), ({"file": "before"}, {"file": "not yours"}))

    def test_a_journal_somebody_else_wrote(self):
        """Its lines cannot lead anywhere but from the state folder to the home folder."""
        other = write(self.tmp / "other", "not yours")
        write(self.home / "a/x", "after")
        write(self.state / "kept/1/x", "before")
        good = {"n": 1, "path": "a/x", "kept": "kept/1/x"}
        for bad in ({"path": "../other"}, {"path": "a/../../other"}, {"path": str(other)}, {"path": ""}, {"path": "."}, {"path": "a//x"},
                    {"path": "a/x/"}, {"path": "a/\0"}, {"path": 5}, {"path": None}, {"kept": "../../other"}, {"kept": str(other)},
                    {"kept": "kept/2/x"}, {"kept": "kept/1/y"}, {"kept": "kept/1/../../../../other"}, {"kept": 1}, {"kept": ["kept/1/x"]},
                    {"n": 0}, {"n": -1}, {"n": 1.0}, {"n": "1"}, {"n": True}, {"n": None}):
            write(self.state / "journal.jsonl", json.dumps({**good, **bad}) + "\n")
            with self.assertRaisesRegex(move.Problem, "a line that Move did not write", msg=bad):
                move.Journal(self.home, self.state)
        for line in ("[]", "5", "null", "{}"):
            write(self.state / "journal.jsonl", line + "\n")
            with self.assertRaisesRegex(move.Problem, "a line that Move did not write", msg=line):
                move.Journal(self.home, self.state)
        write(self.state / "journal.jsonl", json.dumps(good) + "\n")
        self.assertEqual((self.undo(), (self.home / "a/x").read_text(), other.read_text()), ([], "before", "not yours"))

    def test_links_in_the_state_folder(self):
        """What was kept comes from there and goes there, not to where a link leads."""
        a, other = write(self.home / "a", "before"), self.tmp / "other"
        self.keep(a)
        move.atomic_write(a, b"after")
        for name in ("kept", "kept/1"):
            os.rename(self.state / name, self.tmp / "real")
            write(other / ("1/a" if name == "kept" else "a"), "not yours")
            os.symlink(other, self.state / name)
            seen = tree(other)
            told = self.undo()
            self.assertEqual((len(told), self.failed, a.read_text(), tree(other)), (1, 1, "after", seen))
            self.assertIn(f"{self.state / name} is not a folder of this account", told[0])
            (self.state / name).unlink()
            os.rename(self.tmp / "real", self.state / name)
        self.assertEqual((self.undo(), a.read_text()), ([], "before"))

    def test_a_folder_with_something_of_yours_in_it_stays(self):
        self.journal.make_folders(self.home / "new/file")
        write(self.home / "new/mine", "later")
        self.assertEqual(self.undo(), [])
        self.assertEqual((self.home / "new/mine").read_text(), "later")

    def test_a_run_that_was_cut_off(self):
        a, b = write(self.home / "a", "one"), write(self.home / "b/x", "one")
        self.keep(a)                                                # stopped before the file was written
        with mock.patch.object(move, "move_any", side_effect=KeyboardInterrupt), self.assertRaises(KeyboardInterrupt):
            self.keep(b.parent, move=True)                          # stopped before the folder was moved
        with open(self.state / "journal.jsonl", "a") as f:
            f.write('{"n": 3, "pa')                                 # stopped while writing
        self.assertEqual(self.undo(), [])
        self.assertEqual((a.read_text(), b.read_text()), ("one", "one"))

    def test_the_next_run_after_a_cut(self):
        """A version that was kept without a line that names it is in nobody's way."""
        a = write(self.home / "a", "one")
        with mock.patch.object(move.Journal, "write", side_effect=KeyboardInterrupt), self.assertRaises(KeyboardInterrupt):
            self.keep(a)
        for text in (b"two", b"three"):
            self.journal = move.Journal(self.home, self.state)
            self.keep(a)
            move.atomic_write(a, text)
        self.assertEqual((self.undo(), a.read_text()), ([], "one"))

    def test_undoing_can_go_on_after_an_error(self):
        a, b = write(self.home / "a/x", "one"), write(self.home / "b/x", "one")
        new = self.home / "new/x"
        for path in (a, b, new):
            self.keep(path if path == new else path.parent, move=True)
            write(path, "two")
        real = move.move_any

        def full(src, dest):
            if {"b", "x"} & {src.name, dest.name}:
                raise OSError(move.errno.ENOSPC, "No space left on device")
            real(src, dest)
        with mock.patch.object(move, "move_any", full):
            self.assertEqual(self.undo(), ["~/new/x: No space left on device", "~/b: No space left on device"])
        self.assertEqual((a.read_text(), b.read_text()), ("one", "two"))
        self.assertEqual((self.undo(), self.failed, b.read_text()), ([], 0, "one"))
        self.assertFalse(new.parent.exists())                       # the folder made for it goes as well, now that it is empty

    def test_a_folder_in_the_way_of_a_file(self):
        conf = self.home / "conf"
        write(conf / "x", "before")
        with self.journal.change(conf) as place:
            move.atomic_write(place, b"after")
        self.assertEqual(conf.read_text(), "after")
        self.assertEqual((self.undo(), (conf / "x").read_text()), ([], "before"))

    def test_what_cannot_be_undone_is_said(self):
        a = write(self.home / "a", "one")
        self.keep(a)
        a.unlink()
        shutil.rmtree(self.state / "kept")
        self.assertEqual(self.undo(), ["~/a: the version from before is gone"])
        self.assertEqual(self.failed, 1)

    def test_kept_versions_are_private(self):
        self.keep(write(self.home / "a", "one", 0o644))
        for path in (self.state / "kept", self.state / "kept/1"):
            self.assertEqual(path.stat().st_mode & 0o777, 0o700)
        self.assertEqual((self.state / "journal.jsonl").stat().st_mode & 0o777, 0o600)


# ---------------------------------------------------------------------------
# The list of what a machine has
# ---------------------------------------------------------------------------

class TestList(Case):
    def test_odd_files_do_not_stop_it(self):
        w = self.world()
        h = w.src_home
        os.makedirs(h / ".local/share/applications")
        os.symlink("/nowhere/app.desktop", h / ".local/share/applications/gone.desktop")
        os.mkfifo(h / ".local/share/applications/pipe.desktop")
        plugin = make_plugin(h / ".config/omarchy/plugins", "me.odd", f"Odd{ESCAPES}")
        os.mkfifo(plugin / "control")
        write(plugin / "closed/x", "x")
        os.chmod(plugin / "closed", 0)
        self.addCleanup(os.chmod, plugin / "closed", 0o700)
        odd = os.fsdecode(b"caf\xe9")               # Latin-1, from an old drive
        write(h / "Work" / odd / "note.txt", "x")
        write(h / ".config/omarchy/hooks/post-boot.d" / odd, "#!/bin/sh\n")
        os.mkfifo(h / ".config/omarchy/plugins/manifest.json")
        inv, items = w.items()
        text = json.dumps(inv)
        self.assertNotIn("\\u001b", text)
        self.assertNotIn("\\u202e", text)
        self.assertNotIn("\\udce9", text)           # the panel could not hand such an id back
        self.assertIn("Left out, not readable: closed", items["plugin:me.odd"]["warnings"])
        self.assertTrue(any("gone.desktop: a broken link" in n for n in inv["notes"]), inv["notes"])
        self.assertTrue(any("pipe.desktop: not a readable launcher" in n for n in inv["notes"]), inv["notes"])
        project = next(i for i in items if i.startswith("project:Work/caf"))
        self.assertEqual(items[project]["files"], 1)

        run_file = w.export(request={"known": list(items)})
        home, root, data = w.fresh_target("bob", same_model=False)
        r = w.restore(run_file, w.env(home, root, data, "x86_64"), YES)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertNotIn("\x1b", r.stdout)
        self.assertEqual((home / "Work" / odd / "note.txt").read_text(), "x")
        self.assertTrue((home / ".config/omarchy/hooks/post-boot.d" / odd).is_file())
        self.assertTrue((home / ".config/omarchy/plugins/me.odd/Panel.qml").is_file())

    def test_a_repository_runs_nothing(self):
        """Git starts programs a repository's own settings name, also when it only looks."""
        w = self.world()
        repo = w.src_home / "Work/from-somewhere"
        write(repo / "a.txt", "one\n")
        write(repo / ".gitattributes", "*.txt filter=evil diff=evil\n")
        git(repo, "init", "-q")
        git(repo, "add", "-A")
        git(repo, "commit", "-qm", "one")
        write(repo / "a.txt", "two\n")
        ran = w.tmp / "ran"
        for key in ("core.fsmonitor", "filter.evil.clean", "filter.evil.smudge", "filter.evil.process", "diff.evil.command",
                    "diff.evil.textconv", "core.pager", "core.sshCommand", "gpg.program", "core.editor"):
            git(repo, "config", key, f"touch {ran}; cat")
        write(repo / ".git/hooks/post-index-change", f"#!/bin/sh\ntouch {ran}\n", 0o755)
        write(repo / ".git/hooks/fsmonitor-watchman", f"#!/bin/sh\ntouch {ran}\n", 0o755)
        _inv, items = w.items()
        self.assertIn("uncommitted", items["project:Work/from-somewhere"]["tags"])
        w.export()
        self.assertFalse(ran.exists())

    def test_what_only_looks_like_a_leftover_or_a_default(self):
        w = self.world()
        h = w.src_home
        manifest = write(w.tmp / "opt/panel-of-a-package/manifest.json", json.dumps({"id": "panel-of-a-package", "name": "Panel"}))
        os.makedirs(h / ".config/omarchy/plugins", exist_ok=True)
        os.symlink(manifest.parent, h / ".config/omarchy/plugins/panel-of-a-package")
        write(h / ".config/hypr/bindings.lua",
              'o.bind("SUPER + P", "Panel", "omarchy-shell shell toggle panel-of-a-package")\n'
              'o.bind("SUPER + G", "Gone", "omarchy-shell shell toggle gone-panel")\n')
        write(w.omarchy / "default/some/empty.conf", "")
        write(h / ".config/hypr/input.lua", "")         # emptied on purpose
        _inv, items = w.items()
        self.assertIn("cleanup:dead-binding-gone-panel", items)
        self.assertNotIn("cleanup:dead-binding-panel-of-a-package", items)
        self.assertIn("hypr:input.lua", items)

    def test_a_package_list_that_cannot_be_read_is_not_an_empty_one(self):
        """An empty one would mean: the person removed every package of Omarchy."""
        w = self.world()
        write(w.src_data / "installed", "hyprland\nfoot\n")
        _inv, items = w.items()
        self.assertIn("pkgremove:obsidian", items)
        write(w.src_data / "broken", "")
        inv, items = w.items()
        self.assertFalse([i for i in items if i.startswith(("pkg", "aur:"))], items.keys())
        self.assertTrue(any("failed to initialize alpm" in n for n in inv["notes"]), inv["notes"])

    def test_what_omarchy_installs_itself_is_not_yours(self):
        """Each kind of machine has a list of its own since Omarchy 4.5."""
        w = self.world()
        inst = w.omarchy / "install"
        for old in inst.glob("*.packages"):
            old.unlink()
        write(inst / "omarchy-base.packages", "# for all\nhyprland\nfoot   # terminal\nobsidian\nboot-secure-x86\n")
        write(inst / "omarchy-x86_64-only.packages", "# not for ARM\nboot-secure-x86\n")
        write(inst / "omarchy-aarch64.packages", "zram-arm\n")
        write(inst / "omarchy-aarch64-apple.packages", "apple-volume\n")
        write(inst / "omarchy-other.packages", "vulkan-one\n")
        write(inst / "omarchy-other-aarch64.packages", "vulkan-two\n")
        write(w.src_root / "proc/device-tree/compatible", b"apple,j413\0apple,t8112\0")
        write(w.src_data / "native", "hyprland\nfoot\nzram-arm\napple-volume\nvulkan-one\nvulkan-two\nsnapper\nmine\n")
        write(w.src_data / "installed", (w.src_data / "native").read_text())

        def packages() -> set:
            return {i for i in w.items()[1] if i.startswith(("pkg", "aur:"))}
        self.assertEqual(packages(), {"pkg:mine", "pkgremove:obsidian"})
        # what Omarchy's own command says comes first
        write(w.src_data / "defaults", "hyprland\nfoot\nzram-arm\nnew-default\n")
        self.assertEqual(packages(), {"pkg:mine", "pkg:apple-volume", "pkgremove:new-default"})

    def test_the_version_is_that_of_the_package(self):
        """The file named version says 4.0.0.alpha in every release."""
        w = self.world()
        write(w.omarchy / "version", "4.0.0.alpha\n")
        self.assertEqual(w.items()[0]["source"]["omarchy_version"], "4.0.0.alpha")      # better than nothing
        write(w.src_data / "versions", "omarchy 4.6.2-1\n")
        self.assertEqual(w.items()[0]["source"]["omarchy_version"], "4.6.2-1")
        run_file = w.export()
        for theirs, says in (("omarchy 4.5.0-1", "runs an older Omarchy (4.5.0-1) than the old one (4.6.2-1)"),
                             ("omarchy-dev 4.7.0.r1.gabcdef-1", "runs a newer Omarchy (4.7.0.r1.gabcdef-1)")):
            home, root, data = w.fresh_target(theirs.split()[1][:3], same_model=False)
            write(data / "versions", theirs + "\n")
            r = w.restore(run_file, w.env(home, root, data, "x86_64"), "--dry-run")
            self.assertIn(says, r.stdout, r.stdout + r.stderr)

    def test_history_that_is_somewhere_else(self):
        tmp = self.folder()
        main = tmp / "main"
        write(main / "a.txt", "a\n")
        git(main, "init", "-q")
        git(main, "add", ".")
        git(main, "commit", "-qm", "one")
        git(tmp, "clone", "-q", "--shared", str(main), "shared")
        git(main, "worktree", "add", "-q", str(tmp / "tree"))
        git(main, "-c", "protocol.file.allow=always", "submodule", "--quiet", "add", str(main), "sub")
        self.assertEqual(move.repo_warnings(main), [])
        self.assertIn("borrows history", move.repo_warnings(tmp / "shared")[0])
        self.assertIn(f"A linked worktree: its history is in {main}/.git/worktrees/tree", move.repo_warnings(tmp / "tree")[0])
        self.assertIn("A submodule: its history is in the repository around it", move.repo_warnings(main / "sub")[0])
        os.rename(main / ".git", tmp / "elsewhere")
        os.symlink(tmp / "elsewhere", main / ".git")
        self.assertIn("Its .git is a link to", move.repo_warnings(main)[0])

    def test_what_git_cannot_read_is_never_called_safe(self):
        w = self.world()
        repo = w.src_home / "Work/broken"
        write(repo / "a.txt", "one\n")
        git(repo, "init", "-q")
        write(repo / ".git/HEAD", "nonsense")
        item = w.items()[1]["project:Work/broken"]
        self.assertIn("git cannot read it", item["detail"])
        self.assertNotIn("upstream", item["tags"])

    def test_work_that_exists_only_here(self):
        """Every branch counts, not only the one that is checked out, and so do stashes."""
        w = self.world()
        repo, remote = w.src_home / "Work/app", w.tmp / "remote.git"
        write(repo / "a.txt", "one\n")
        git(repo, "init", "-q")
        git(repo, "add", "-A")
        git(repo, "commit", "-qm", "one")
        git(w.tmp, "init", "-q", "--bare", str(remote))
        git(repo, "remote", "add", "origin", str(remote))
        git(repo, "push", "-q", "origin", "main")
        self.assertIn("upstream", w.items()[1]["project:Work/app"]["tags"])
        git(repo, "checkout", "-qb", "idea")
        write(repo / "a.txt", "two\n")
        git(repo, "commit", "-qam", "two")
        git(repo, "checkout", "-q", "main")
        write(repo / "a.txt", "three\n")
        git(repo, "stash")
        item = w.items()[1]["project:Work/app"]
        self.assertEqual(sorted(item["tags"]), ["local-commits", "stash"])
        self.assertIn("1 local commit beyond its remote, 1 stash", item["detail"])

    def test_a_release_of_the_remote_is_no_local_work(self):
        w = self.world()
        upstream, repo = w.tmp / "upstream", w.src_home / "Work/tool"
        write(upstream / "a.txt", "one\n")
        git(upstream, "init", "-q")
        git(upstream, "add", "-A")
        git(upstream, "commit", "-qm", "one")
        git(upstream, "tag", "v1")
        repo.parent.mkdir()
        git(repo.parent, "clone", "-q", "--depth", "1", "--branch", "v1", f"file://{upstream}", "tool")

        def tags():
            return w.items()[1]["project:Work/tool"]["tags"]
        self.assertEqual(tags(), ["upstream"])
        write(repo / "a.txt", "two\n")
        git(repo, "commit", "-qam", "two")
        self.assertEqual(tags(), ["local-commits"])
        git(repo, "tag", "v2")          # a tag of your own is no sign that the remote has it
        self.assertEqual(tags(), ["local-commits"])

    def test_the_only_copy_is_named_when_it_stays_behind(self):
        w = self.world()
        for name in ("mine", "taken", "bare.git"):
            write(w.src_home / f"Work/{name}/a.txt", "one\n")
        git(w.src_home / "Work/mine", "init", "-q")
        git(w.src_home / "Work/bare.git", "init", "-q", "--bare")
        off = ["project:Work/mine", "project:Work/bare.git", "app:git"]
        r = w.engine(w.src_env(), "export", "--out", str(w.tmp / "out"), "--request-stdin",
                     input=json.dumps({"selection": {"on": [], "off": off}}) + "\n")
        self.assertEqual(r.returncode, 0, r.stderr)
        said = "Not ticked, though this machine may have the only copy: bare.git, mine"
        self.assertIn(said, r.stdout)
        report = next((w.tmp / "out").glob("*-report.txt")).read_text()
        self.assertIn(said, report)

    def test_links_say_when_their_target_stays_behind(self):
        w = self.world()
        h = w.src_home
        write(h / "elsewhere/foot.ini", "[main]\n")
        write(h / "dotfiles/ghostty", "x\n")
        (h / ".config/foot").mkdir(parents=True)
        os.symlink("../../elsewhere/foot.ini", h / ".config/foot/foot.ini")
        (h / ".config/ghostty").mkdir(parents=True)
        os.symlink("../../dotfiles/ghostty", h / ".config/ghostty/config")
        os.symlink(h / "elsewhere", h / "Projects")
        inv, items = w.items()
        self.assertIn("Links to something that does not travel by itself: ~/.config/foot/foot.ini → ~/elsewhere/foot.ini",
                      items["app:terminals"]["warnings"])
        self.assertFalse(any("ghostty" in x for i in items.values() for x in i["warnings"]))
        self.assertTrue(any(n.startswith("~/Projects is not looked through: a link to") for n in inv["notes"]), inv["notes"])

    def test_links_omarchy_makes_itself(self):
        """Hundreds of them since Omarchy 4.6: its skills for coding agents and its icons."""
        w = self.world()
        h = w.src_home
        current = h / ".local/state/omarchy/current"
        write(w.omarchy / "default/agents/skills/omarchy/SKILL.md", "x\n")
        write(h / "Work/omarchy/default/agents/skills/omarchy-next/SKILL.md", "x\n")       # `omarchy dev link`
        write(current / "icons/files.svg", "<svg/>\n")
        write(current / "theme/btop.theme", "x\n")
        write(h / ".agents/AGENTS.md", "Answer in short sentences.\n")
        write(h / ".agents/skills/mine/SKILL.md", "mine\n")
        write(h / ".local/share/icons/hicolor/scalable/apps/mine.svg", "<svg/>\n")
        write(h / ".config/btop/btop.conf", "x\n")
        for link, target in ((".claude/skills/omarchy", w.omarchy / "default/agents/skills/omarchy"),
                             (".claude/skills/gone", w.omarchy / "default/agents/skills/gone"),
                             (".agents/skills/omarchy-next", h / "Work/omarchy/default/agents/skills/omarchy-next"),
                             (".claude/skills/mine", h / ".agents/skills/mine"),
                             (".claude/CLAUDE.md", h / ".agents/AGENTS.md"),
                             (".local/share/icons/hicolor/scalable/apps/files.svg", current / "icons/files.svg"),
                             (".local/share/icons/hicolor/scalable/apps/gone.svg", current / "icons/gone.svg"),
                             (".config/btop/themes/current.theme", current / "theme/btop.theme")):
            (h / link).parent.mkdir(parents=True, exist_ok=True)
            os.symlink(target, h / link)
        inv, items = w.items()
        self.assertEqual([x for i in items.values() for x in i["warnings"]], [])
        self.assertFalse([n for n in inv["notes"] if "gone" in n], inv["notes"])
        run_file = w.export()
        names = {n.removeprefix("./files/home/") for n in w.names(run_file) if "/files/home/." in n}
        self.assertTrue({".agents/AGENTS.md", ".agents/skills/mine/SKILL.md", ".claude/CLAUDE.md", ".claude/skills/mine",
                         ".local/share/icons/hicolor/scalable/apps/mine.svg", ".config/btop/themes/current.theme"} <= names, names)
        self.assertFalse([n for n in names if n.endswith(("/omarchy", "/omarchy-next", "/gone", "files.svg", "gone.svg"))], names)

    def test_a_launcher_cannot_name_a_key_as_its_icon(self):
        w = self.world()
        h = w.src_home
        write(h / ".ssh/id_ed25519.png", FAKE_KEY)
        write(h / ".local/opt/app/app", elf("aarch64"), 0o755)
        os.symlink("../../../.ssh/id_ed25519.png", h / ".local/opt/app/icon.png")
        for name, icon in (("a", f"{h}/.local/opt/app/icon.png"), ("b", f"{h}/x/../.ssh/id_ed25519.png")):
            write(h / f".local/share/applications/{name}.desktop",
                  f"[Desktop Entry]\nName={name}\nExec={h}/.local/opt/app/app\nIcon={icon}\n")
        item = w.items()[1]["handapp:~/.local/opt/app"]
        self.assertEqual(item["data"]["icons"], [])
        self.assertEqual(len(item["data"]["launchers"]), 2)
        self.assertNotIn(FAKE_KEY.splitlines()[1].encode(), w.contents(w.export()))

    def test_links_to_an_app_are_written_without_detours(self):
        """The new machine accepts only plain paths in the places an app and its links can be."""
        w = self.world()
        h, r = w.src_home, w.src_root
        main = write(r / "opt/app/app", elf("aarch64"), 0o755)
        (h / ".local/bin").mkdir(parents=True)
        for link in (h / ".local/bin/app", r / "usr/bin/app", r / "srv/tools/app"):
            link.parent.mkdir(parents=True, exist_ok=True)
            os.symlink(main, link)
        for name, program in (("a", f"{h}/.local/share/../bin/app"), ("b", "/usr/local/../bin/app"), ("c", "/srv/tools/app"), ("d", "app")):
            write(h / f".local/share/applications/{name}.desktop", f"[Desktop Entry]\nName={name}\nExec={program}\n")
        (r / "usr/local").mkdir(parents=True, exist_ok=True)
        item = w.items()[1]["handapp:/opt/app"]
        self.assertEqual({x["path"]: x["target"] for x in item["data"]["links"]}, dict.fromkeys(("/usr/bin/app", "~/.local/bin/app"), "/opt/app/app"))
        self.assertIn("The link /srv/tools/app to it does not travel", item["warnings"])
        r = w.restore(w.export(), w.env(*w.fresh_target("bob", same_model=False), "x86_64"), "--dry-run")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)

    def test_addresses_an_older_git_noted(self):
        w = self.world()
        repo = w.src_home / "Work/app"
        write(repo / "a.txt", "a\n")
        git(repo, "init", "-q")
        git(repo, "add", ".")
        git(repo, "commit", "-qm", "one")
        log = repo / ".git/logs/HEAD"
        log.write_text(log.read_text().replace("commit (initial): one", f"clone: from {FAKE_URL_SECRET}a/app.git"))
        write(repo / ".git/FETCH_HEAD", f"0000\tbranch 'main' of https://x:{FAKE_TOKEN}@example.org/app\n")
        said = " ".join(w.items()[1]["project:Work/app"]["warnings"])
        self.assertIn("Travels because git has it, look before you pass the file on: .git/logs/HEAD:1 (", said)
        self.assertIn(".git/FETCH_HEAD:1 (GitHub token)", said)

    def test_a_folder_among_the_plugins_that_is_none(self):
        w = self.world()
        write(w.src_home / ".config/omarchy/plugins/draft/Panel.qml", "Item {}\n")
        inv, items = w.items()
        self.assertFalse([i for i in items if i.startswith("plugin:")])
        self.assertIn("Left out ~/.config/omarchy/plugins/draft: no plugin, it has no manifest.json", inv["notes"])

    def test_extensions_of_a_vs_code_by_another_name(self):
        c = move.Collector(move.Env(home=self.folder(), root=self.folder()), {}, out=move.Out(stream=io.StringIO()))
        asked = []

        def answer(argv, **_more):
            asked.append(argv)
            return subprocess.CompletedProcess(argv, 0, "ms-python.python\nnot a name\n", "")
        with mock.patch.object(move.shutil, "which", {"codium": "/usr/bin/codium"}.get), mock.patch.object(move, "run", answer):
            c.apps()
        self.assertEqual(asked, [["/usr/bin/codium", "--list-extensions"]])
        self.assertEqual([i.data["extensions"] for i in c.items], [["ms-python.python"]])

    def test_launchers_that_are_no_browser_apps(self):
        """--app-id= is also the window of a terminal app, and any launcher can be called brave-…"""
        w = self.world()
        apps = w.src_home / ".local/share/applications"
        for name, runs in (("omarchy-agent-pi", "omarchy-agent --agent pi --app-id=org.omarchy.pi"),
                           ("brave-private", "brave --incognito"), ("Disks", "xdg-terminal-exec --app-id=TUI.tile -e dust")):
            write(apps / f"{name}.desktop", f"[Desktop Entry]\nName={name}\nExec={runs}\n")
        write(apps / "from-edge.desktop", f"[Desktop Entry]\nName=Edge\nExec=/opt/edge --app-id={PWA}\n")
        _inv, items = w.items()
        self.assertEqual({i[8:-8]: it["section"] for i, it in items.items() if i.startswith("desktop:")}, {
            "omarchy-agent-pi": "Your launchers", "brave-private": "Your launchers",
            "Disks": "Terminal apps (TUI)", "from-edge": "Not portable"})

    def test_packages_that_stand_in_for_others(self):
        """ex-vi-compat provides vi, so Omarchy's vi is not one you removed."""
        w = self.world()
        d = w.src_data
        write(w.omarchy / "install/omarchy-base.packages", "foot\nvi\ndust\n")
        for name in ("native", "installed"):
            write(d / name, "foot\nex-vi-compat\n")
        write(d / "provides.json", json.dumps({"ex-vi-compat": "vi=1"}))
        _inv, items = w.items()
        self.assertEqual([i for i in items if i.startswith("pkg")], ["pkg:ex-vi-compat", "pkgremove:dust"])

    def test_what_starts_a_mac(self):
        """aura is its boot loader. Everywhere else it is a program that installs packages."""
        w = self.world()
        for name in ("native", "installed"):
            write(w.src_data / name, "aura\naurora-scripts\nmesa-aurora\n")
        _inv, items = w.items()
        self.assertNotIn("boot", items)
        self.assertIn("pkg:aura", items)
        write(w.src_root / "proc/device-tree/compatible", b"apple,j413\0apple,t8112\0apple,arm-platform\0")
        _inv, items = w.items()
        self.assertEqual(items["boot"]["data"]["packages"], ["aura", "aurora-scripts"])
        self.assertNotIn("pkg:aura", items)
        self.assertIn("platform", items["pkg:mesa-aurora"]["tags"])

    def test_what_omarchy_writes_for_browsers_is_not_yours(self):
        w = self.world()
        for name in ("native", "installed"):
            write(w.src_data / name, "chromium\nbrave-bin\n")
        for name in ("chromium", "brave-bin"):
            write(w.src_root / f"var/lib/pacman/local/{name}-1.0-1/files", "%FILES%\nusr/\n")
        for name in ("chromium", "brave"):
            for file in ("managed/color.json", "managed/omarchy.json", "managed/omarchy-extensions.json",
                         "recommended/omarchy.json", "managed/mine.json"):
                write(w.src_root / f"etc/{name}/policies" / file, "{}\n")
        _inv, items = w.items()
        self.assertEqual([i for i in items if i.startswith("etc:")],
                         [f"etc:/etc/{name}/policies/managed/mine.json" for name in ("brave", "chromium")])

    def test_start_options_of_a_browser_are_no_profile(self):
        w = self.world()
        h = w.src_home
        write(w.omarchy / "config/chromium-flags.conf", "--ozone-platform=wayland\n")
        write(h / ".config/chromium-flags.conf", "--force-dark-mode\n")
        write(h / ".config/chromium-beta/Default/Cookies", "x")
        _inv, items = w.items()
        self.assertTrue(items["extra:.config/chromium-flags.conf"]["selectable"])
        self.assertEqual([i for i in items if "chromium" in i],
                         ["extra:.config/chromium-flags.conf", "never:.config/chromium-beta"])

    def test_programs_uv_installs_again(self):
        w = self.world()
        h = w.src_home
        python = write(h / ".local/share/uv/python/cpython-3.11/bin/python3.11", elf("aarch64"), 0o755)
        (h / ".local/bin").mkdir(parents=True)
        os.symlink(python, h / ".local/bin/python3.11")
        _inv, items = w.items()
        self.assertFalse([i for i in items if i.startswith("handapp:")])
        self.assertIn("comes back with whatever installed it", items["bin:python3.11"]["detail"])

    def test_a_group_without_a_name(self):
        """It does not hide the others."""
        c = move.Collector(move.Env(home=self.folder(), root=self.folder(), user="someone"), {}, out=move.Out(stream=io.StringIO()))
        known = {5: "video", 7: "docker"}

        def group(i):
            if i not in known:
                raise KeyError(i)
            return SimpleNamespace(gr_name=known[i])
        with mock.patch.object(move.pwd, "getpwnam", lambda _n: SimpleNamespace(pw_gid=1)), \
                mock.patch.object(move.os, "getgrouplist", lambda _n, _g: [1, 5, 6, 7]), mock.patch.object(move.grp, "getgrgid", group):
            c.groups()
        self.assertEqual([i.label for i in c.items], ["docker", "video"])

    def test_keys_stay_behind_and_are_named(self):
        w = self.world()
        h = w.src_home
        write(h / ".config/nvim/init.lua", "-- mine\n")
        write(h / ".config/nvim/auth.json", "{}")
        write(h / ".config/omarchy/server.pem", "x")
        write(h / ".ssh/config", "Host x\n")
        write(h / ".aws/credentials", "x")
        repo = h / "Work/app"
        write(repo / ".env", "A=1\n")
        write(repo / "certs/dev.key", "x")
        git(repo, "init", "-q")
        git(repo, "add", "certs")
        git(repo, "commit", "-qm", "one")
        inv, items = w.items()
        self.assertIn("Left out, looks like a key or a login: ~/.config/nvim/auth.json", items["app:nvim"]["warnings"])
        self.assertTrue(any("~/.config/omarchy/server.pem" in n for n in inv["notes"]), inv["notes"])
        self.assertIn("Left out, looks like a key or a login: .env (4 B)", items["project:Work/app"]["warnings"])
        self.assertIn("never:.ssh", items)
        run_file = w.export()
        names = w.names(run_file)
        # git tracks this one: without it the copy would look as if you had deleted it
        self.assertIn("./files/home/Work/app/certs/dev.key", names)
        for name in (".env", "auth.json", "server.pem", "credentials"):
            self.assertFalse([n for n in names if n.endswith("/" + name)], name)

    def test_what_omarchy_itself_keeps_secret(self):
        """The key file of an encrypted drive is random bytes: no look for passwords recognises it."""
        w = self.world()
        h = w.src_home
        write(h / ".config/omarchy/drive-keys/3f1c2b6e-8a55-4c0e-9d17-5b1f7e2a9c44", bytes(range(256)))
        write(h / ".config/omarchy/agents/openrouter.json", '{"managementKey": "0123456789abcdef0123456789abcdef"}')
        write(h / ".config/omarchy/agents/local.json", '{"servers": ["http://localhost:8080"]}')
        write(h / ".config/omarchy/branding/about.txt", "mine\n")
        _inv, items = w.items()
        self.assertIn("omarchy:branding", items)
        for name in ("drive-keys", "agents"):
            self.assertIn(f"never:.config/omarchy/{name}", items)
            self.assertNotIn(f"omarchy:{name}", items)
        names = w.names(w.export())
        self.assertFalse([n for n in names if "drive-keys" in n or "/agents" in n], names)

    def test_files_you_allowed(self):
        w = self.world()
        write(w.src_home / ".config/nvim/init.lua", f'token = "{FAKE_TOKEN}"\n')
        r = w.engine(w.src_env(), "export", "--out", str(w.tmp / "out"))
        self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
        self.assertNotIn(FAKE_TOKEN, r.stdout + r.stderr)       # it says where, not what
        write(w.src_home / ".config/omarchy-move/rules.local.toml", '[secrets]\nallow = [".config/nvim/init.lua"]\n')
        self.assertIn(FAKE_TOKEN.encode(), w.contents(w.export()))

    def test_broken_rules_of_yours_are_one_line(self):
        w = self.world()
        write(w.src_home / ".config/omarchy-move/rules.local.toml", "[apps\n")
        r = w.engine(w.src_env(), "inventory", "--json")
        self.assertEqual(r.returncode, 1)
        self.assertIn("rules.local.toml cannot be read", r.stderr)
        self.assertNotIn("Traceback", r.stderr)
        r = w.engine(w.src_env(), "inventory", "--json", "--porcelain")     # stdout is for the list, the panel reads the rest
        self.assertEqual((r.returncode, r.stdout), (1, ""))
        self.assertRegex(r.stderr, r"(?m)^error\tYour rules in .*rules\.local\.toml cannot be read")


# ---------------------------------------------------------------------------
# The transfer file
# ---------------------------------------------------------------------------

class TestTransferFile(Case):
    def test_it_is_private_and_leaves_nothing_behind(self):
        w = self.world()
        run_file = w.export()
        self.assertEqual(run_file.stat().st_mode & 0o777, 0o700)
        self.assertEqual(run_file.parent.stat().st_mode & 0o777, 0o700)
        report = run_file.with_name(run_file.stem + "-report.txt")
        self.assertEqual(report.stat().st_mode & 0o777, 0o600)
        self.assertEqual({p.name for p in run_file.parent.iterdir()}, {run_file.name, report.name})
        self.assertEqual(list((w.src_home / ".cache/omarchy-move").glob("work-*")), [])
        kind, path, size, digest, listed = w.exported.stdout.splitlines()[-1].split("\t")
        self.assertEqual((kind, Path(path), int(size), Path(listed)), ("result", run_file, run_file.stat().st_size, report))
        self.assertEqual(digest, move.sha256_file(run_file))
        again = w.export()                                      # a file that is there is never replaced
        self.assertNotEqual(again, run_file)
        self.assertEqual(digest, move.sha256_file(run_file))

    def test_an_encrypted_file_says_nothing_about_the_machine(self):
        w = self.world()
        write(w.src_home / "Work/plans/secret-plan.txt", "the plan\n")
        run_file = w.export(request={"password": "correct horse"}, out="enc")
        self.assertEqual([p.name for p in run_file.parent.iterdir()], [run_file.name])      # no report next to it
        self.assertEqual(w.exported.stdout.splitlines()[-1].split("\t")[4], "")
        self.assertRegex(run_file.name, r"^omarchy-move-\d{8}\.run$")
        head = run_file.read_bytes().partition(b"\n__OMARCHY_MOVE_PAYLOAD__\n")[0].decode()
        for word in ("alice", "laptop", "aarch64", "4.0.4", "secret-plan"):
            self.assertNotIn(word, head)
        plain = w.export()
        self.assertRegex(plain.name, r"^omarchy-move-alice-laptop-\d{8}\.run$")
        self.assertIn(b"the plan", w.contents(run_file, "correct horse"))

    def test_the_password_is_no_argument(self):
        tmp = self.folder()
        write(tmp / "bundle/engine/move.py", "")
        for name in ("manifest.json", "report.txt", "files/x"):
            write(tmp / "bundle" / name, "x")
        seen = []
        real = subprocess.Popen

        def popen(argv, **kw):
            seen.append((argv, kw.get("env")))
            return real(argv, **kw)

        job = move.Export(SimpleNamespace(), SimpleNamespace(), [], tmp, move.Out())
        with open(tmp / "out", "w+b") as f, mock.patch.object(subprocess, "Popen", popen):
            digest = job.write_payload(f, "correct horse")
        self.assertEqual(digest, move.sha256_file(tmp / "out"))
        self.assertEqual([a[0] for a, _env in seen], ["/usr/bin/tar", "/usr/bin/gpg"])
        self.assertNotIn("correct horse", str(seen))

    def test_weak_or_odd_passwords(self):
        w = self.world()
        for password in ("short", "with\nnewline", "tab\there"):
            r = w.engine(w.src_env(), "export", "--out", str(w.tmp / "out"), "--request-stdin",
                         input=json.dumps({"password": password}) + "\n")
            self.assertEqual(r.returncode, 1, r.stdout)
            self.assertNotIn(password, r.stdout + r.stderr)
        r = w.engine(w.src_env(), "export", "--encrypt", "--out", str(w.tmp / "out"), input="")
        self.assertIn("needs a terminal", r.stderr)             # never without a password after all
        self.assertEqual(list((w.tmp / "out").glob("*")), [])

    def test_only_what_the_panel_showed(self):
        w = self.world()
        items = list(w.items()[1])
        write(w.src_home / "Work/new/later.txt", "x")
        run_file = w.export(request={"known": items})
        self.assertFalse([n for n in w.names(run_file) if "later.txt" in n])
        self.assertIn("Left out new: new since the list was made", w.exported.stdout)
        self.assertTrue([n for n in w.names(w.export()) if "later.txt" in n])

    def test_the_ticks_come_with_the_request(self):
        w = self.world()
        write(w.src_home / "Work/a/a.txt", "x")
        write(w.src_home / "Work/b/b.txt", "x")
        move.Selection(off={"project:Work/b"}).save(w.src_home / ".config/omarchy-move/selection.json")
        names = w.names(w.export(request={"selection": {"on": [], "off": ["project:Work/a"]}}))
        self.assertEqual([n for n in names if n.endswith(".txt") and "/Work/" in n], ["./files/home/Work/b/b.txt"])

    def test_a_file_that_changes_while_it_is_packed(self):
        tmp = self.folder()
        src = write(tmp / "settings.ini", "x = 1\n")
        item = move.Item(id="a", tab="settings", section="s", label="l", data={"_scanned": True})
        entry = move.Entry(path="home/.config/a/settings.ini", src=src, seen=move.file_id(src))
        job = move.Export(SimpleNamespace(), SimpleNamespace(rules={}), [item], tmp, move.Out())
        job.stage_file(entry, item, tmp / "one")
        write(src, "x = 1\npassword = hunter22\n")
        with self.assertRaisesRegex(move.Problem, "was changed while it was packed and now holds a password"):
            job.stage_file(entry, item, tmp / "two")
        item.data["_drop"] = True                                       # a conversation: hidden instead
        write(src, f"token {FAKE_TOKEN}\n")
        job.stage_file(entry, item, tmp / "three")
        self.assertEqual((tmp / "three").read_text(), "token <hidden>\n")
        with mock.patch.object(move, "SCAN_LIMIT", 10), self.assertRaisesRegex(OSError, "too large to check"):
            job.stage_file(entry, item, tmp / "four")                   # it grew past what is looked at
        self.assertFalse((tmp / "four").exists())

    def test_two_rules_for_one_file(self):
        w = self.world()
        write(w.src_home / ".config/nvim/init.lua", "-- mine\n")
        os.symlink("init.lua", w.src_home / ".config/nvim/link.lua")
        write(w.src_home / ".config/omarchy-move/rules.local.toml", '[[apps]]\nid = "mine"\npaths = [".config/nvim"]\n')
        names = w.names(w.export())
        self.assertEqual(names.count("./files/home/.config/nvim/init.lua"), 1)
        self.assertNotIn("Left out", w.exported.stdout)

    def test_a_full_drive_is_one_line(self):
        w = self.world()
        write(w.src_home / "Work/app/noise.bin", os.urandom(3 * move.MB))
        (w.tmp / "out").mkdir()
        limited = f"ulimit -f 2048; exec {sys.executable} -B '{DRIVER}' '{ENGINE}' export --out '{w.tmp}/out'"     # 2 MB per file
        r = subprocess.run(["bash", "-c", limited], env=w.src_env(), capture_output=True, text=True, timeout=60)
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn("takes no file this large", r.stderr)
        self.assertNotIn("Traceback", r.stderr)
        self.assertEqual(list((w.tmp / "out").iterdir()), [])
        self.assertEqual(list((w.src_home / ".cache/omarchy-move").glob("work-*")), [])

    def test_a_linked_folder_with_files_another_rule_names(self):
        """The copy of a link leads back into the home folder: files below it are never written through it."""
        w = self.world()
        h, memory = w.src_home, "- likes short answers\n"
        key = re.sub(r"[^A-Za-z0-9]", "-", str(h)) + "-Work-app"
        write(h / f"Sync/claude/{key}/memory/MEMORY.md", memory)
        write(h / f"Sync/claude/{key}/chat.jsonl", "{}\n")
        chat = f"why does {FAKE_TOKEN} not work?\n"
        write(h / "Sync/agent/chats/a.jsonl", chat)
        (h / ".claude").mkdir()
        os.symlink(h / "Sync/claude", h / ".claude/projects")
        os.symlink(h / "Sync/agent", h / ".agent-x")
        write(h / ".config/omarchy-move/rules.local.toml",
              '[[apps]]\nid = "x"\nlabel = "X"\npaths = [".agent-x"]\n\n'
              '[[apps]]\nid = "x-chats"\nlabel = "X chats"\npaths = [".agent-x/chats"]\nscan = "drop"\n')
        before = {p: (p.read_bytes(), p.stat().st_mtime_ns) for p in (h / "Sync").rglob("*") if p.is_file()}
        run_file = w.export()
        self.assertEqual({p: (p.read_bytes(), p.stat().st_mtime_ns) for p in (h / "Sync").rglob("*") if p.is_file()}, before)
        self.assertNotIn(FAKE_TOKEN.encode(), w.contents(run_file))
        names = w.names(run_file)
        for path in (f".claude/projects/{key}/memory/MEMORY.md", ".agent-x/chats/a.jsonl"):
            self.assertIn(f"./files/home/{path}", names)
        home = w.fresh_target("bob", same_model=False)
        r = w.restore(run_file, w.env(*home, "x86_64"), YES)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        there = re.sub(r"[^A-Za-z0-9]", "-", str(home[0])) + "-Work-app"
        self.assertEqual((home[0] / f".claude/projects/{there}/memory/MEMORY.md").read_text(), memory)
        self.assertEqual((home[0] / ".agent-x/chats/a.jsonl").read_text(), "why does <hidden> not work?\n")

    def test_no_copy_lies_behind_a_link(self):
        w = self.world()
        mine = write(w.src_home / "real/a.txt", "mine\n")
        job = move.Export(move.Env(home=w.src_home), None, [], w.tmp / "work", move.Out(stream=io.StringIO()))
        (job.bundle / "files/home").mkdir(parents=True)
        os.symlink(w.src_home / "real", job.bundle / "files/home/linked")
        for name in ("a.txt", "b.txt", "new/c.txt"):
            job.stage_entry(move.Entry(path=f"home/linked/{name}", src=mine, data=b"other\n"), move.Item(id="x", tab="settings", section="", label="x"))
        self.assertEqual({p.name: p.read_text() for p in (w.src_home / "real").rglob("*")}, {"a.txt": "mine\n"})
        self.assertEqual(len(job.notes), 3)
        with self.assertRaises(FileExistsError):
            move.write_new(mine, b"other\n")

    def test_stopped_from_outside_it_tidies_up(self):
        w = self.world()
        write(w.src_home / "Work/app/big.bin", os.urandom(40 * move.MB))
        p = subprocess.Popen([sys.executable, "-B", str(DRIVER), str(ENGINE), "export", "--porcelain", "--out", str(w.tmp / "out")],
                             env=w.src_env(), stdout=subprocess.PIPE, text=True)
        for line in p.stdout:
            if line.startswith("phase\tCompressing"):
                p.send_signal(signal.SIGTERM)
                break
        p.stdout.read()
        p.stdout.close()
        self.assertNotEqual(p.wait(30), 0)
        self.assertEqual(list((w.tmp / "out").iterdir()), [])
        self.assertEqual(list((w.src_home / ".cache/omarchy-move").glob("work-*")), [])


# ---------------------------------------------------------------------------
# On the new machine
# ---------------------------------------------------------------------------

class TestRestoreSafety(Case):
    def target(self, w: SmallWorld, name: str = "bob", same_model: bool = False):
        self.home, self.root, self.data = w.fresh_target(name, same_model=same_model)
        self.env = w.env(self.home, self.root, self.data, "aarch64" if same_model else "x86_64")
        return self.home

    def state(self) -> Path:
        return next(p for p in (self.home / ".local/state/omarchy-move").iterdir() if p.is_dir())

    def packages(self, w: SmallWorld) -> None:
        d = w.src_data
        write(d / "native", "ripgrep-all\n")
        write(d / "foreign", "mullvad-vpn-bin\nlibrewolf-bin\n")
        write(d / "installed", "ripgrep-all\nmullvad-vpn-bin\nlibrewolf-bin\n")
        write(d / "provides.json", json.dumps({"librewolf-bin": "librewolf=1"}))

    def test_nothing_happens_without_an_answer(self):
        w = self.world()
        home = self.target(w)
        r = w.restore(w.export(), self.env)
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertIn("needs a terminal", r.stderr)
        self.assertEqual((home / ".config/hypr/bindings.lua").read_text(), "-- default bindings\n")

    def test_yes_leaves_out_what_needs_an_answer(self):
        w = self.world()
        self.packages(w)
        h = w.src_home
        write(h / "Work/app/a.txt", "old machine\n")
        write(h / ".local/state/omarchy/preinstalls-removed", "")
        write(h / ".config/mise/config.toml", '[tools]\nnode = "22"\n')
        write(w.src_data / "extensions", "someone.theme\n")
        write(w.src_root / "etc/modprobe.d/mine.conf", "options x y=1\n")
        write(w.src_root / "usr/local/bin/helper", "#!/bin/sh\n", 0o755)
        write(h / ".config/omarchy-move/selection.json", json.dumps({"on": ["pkgremove:obsidian", "etc:/etc/modprobe.d/mine.conf"]}))
        run_file = w.export()
        home = self.target(w)
        write(home / "Work/app/a.txt", "new machine\n")
        w.log.unlink(missing_ok=True)
        r = w.restore(run_file, self.env, "--yes")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual((home / ".config/hypr/bindings.lua").read_text(), "-- mine\n")
        self.assertTrue(w.shim_calls("omarchy-pkg-add"))
        for command in ("sudo", "yay", "omarchy-pkg-aur-add", "omarchy-pkg-drop", "omarchy-remove-preinstalls", "mise"):
            self.assertEqual(w.shim_calls(command), [], command)
        self.assertFalse([c for c in w.shim_calls("code") if "--install-extension" in c])
        self.assertEqual((home / "Work/app/a.txt").read_text(), "new machine\n")
        todo = (self.state() / "report.txt").read_text().split("To do by hand:")[1]
        for text in ("Install from the AUR later: mullvad-vpn-bin", "omarchy-remove-preinstalls", "omarchy-pkg-drop obsidian",
                     "Project ~/Work/app differs", "look whether librewolf from the repositories follows it",
                     "Install your tools: mise install", "Install the VS Code extensions: someone.theme"):
            self.assertIn(text, todo)
        self.assertFalse((self.root / "etc/modprobe.d/mine.conf").exists())
        self.assertFalse((self.root / "usr/local/bin/helper").exists())

    def test_packages_that_would_replace_another(self):
        """pacman refuses all of them because of one, and never replaces a package unasked."""
        w = self.world()
        d = w.src_data
        write(d / "native", "ripgrep-all\nex-vi-compat\n")
        write(d / "foreign", "dotnet-runtime-bin\nfancy\n")
        write(d / "installed", "ripgrep-all\nex-vi-compat\ndotnet-runtime-bin\nfancy\n")
        w.aur.write_text(json.dumps({"dotnet-runtime-bin": {"arch": ["x86_64"], "conflicts": ["dotnet-runtime"]},
                                     "fancy": {"arch": ["x86_64"], "conflicts": ["plain<2", "--root=/"]}}))
        run_file = w.export()
        self.target(w)
        write(self.data / "installed", "base\nnvi\ndotnet-runtime\n")
        write(self.data / "provides.json", json.dumps({"nvi": "vi=1.8"}))
        write(self.data / "repo_available", "ripgrep-all\nex-vi-compat\n")
        write(self.data / "conflicts.json", json.dumps({"ex-vi-compat": "vi  vim-compat", "ripgrep-all": "rga"}))
        w.log.unlink(missing_ok=True)
        r = w.restore(run_file, self.env, answers=[("", "yes")])
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(w.shim_calls("omarchy-pkg-add"), ["omarchy-pkg-add ripgrep-all"])
        self.assertEqual(w.shim_calls("omarchy-pkg-aur-add"), ["omarchy-pkg-aur-add fancy"])
        self.assertFalse([c for c in w.shim_calls("pacman") if "--root" in c])
        todo = (self.state() / "report.txt").read_text().split("To do by hand:")[1]
        self.assertIn("These would replace packages this machine has: ex-vi-compat (here: vi), dotnet-runtime-bin "
                      "(here: dotnet-runtime). To switch: yay -S ex-vi-compat dotnet-runtime-bin", todo)
        self.assertNotIn("Some packages could not be installed", todo)

    def test_what_is_left_to_do_is_good_advice(self):
        """Sign in again to an account: yes. Bring along /etc/fstab of another machine: it may not start then."""
        w = self.world()
        write(w.src_home / ".aws/config", "x\n")
        write(w.src_home / ".local/state/omarchy/migrations/1.sh", "")
        for name in ("fstab", "passwd", "NetworkManager/system-connections/home.nmconnection"):
            write(w.src_root / "etc" / name, "x\n")
        _inv, items = w.items()
        for never in (".aws", ".local/state/omarchy/migrations", "/etc/fstab", "/etc/passwd"):
            self.assertIn(f"never:{never}", items)
        run_file = w.export()
        self.target(w)
        r = w.restore(run_file, self.env, YES)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        todo = (self.state() / "report.txt").read_text().split("To do by hand:")[1]
        for text in ("Logins of cloud and server tools (~/.aws)", "/etc/NetworkManager/system-connections"):
            self.assertIn(text, todo)
        for text in ("fstab", "passwd", "migrations"):
            self.assertNotIn(text, todo)

    def test_a_project_that_is_here_already(self):
        w = self.world()
        write(w.src_home / "Work/app/a.txt", "old machine\n")
        run_file = w.export()
        home = self.target(w)
        mine = write(home / "Work/app/a.txt", "new machine\n")
        yes, no = [("Work/app is here", "y"), (".", "y")], [("Work/app is here", "n"), (".", "y")]
        r = w.restore(run_file, self.env, answers=no)
        self.assertEqual((r.returncode, mine.read_text()), (0, "new machine\n"), r.stdout + r.stderr)
        r = w.restore(run_file, self.env, "--only", "projects", answers=yes)       # a step named is done again
        self.assertEqual((r.returncode, mine.read_text()), (0, "old machine\n"), r.stdout + r.stderr)
        write(mine, "work since then\n")
        r = w.restore(run_file, self.env, "--only", "projects", answers=yes)       # and once more: nothing is overwritten
        self.assertEqual((r.returncode, mine.read_text()), (0, "old machine\n"), r.stdout + r.stderr)
        self.assertEqual({p.read_text() for p in self.state().glob("kept/*/app/a.txt")}, {"new machine\n", "work since then\n"})
        write(mine, "work after that\n")
        r = w.restore(run_file, self.env, "--rollback", YES)
        self.assertEqual((r.returncode, mine.read_text()), (0, "new machine\n"), r.stdout + r.stderr)
        self.assertEqual({p.read_text() for p in self.state().glob("undone-*/*/app/a.txt")}, {"work since then\n", "work after that\n"})
        r = w.restore(run_file, self.env, "--rollback", YES)
        self.assertEqual(r.returncode, 1)
        self.assertIn("rolled back already", r.stderr)

    def test_links_of_the_new_machine_stay(self):
        w = self.world()
        write(w.src_home / ".config/nvim/init.lua", "-- mine\n")
        write(w.src_home / "Work/app/a.txt", "x\n")
        run_file = w.export()
        home, outside = self.target(w), w.tmp / "outside"
        bindings = home / ".config/hypr/bindings.lua"
        dotfile = write(home / "dotfiles/bindings.lua", "-- from my dotfiles\n")
        bindings.unlink()
        os.symlink("../../dotfiles/bindings.lua", bindings)
        for name in (".config/nvim", "Work"):
            (outside / name).mkdir(parents=True)
            os.symlink(outside / name, home / name)
        r = w.restore(run_file, self.env, YES)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertTrue(bindings.is_symlink())
        self.assertEqual(dotfile.read_text(), "-- from my dotfiles\n")
        self.assertEqual([p for p in outside.rglob("*") if p.is_file()], [])
        self.assertEqual((self.state() / "not-placed/.config/hypr/bindings.lua").read_text(), "-- mine\n")
        todo = (self.state() / "report.txt").read_text().split("To do by hand:")[1]
        for text in ("~/.config/hypr/bindings.lua is a link to", "~/.config/nvim/init.lua is in ", "Project ~/Work/app: in "):
            self.assertIn(text, todo)

    def test_nothing_goes_through_a_link_that_leads_out(self):
        """Launchers and the links of an app are no exception."""
        w = self.world()
        main = self.app(w)
        (w.src_home / ".local/bin").mkdir()
        os.symlink(w.src_home / main, w.src_home / ".local/bin/joplin")
        write(w.omarchy / "applications/Old.desktop", "[Desktop Entry]\nName=Old\nExec=old\n")
        home, outside = self.target(w), self.folder()
        write(outside / "apps/Old.desktop", "mine\n")
        (outside / "bin").mkdir()
        for name, to in ((".local/share/applications", "apps"), (".local/bin", "bin")):
            if (home / name).is_dir():
                move.remove_tree(home / name)
            (home / name).parent.mkdir(parents=True, exist_ok=True)
            os.symlink(outside / to, home / name)
        run_file = w.export()
        self.assertIn("desktop-remove:Old.desktop", w.items()[1])
        r = w.restore(run_file, self.env, YES)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertTrue((home / main).is_file(), r.stdout)
        self.assertEqual({p.relative_to(outside).as_posix(): p.read_text() for p in outside.rglob("*") if p.is_file()},
                         {"apps/Old.desktop": "mine\n"})
        self.assertEqual(list((outside / "bin").iterdir()), [])
        left = (self.state() / "report.txt").read_text().split("Left out:")[1]
        for text in ("launcher Old: in ", "~/.local/bin/joplin: in ", "~/.local/share/applications/joplin.desktop: in "):
            self.assertIn(text, left)

    def app(self, w: SmallWorld, **asset) -> Path:
        """An app installed by hand on the old machine, and its newest release as GitHub lists it."""
        h, main = w.src_home, ".local/opt/joplin/Joplin.AppImage"
        write(h / main, elf("aarch64", appimage=True), 0o755)
        write(h / ".local/share/applications/joplin.desktop", f"[Desktop Entry]\nName=Joplin\nExec={h}/{main}\n")
        file = write(w.tmp / "release.AppImage", elf("x86_64", appimage=True))
        write(w.github, json.dumps({"laurent22/joplin": {"tag_name": "v1", "assets": [
            {"name": "Joplin-1.0.AppImage", "file": str(file), **asset}]}}))
        return Path(main)

    def test_downloads_are_checked(self):
        good = self.world()
        main = self.app(good)
        home = self.target(good)
        r = good.restore(good.export(), self.env, YES)
        self.assertEqual((home / main).read_bytes(), elf("x86_64", appimage=True), r.stdout + r.stderr)
        for asset, why in (({"digest": "sha256:" + "0" * 64}, "checksum mismatch"),
                           ({"digest": None}, "no checksum for Joplin-1.0.AppImage"),
                           ({"size": 5}, "download or unpacking failed (more than 5 "),
                           ({"size": 2 << 40}, "is larger than"),
                           ({"browser_download_url": "https://evil.example/Joplin-1.0.AppImage"}, "the file is somewhere else")):
            w = self.world()
            self.app(w, **asset)
            home = self.target(w)
            r = w.restore(w.export(), self.env, YES)
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            self.assertIn(why, r.stdout)
            self.assertFalse((home / main).exists(), why)
            self.assertIn("Install Joplin yourself", (self.state() / "report.txt").read_text())
            self.assertEqual(list((home / ".cache/omarchy-move").glob("work-*")), [])

    def test_without_a_connection_the_rest_goes_on(self):
        w = self.world()
        self.packages(w)
        self.app(w)
        run_file = w.export()
        home = self.target(w)
        r = w.restore(run_file, self.env, YES, offline=True)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual((home / ".config/hypr/bindings.lua").read_text(), "-- mine\n")
        todo = (self.state() / "report.txt").read_text().split("To do by hand:")[1]
        self.assertIn("the AUR did not answer: librewolf-bin mullvad-vpn-bin", todo)
        self.assertIn("Install Joplin yourself", todo)

    def test_pending_updates_come_first(self):
        """New packages with old libraries can break a system, and so does refreshing the list alone."""
        w = self.world()
        self.packages(w)
        run_file = w.export()
        home = self.target(w)
        write(self.data / "pending", "glibc 1 -> 2\n")
        r = w.restore(run_file, self.env, "--yes")
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertIn("1 update pending: run `omarchy update` first", r.stdout)
        self.assertEqual((home / ".config/hypr/bindings.lua").read_text(), "-- default bindings\n")
        r = w.restore(run_file, self.env, "--yes", "--skip", "packages,reinstall")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertFalse([c for c in w.log.read_text().splitlines() if re.search(r"pacman -S\S*y", c)])

    def test_a_new_machine_without_package_lists(self):
        """pacman would say of every package that there is none."""
        w = self.world()
        self.packages(w)
        self.app(w)
        run_file = w.export()
        home = self.target(w)
        write(self.data / "repos", "core\nextra\n")
        write(self.root / "var/lib/pacman/sync/offline.db", "")
        write(self.root / "var/lib/pacman/sync/core.db", "")
        r = w.restore(run_file, self.env, "--dry-run")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("run `omarchy update` first", r.stderr)
        self.assertIn("what there is of them shows after `omarchy update`", r.stdout)
        self.assertNotIn("Not available", r.stdout)
        r = w.restore(run_file, self.env, "--yes")
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertIn("run `omarchy update` first", r.stderr)
        self.assertEqual((home / ".config/hypr/bindings.lua").read_text(), "-- default bindings\n")
        self.assertFalse(w.shim_calls("omarchy-pkg-add"))
        write(self.root / "var/lib/pacman/sync/extra.db", "")          # now the update has run
        r = w.restore(run_file, self.env, "--yes")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertTrue(w.shim_calls("omarchy-pkg-add"))

    def test_the_first_login_comes_first(self):
        """Omarchy sets up an account at its first login, and writes settings of its own until that is done."""
        w = self.world()
        run_file = w.export()
        home = self.target(w)
        bindings = home / ".config/hypr/bindings.lua"
        (home / ".local/state/omarchy/done/first-run-user").unlink()
        r = w.restore(run_file, self.env, "--dry-run")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("setup at the first login is not finished", r.stdout)
        r = w.restore(run_file, self.env, "--yes")          # nobody there to say that it is fine
        self.assertEqual((r.returncode, bindings.read_text()), (1, "-- default bindings\n"), r.stdout)
        r = w.restore(run_file, self.env, answers=[("Go on", "y"), (".", "y")])
        self.assertEqual((r.returncode, bindings.read_text()), (0, "-- mine\n"), r.stdout + r.stderr)

    def test_what_newer_omarchy_versions_remember(self):
        w = self.world()
        write(w.src_root / "proc/device-tree/model", "Apple MacBook Air (13-inch, M2, 2022)\0")
        write(w.src_root / "proc/device-tree/compatible", b"apple,j413\0apple,t8112\0")
        st = w.src_home / ".local/state/omarchy"
        write(st / "defaults/editor", "helix\n")
        write(st / "monitors/settings", "2560x1664@60\t0x0\t1.6\t0\tApple Color LCD\n")
        write(st / "monitors/workspaces", "of this session\n")
        write(st / "current/theme.name", "tokyo-night\n")
        write(st / "current/icons.name", "mine\n")
        write(w.src_home / ".config/omarchy/icons/mine/files.svg", "<svg/>\n")
        _inv, items = w.items()
        self.assertIn("machine-local", items["state:monitors"]["tags"])
        self.assertIn("icons mine", items["appearance"]["detail"])
        run_file = w.export()
        for same_model in (False, True):
            home = self.target(w, name=f"bob{same_model}", same_model=same_model)
            here = home / ".local/state/omarchy"
            r = w.restore(run_file, self.env, YES)
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            self.assertEqual((here / "defaults/editor").read_text(), "helix\n")
            self.assertEqual((here / "monitors/settings").exists(), same_model)
            self.assertFalse((here / "monitors/workspaces").exists())
            self.assertEqual((here / "current/icons.name").read_text(), "mine\n")
            r = w.restore(run_file, self.env, "--rollback", YES)
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            self.assertFalse((here / "defaults/editor").exists())
            self.assertEqual((here / "current/icons.name").read_text(), "papercraft\n")

    def test_what_it_keeps_is_private(self):
        w = self.world()
        run_file = w.export()
        home = self.target(w)
        self.assertEqual(w.restore(run_file, self.env, YES).returncode, 0)
        base = home / ".local/state/omarchy-move"
        for path in (base, *base.rglob("*")):
            rights = path.lstat().st_mode & 0o077
            # what was kept has its own rights, inside a folder nobody else can open
            if path.is_dir() or not {"kept", "lock"} & set(path.parts):
                self.assertEqual(rights, 0, path)
        self.assertEqual(list((home / ".cache/omarchy-move").glob("work-*")), [])

    def test_a_stop_in_the_middle(self):
        w = self.world()
        write(w.src_home / ".config/nvim/init.lua", "-- mine\n")
        run_file = w.export()
        home = self.target(w)
        (home / ".config/nvim").mkdir()
        os.chmod(home / ".config/nvim", 0o500)
        self.addCleanup(os.chmod, home / ".config/nvim", 0o700)
        r = w.restore(run_file, self.env, YES)
        self.assertEqual(r.returncode, 1)
        self.assertIn("Stopped at files", r.stderr)
        self.assertNotIn("Traceback", r.stderr)
        os.chmod(home / ".config/nvim", 0o700)
        r = w.restore(run_file, self.env, YES)                  # goes on where it stopped
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual((home / ".config/nvim/init.lua").read_text(), "-- mine\n")
        r = w.restore(run_file, self.env, "--rollback", YES)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual((home / ".config/hypr/bindings.lua").read_text(), "-- default bindings\n")
        self.assertEqual(list((home / ".config/nvim").iterdir()), [])

    def test_rollback_stays_in_your_home_folder(self):
        """Days after the transfer a folder it changed is on another drive, with a link in its place."""
        w = self.world()
        write(w.src_home / ".config/nvim/init.lua", "-- mine\n")
        run_file = w.export()
        home, drive = self.target(w), w.tmp / "drive"
        self.assertEqual(w.restore(run_file, self.env, YES).returncode, 0)
        hypr = home / ".config/hypr"
        drive.mkdir()
        os.rename(hypr, drive / "hypr")
        os.symlink(drive / "hypr", hypr)
        after = tree(drive)
        r = w.restore(run_file, self.env, "--rollback", YES)
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        said = re.search(rf"~/\.config/hypr/bindings\.lua: in {drive}/hypr now, left as it is\. The version from before: (\S+)", r.stdout)
        self.assertEqual(Path(said.group(1)).read_text(), "-- default bindings\n")
        self.assertIn("1 change could not be undone", r.stderr)
        self.assertEqual(tree(drive), after)
        self.assertFalse((home / ".config/nvim").exists())              # the rest is undone
        hypr.unlink()
        os.rename(drive / "hypr", hypr)
        r = w.restore(run_file, self.env, "--rollback", YES)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual((hypr / "bindings.lua").read_text(), "-- default bindings\n")

    def test_rollback_with_a_foreign_state_folder(self):
        """What it puts back comes from its own folder, and only a journal of its own is followed."""
        w = self.world()
        run_file = w.export()
        home, other = self.target(w), w.tmp / "other"
        self.assertEqual(w.restore(run_file, self.env, YES).returncode, 0)
        bindings, state = home / ".config/hypr/bindings.lua", self.state()
        lines = (state / "journal.jsonl").read_text()
        write(other / "secret", "not yours")
        seen = tree(other)
        with open(state / "journal.jsonl", "a") as f:
            f.write(json.dumps({"n": 99, "path": "../../other/secret"}) + "\n")
        r = w.restore(run_file, self.env, "--rollback", YES)
        self.assertEqual((r.returncode, tree(other)), (1, seen), r.stdout + r.stderr)
        self.assertIn("a line that Move did not write. Nothing was changed.", r.stderr)
        self.assertEqual(bindings.read_text(), "-- mine\n")
        write(state / "journal.jsonl", lines)
        write(state / "look.json", json.dumps({"theme": 5, "background": ["x"], "font": {}, "icons": None}))
        os.rename(state.parent, w.tmp / "moved")
        os.symlink(w.tmp / "moved", state.parent)
        r = w.restore(run_file, self.env, "--rollback", YES)
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn("is not a folder of this account", r.stderr)
        self.assertEqual(bindings.read_text(), "-- mine\n")
        state.parent.unlink()
        os.rename(w.tmp / "moved", state.parent)
        r = w.restore(run_file, self.env, "--rollback", YES)
        self.assertEqual((r.returncode, bindings.read_text()), (0, "-- default bindings\n"), r.stdout + r.stderr)

    def test_the_same_file_again_after_a_rollback(self):
        """Also when a file was put back by hand before: then its old version stays in the state folder."""
        w = self.world()
        run_file = w.export()
        home = self.target(w)
        bindings = home / ".config/hypr/bindings.lua"
        for _ in range(2):
            r = w.restore(run_file, self.env, YES)
            self.assertEqual((r.returncode, bindings.read_text()), (0, "-- mine\n"), r.stdout + r.stderr)
            write(bindings, "-- default bindings\n")
            r = w.restore(run_file, self.env, "--rollback", YES)
            self.assertEqual((r.returncode, bindings.read_text()), (0, "-- default bindings\n"), r.stdout + r.stderr)

    def removal(self, w: SmallWorld) -> Path:
        """A transfer that runs Omarchy's own removal of its apps, as that works on the new machine."""
        write(w.src_home / ".local/state/omarchy/preinstalls-removed", "")
        write(w.shims / "omarchy-remove-preinstalls", """#!/bin/bash
echo "omarchy-remove-preinstalls" >> "$SHIM_LOG"
cd "$HOME/.local/share" && rm -f applications/HEY.desktop icons/hicolor/256x256/apps/hey.png applications/icons/HEY.png
mkdir -p "$HOME/.local/state/omarchy" && touch "$HOME/.local/state/omarchy/preinstalls-removed"
""", 0o755)
        run_file = w.export()
        share = self.target(w) / ".local/share"
        for name in ("icons/hicolor/256x256/apps/hey.png", "applications/icons/HEY.png", "icons/hicolor/256x256/apps/other.png"):
            write(share / name, name)
        return run_file

    def test_launchers_omarchy_removes_come_back(self):
        w = self.world()
        run_file = self.removal(w)
        share, marker = self.home / ".local/share", self.home / ".local/state/omarchy/preinstalls-removed"
        before = tree(share)
        r = w.restore(run_file, self.env, YES)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertTrue(marker.exists())
        self.assertEqual({p for p in before if p not in tree(share)}, {
            "applications/HEY.desktop", "applications/icons/HEY.png", "icons/hicolor/256x256/apps/hey.png"})
        kept = {p.name for p in (self.state() / "kept").rglob("*") if p.is_file()}
        self.assertIn("HEY.png", kept)
        self.assertNotIn("other.png", kept)                     # no icon of a launcher
        r = w.restore(run_file, self.env, "--rollback", YES)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual((tree(share), marker.exists()), (before, False))

    def test_omarchy_removes_no_launchers_behind_a_link_that_leads_out(self):
        for name in ("applications", "icons"):
            w = self.world()
            run_file = self.removal(w)
            folder, drive = self.home / ".local/share" / name, w.tmp / "drive"
            os.rename(folder, drive)
            os.symlink(drive, folder)
            seen = tree(drive)
            r = w.restore(run_file, self.env, YES)
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            self.assertIn(f"Preinstalled apps: some of their files are in {drive}", r.stdout)
            self.assertEqual((w.shim_calls("omarchy-remove-preinstalls"), tree(drive)), ([], seen))
            self.assertIn("omarchy-remove-preinstalls", (self.state() / "report.txt").read_text().split("To do by hand:")[1])

    def test_steps_by_name(self):
        w = self.world()
        write(w.src_home / "Work/app/a.txt", "x\n")
        run_file = w.export()
        home = self.target(w)
        r = w.restore(run_file, self.env, "--only", "flies", YES)
        self.assertEqual(r.returncode, 1)
        self.assertIn("Unknown step: flies", r.stderr)
        self.assertFalse((home / ".local/state/omarchy-move").exists())
        r = w.restore(run_file, self.env, "--only", "files", YES)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual((home / ".config/hypr/bindings.lua").read_text(), "-- mine\n")
        self.assertFalse((home / "Work").exists())
        r = w.restore(run_file, self.env, "--rollback", YES)    # also after a run of one step
        self.assertEqual((home / ".config/hypr/bindings.lua").read_text(), "-- default bindings\n")

    def test_one_at_a_time(self):
        w = self.world()
        run_file = w.export()
        home = self.target(w)
        transfer = re.search(r"Move transfer file (\S+),", run_file.read_bytes()[:200].decode()).group(1)
        lock = write(home / ".local/state/omarchy-move" / transfer / "lock", "")
        with open(lock) as f:
            fcntl.flock(f, fcntl.LOCK_EX)
            r = w.restore(run_file, self.env, YES)
        self.assertEqual(r.returncode, 1)
        self.assertIn("already running in another window", r.stderr)

    def test_two_windows(self):
        """The second one goes on where the first one ended, also when it was opened before that."""
        a = write(self.machine().home / "a", "one")
        first, second = (move.Restore(move.Env(home=self.home, omarchy=self.tmp, root=self.root), self.tmp / "bundle",
                                      SimpleNamespace(dry_run=False, only="", skip=""), move.Out()) for _ in range(2))
        for r, text in ((first, b"two"), (second, b"three")):
            with r.alone():
                r.put_file(a, text, 0o644)
        self.assertEqual([e["n"] for e in second.journal.open()], [1, 2])
        self.assertEqual((second.journal.undo(self.fail), a.read_text()), (0, "one"))

    def test_system_files(self):
        w = self.world()
        etc = w.src_root / "etc/modprobe.d"
        write(etc / "a.conf", f"options a{ESCAPES}\n" + "".join(f"line {n}\n" for n in range(40)))
        write(etc / "b.conf", "options b\n")
        write(etc / "c.conf", "options c\n", 0o600)
        ids = [f"etc:/etc/modprobe.d/{n}.conf" for n in "abc"]
        run_file = w.export(request={"selection": {"on": ids, "off": []}})
        self.target(w)
        here = self.root / "etc/modprobe.d"
        write(here / "a.conf", "options before\n")
        write(w.tmp / "elsewhere", "untouched\n")
        os.symlink(w.tmp / "elsewhere", here / "b.conf")
        r = w.restore(run_file, self.env, YES)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertNotIn("\x1b", r.stdout)
        self.assertIn("[v] view all", w.log.read_text())
        self.assertIn("a link to", r.stdout)
        self.assertEqual((w.tmp / "elsewhere").read_text(), "untouched\n")
        self.assertIn("line 39", (here / "a.conf").read_text())
        self.assertEqual((here / "c.conf").stat().st_mode & 0o777, 0o644)
        installs = [c for c in w.shim_calls("sudo") if "/install " in c]
        self.assertEqual(len(installs), 2)
        for call in installs:           # root reads a pipe, never a file that could be swapped
            self.assertIn(" /dev/stdin ", call)
        self.assertEqual((self.state() / "system-files/etc/modprobe.d/a.conf").read_text(), "options before\n")

    def test_system_folders_others_can_lead_away(self):
        """As it runs: a system file, an app and its link, each below a folder that is no safe way for root."""
        w = self.world()
        write(w.src_root / "etc/modprobe.d/a.conf", "options a\n")
        write(w.src_root / "opt/Sparrow/bin/Sparrow", elf("aarch64"), 0o755)
        (w.src_root / "usr/local/bin").mkdir(parents=True)
        os.symlink(w.src_root / "opt/Sparrow/bin/Sparrow", w.src_root / "usr/local/bin/sparrow")
        write(w.src_home / ".local/share/applications/sparrow.desktop", "[Desktop Entry]\nName=Sparrow\nExec=/usr/local/bin/sparrow %f\n")
        release = write(w.tmp / "release/Sparrow/bin/Sparrow", elf("x86_64"), 0o755).parents[1]
        with tarfile.open(w.tmp / "x86.tar.gz", "w:gz") as tar:
            tar.add(release, arcname="Sparrow")
        write(w.github, json.dumps({"sparrowwallet/sparrow": {"tag_name": "2.5.5", "assets": [
            {"name": "sparrowwallet-2.5.5-x86_64.tar.gz", "file": str(w.tmp / "x86.tar.gz")}]}}))
        run_file = w.export(request={"selection": {"on": ["etc:/etc/modprobe.d/a.conf"], "off": []}})
        self.target(w)
        other = w.tmp / "other"
        for folder in ("etc/modprobe.d", "opt"):
            (other / folder).mkdir(parents=True)
            (self.root / folder).parent.mkdir(parents=True, exist_ok=True)
            os.symlink(other / folder, self.root / folder)
        r = w.restore(run_file, self.env, YES)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual([p for p in other.rglob("*") if not p.is_dir()], [])
        self.assertEqual(w.shim_calls("sudo"), [])
        report = (self.state() / "report.txt").read_text()
        self.assertIn(f"/etc/modprobe.d/a.conf: behind /etc/modprobe.d, a link to {other}/etc/modprobe.d, left as it is", report)
        self.assertIn(f"/opt/Sparrow is behind /opt, a link to {other}/opt.", report)

        for folder in ("etc/modprobe.d", "opt"):        # real folders of root: now it is done, all but the link
            (self.root / folder).unlink()
            (self.root / folder).mkdir()
        (self.root / "usr/local/bin").mkdir(parents=True)
        os.chmod(self.root / "usr/local/bin", 0o775)
        r = w.restore(run_file, self.env, "--restart", YES)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual((self.root / "etc/modprobe.d/a.conf").read_text(), "options a\n")
        self.assertEqual((self.root / "opt/Sparrow/bin/Sparrow").read_bytes(), elf("x86_64"))
        self.assertEqual(list((self.root / "usr/local/bin").iterdir()), [])
        self.assertIn("/usr/local/bin/sparrow: in /usr/local/bin, which others than root can change, left as it is",
                      (self.state() / "report.txt").read_text())


class TestRoot(Case):
    """What root writes to: a place that is where its name says, and that only root can change."""

    def restore(self) -> move.Restore:
        """A restore on a machine whose sudo runs the command as you and remembers it."""
        r = self.machine()
        self.log = self.tmp / "asked"
        shim = write(self.tmp / "sudo", f"#!/bin/bash\necho \"$*\" >> '{self.log}'\n{SHIMS['sudo']}", 0o755)
        stand_in = mock.patch.object(move, "SUDO", str(shim))
        stand_in.start()
        self.addCleanup(stand_in.stop)
        return r

    @property
    def asked(self) -> list[str]:
        """What root was asked for."""
        return self.log.read_text().splitlines() if self.log.exists() else []

    def system_file(self, r: move.Restore, text: str = "new\n") -> None:
        write(self.tmp / "bundle/files/root/etc/app/sub/a.conf", text)
        r.system_file({"path": "root/etc/app/sub/a.conf", "text": True}, "/etc/app/sub/a.conf", "")

    def test_a_system_file_that_changes_during_the_question(self):
        r = self.restore()
        here = write(self.root / "etc/app/sub/a.conf", "shown\n")
        r.ask = lambda _q: (write(here, "changed meanwhile\n"), "y")[1]
        self.system_file(r)
        self.assertEqual(r.skipped, ["/etc/app/sub/a.conf: it changed while you were asked, left as it is"])
        self.assertEqual((here.read_text(), self.asked), ("changed meanwhile\n", []))

    def test_a_folder_that_changes_during_the_question(self):
        """The way there is looked at again: root would follow a link, and make a folder behind it."""
        def link(folder):
            os.rename(folder, self.tmp / "away")
            os.symlink(self.other, folder)

        def open_up(folder):
            os.chmod(folder, 0o777)
        for change in (link, open_up):
            for folder in ("etc/app", "etc/app/sub", "etc"):
                r = self.restore()
                write(self.root / "etc/app/sub/a.conf", "shown\n")
                write(self.other / "sub/a.conf", "shown\n")            # so that nothing but the way there gives it away
                write(self.other / "app/sub/a.conf", "shown\n")
                write(self.other / "a.conf", "shown\n")
                seen = tree(self.other)
                r.ask = lambda _q, folder=folder, change=change: (change(self.root / folder), "y")[1]
                self.system_file(r)
                self.assertEqual(r.skipped, ["/etc/app/sub/a.conf: it changed while you were asked, left as it is"], (change, folder))
                self.assertEqual((self.asked, tree(self.other)), ([], seen))

    def test_the_way_to_a_system_file(self):
        """Every folder there is on the way is a real one that belongs to root and that only root can change."""
        def link(folder, to):
            shutil.rmtree(folder)
            os.symlink(to, folder)
        for change, why in (
                (lambda f: None, ""),
                (lambda f: link(f, self.other), "behind /etc/app, a link to "),
                (lambda f: link(f, "nowhere"), "behind /etc/app, a link to nowhere"),
                (lambda f: (shutil.rmtree(f), write(f, "")), "behind /etc/app, which is no folder"),
                (lambda f: os.chmod(f, 0o775), "in /etc/app, which others than root can change"),
                (lambda f: os.chmod(f, 0o757), "in /etc/app, which others than root can change"),
                (lambda f: os.chmod(f, 0o1777), "in /etc/app, which others than root can change"),
                (lambda f: os.chmod(f, 0o600), "behind /etc/app/sub, which you cannot look at"),
                (lambda f: os.chmod(self.root, 0o775), "in /, which others than root can change"),
                (lambda f: shutil.rmtree(f), "")):                      # root makes what is missing
            r = self.restore()
            dest = self.root / "etc/app/sub/a.conf"
            dest.parent.mkdir(parents=True)
            (self.other / "sub").mkdir()
            change(self.root / "etc/app")
            said = r.not_for_root(dest)
            self.assertTrue(said.startswith(why) if why else said == "", (why, said))
            self.assertEqual(r.file_as_root(dest, b"new", 0o644), not why, why)
            self.assertEqual(len(self.asked), 0 if why else 1)          # root does not even start
            os.chmod(self.root, 0o755)
            if (self.root / "etc/app").is_dir() and not (self.root / "etc/app").is_symlink():
                os.chmod(self.root / "etc/app", 0o755)
            self.assertEqual(dest.is_file(), not why, why)
            self.assertEqual([p for p in self.other.rglob("*") if p.is_file()], [])

    def test_folders_that_belong_to_somebody_else(self):
        r = self.restore()
        r.env.root_uid += 1
        self.assertEqual(r.not_for_root(self.root / "etc/a.conf"), "in /, which others than root can change")
        self.assertFalse(r.file_as_root(self.root / "etc/a.conf", b"new", 0o644))
        self.assertFalse(r.folder_as_root(self.other, self.root / "opt/app"))
        self.assertEqual(self.asked, [])

    def test_places_root_has_no_business_in(self):
        r = self.restore()
        for path in ("usr/lib/a.so", "usr/share/a", "root/.bashrc", "home/x/a", "boot/a", "etc", "a", "etc/../root/a", "usr/localx/a"):
            for write_it in (lambda dest: r.file_as_root(dest, b"new", 0o644), lambda dest: r.folder_as_root(self.other, dest),
                             lambda dest: r.write_as_root(dest, ["/usr/bin/ln", "-sT", "/x", str(dest)])):
                self.assertFalse(write_it(Path(f"{self.root}/{path}")), path)
        self.assertEqual((self.asked, tree(self.root)), ([], {"etc": None}))

    def test_an_app_goes_into_a_new_folder_only(self):
        """Not into one that is there, and not through a link that has its name."""
        r = self.restore()
        write(self.other / "app/run", "new", 0o755)
        self.assertTrue(r.folder_as_root(self.other / "app", self.root / "opt/app"))
        self.assertEqual((self.root / "opt/app/run").read_text(), "new")
        self.assertEqual([a.split()[1].rsplit("/", 1)[1] for a in self.asked], ["mkdir", "mkdir", "tar"])
        (self.root / "opt/there").mkdir()
        (self.other / "empty").mkdir()
        os.symlink(self.other / "empty", self.root / "opt/link")
        for name in ("there", "link"):
            self.assertFalse(r.folder_as_root(self.other / "app", self.root / "opt" / name))
        self.assertEqual((tree(self.root / "opt/there"), tree(self.other / "empty")), ({}, {}))


class TestWhoWrites(unittest.TestCase):
    """A list of all that changes files, so that a new place does not go unseen: what is in the home
    folder of the new machine changes through the journal only, and root writes in one place only."""

    CHANGES = {"rename", "replace", "unlink", "rmdir", "mkdir", "makedirs", "symlink", "link", "hardlink_to", "symlink_to", "chmod", "fchmod",
               "write_bytes", "write_text", "rmtree", "move", "copyfile", "copytree", "copy", "copy2", "touch", "utime", "remove", "removedirs",
               "renames", "truncate", "ftruncate", "extract", "extractall", "chown", "lchown", "fchown", "mknod", "setxattr"}
    OWN = {"atomic_write", "write_new", "copy_file", "copy_tree", "copy_any", "move_any", "remove_tree"}

    @classmethod
    def setUpClass(cls):
        cls.calls = {}

        def look(node, where):
            for child in ast.iter_child_nodes(node):
                if isinstance(child, ast.Call):
                    f = child.func
                    on = ast.unparse(f.value) if isinstance(f, ast.Attribute) else ""
                    cls.calls.setdefault(where, set()).add((on, f.attr if isinstance(f, ast.Attribute) else getattr(f, "id", "")))
                look(child, f"{where}.{child.name}".strip(".") if isinstance(child, (ast.FunctionDef, ast.ClassDef)) else where)
        look(ast.parse(ENGINE.read_text()), "")

    def callers(self, names) -> set:
        """The functions of the restore and of the journal that call one of these. Text has a replace() too."""
        return {where for where, calls in self.calls.items() if where.startswith(("Restore.", "Journal."))
                and any(name in names and (name != "replace" or on == "os") for on, name in calls)}

    def test_changes_in_the_home_folder(self):
        self.assertEqual(self.callers(self.CHANGES | self.OWN), {
            # the way to a place is open while they work
            "Journal.make_folders", "Journal.keep", "Journal.undo_change", "Journal.put_aside",
            "Restore.put_file", "Restore.put_link", "Restore.put_folder", "Restore.put_new",
            # in the state folder and in a work folder only
            "Journal.write", "Restore.mark", "Restore.hand_over", "Restore.step_appearance", "Restore.system_file", "Restore.step_report", "Restore.save_record",
            "Restore.run", "Restore.rollback", "Restore.download_app"})
        for where in ("Restore.put_file", "Restore.put_link", "Restore.put_new", "Restore.put_folder"):
            self.assertTrue({"change", "place"} & {name for on, name in self.calls[where] if on == "self.journal"}, where)

    def test_what_root_does(self):
        self.assertEqual(self.callers({"sudo"}), {"Restore.write_as_root", "Restore.ensure_remote", "Restore.step_services", "Restore.start_unit"})
        self.assertEqual(self.callers({"write_as_root"}), {"Restore.file_as_root", "Restore.folder_as_root", "Restore.put_back"})
        named = {line.strip() for line in ENGINE.read_text().splitlines() if re.search(r"\bSUDO\b", line)}
        self.assertEqual(len(named), 3, named)          # its path, sudo(), and the stream folder_as_root unpacks in the folder it just made


# ---------------------------------------------------------------------------
# The file as it ships: its own script and engine, without the driver
# ---------------------------------------------------------------------------

class Terminal:
    """A command on a terminal of its own. `typed` are (what to wait for, what to type) pairs."""

    def __init__(self, argv, env, typed=(), timeout=60):
        pid, fd = pty.fork()
        if pid == 0:
            os.execvpe(argv[0], argv, env)
        typed, out, seen, end = list(typed), b"", 0, time.monotonic() + timeout
        while time.monotonic() < end:
            if select.select([fd], [], [], 0.1)[0]:
                try:
                    chunk = os.read(fd, 1 << 16)
                except OSError:
                    break
                if not chunk:
                    break
                out += chunk
            if typed and (at := out.find(typed[0][0].encode(), seen)) >= 0:
                seen = at + len(typed[0][0].encode())
                os.write(fd, typed.pop(0)[1].encode() + b"\n")
        else:
            os.kill(pid, signal.SIGKILL)
        os.close(fd)
        self.text = out.decode(errors="replace").replace("\r\n", "\n")
        self.code = os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1])
        self.untyped = typed


class TestAsShipped(Case):
    @classmethod
    def setUpClass(cls):
        cls.tmp = Path(tempfile.mkdtemp(prefix="move-test-"))
        cls.addClassCleanup(move.remove_tree, cls.tmp)
        cls.w = SmallWorld(cls.tmp)
        write(cls.w.src_home / "Work/app/a.txt", "old machine\n")
        cls.plain = cls.w.export()
        cls.locked = cls.w.export(request={"password": "correct horse"}, out="enc")

    def setUp(self):
        self.home = self.folder()
        write(self.home / ".config/hypr/bindings.lua", "-- default bindings\n")
        write(self.home / ".local/state/omarchy/done/first-run-user", "")
        self.env = {"HOME": str(self.home), "PATH": "/usr/bin:/bin", "LC_ALL": "C.UTF-8", "TERM": "dumb",
                    "OMARCHY_PATH": str(self.w.omarchy)}

    def run_file(self, file, *args, **more):
        return subprocess.run(["bash", str(file), *args], env=self.env, capture_output=True, text=True, timeout=60,
                              stdin=subprocess.DEVNULL, **more)

    def nothing_left(self):
        self.assertEqual(list((self.home / ".cache/omarchy-move").glob("work-*")), [])

    def test_help_is_only_help(self):
        r = self.run_file(self.plain, "--help")
        self.assertEqual((r.returncode, r.stderr), (0, ""))
        self.assertIn("--rollback", r.stdout)
        self.assertNotIn("set -", r.stdout)
        self.assertNotIn("#", r.stdout)
        self.assertFalse((self.home / ".cache").exists())

    def test_list_unpacks_only_the_report(self):
        r = self.run_file(self.plain, "--list")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("Move transfer file, created ", r.stdout)
        self.assertIn("app", r.stdout)
        self.nothing_left()

    def test_there_and_back(self):
        r = self.run_file(self.plain, "--dry-run")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("Dry run: nothing was changed", r.stdout)
        self.assertNotIn("Same model", r.stdout)            # neither of them says what it is
        self.assertEqual({p.name for p in self.home.iterdir()}, {".config", ".cache", ".local"})
        self.assertEqual([p.name for p in (self.home / ".local/state").iterdir()], ["omarchy"])
        r = self.run_file(self.plain, "--yes", "--only", "files,projects")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual((self.home / ".config/hypr/bindings.lua").read_text(), "-- mine\n")
        self.assertEqual((self.home / "Work/app/a.txt").read_text(), "old machine\n")
        t = Terminal(["bash", str(self.plain), "--rollback"], self.env, [("[y/N]", "y")])
        self.assertEqual((t.code, t.untyped), (0, []), t.text)
        self.assertEqual((self.home / ".config/hypr/bindings.lua").read_text(), "-- default bindings\n")
        self.assertFalse((self.home / "Work").exists())
        self.nothing_left()

    def test_password(self):
        t = Terminal(["bash", str(self.locked), "--list"], self.env, [("Password: ", "wrong"), ("Password: ", "correct horse")])
        self.assertEqual((t.code, t.untyped), (0, []), t.text)
        self.assertIn("That is not the password.", t.text)
        self.assertIn("Move transfer file, created ", t.text)
        self.assertNotIn("horse", t.text)               # typed blind
        self.nothing_left()
        t = Terminal(["bash", str(self.locked), "--yes", "--only", "projects"], self.env, [("Password: ", "correct horse")])
        self.assertEqual((t.code, (self.home / "Work/app/a.txt").read_text()), (0, "old machine\n"), t.text)
        self.nothing_left()
        t = Terminal(["bash", str(self.locked)], self.env, [("Password: ", "wrong")] * 3)
        self.assertEqual((t.code, t.untyped), (1, []), t.text)
        self.nothing_left()

    def test_password_needs_a_terminal(self):
        r = self.run_file(self.locked, "--yes", start_new_session=True)
        self.assertEqual(r.returncode, 1)
        self.assertIn("this file has a password: run it in a terminal", r.stderr)
        self.nothing_left()

    def test_questions_on_a_terminal(self):
        t = Terminal(["bash", str(self.plain), "--only", "files"], self.env, [("Start the transfer? [Y/n]", "n")])
        self.assertEqual((t.code, t.untyped), (1, []), t.text)
        self.assertEqual((self.home / ".config/hypr/bindings.lua").read_text(), "-- default bindings\n")
        t = Terminal(["bash", str(self.plain), "--only", "files"], self.env, [("Start the transfer? [Y/n]", "")])
        self.assertEqual((t.code, t.untyped), (0, []), t.text)
        self.assertEqual((self.home / ".config/hypr/bindings.lua").read_text(), "-- mine\n")

    def test_a_changed_or_cut_file_does_not_start(self):
        data = self.plain.read_bytes()
        flipped = data[:-200] + bytes([data[-200] ^ 1]) + data[-199:]
        for name, content in (("cut", data[:-50]), ("flipped", flipped), ("longer", data + b"x"), ("header", data[:1500])):
            r = self.run_file(write(self.home / f"{name}.run", content), "--yes")
            self.assertNotEqual(r.returncode, 0, name)
            self.assertIn("damaged", r.stderr, name)
        self.assertFalse((self.home / ".cache").exists())       # not even unpacked

    def test_what_a_crash_left_is_cleared(self):
        write(self.home / ".cache/omarchy-move/work-ABCDEFGH/files/home/diary.txt", "x")
        self.assertEqual(self.run_file(self.plain, "--dry-run").returncode, 0)
        self.nothing_left()

    def test_your_umask_is_back_before_the_engine_starts(self):
        head, mark, payload = self.plain.read_bytes().partition(b"\n__OMARCHY_MOVE_PAYLOAD__\n")
        engine = b'/usr/bin/python3 -I -B "$dir/engine/move.py" run --bundle "$dir" "$@"'
        self.assertEqual(head.count(engine), 1)
        file = write(self.home / "umask.run", head.replace(engine, b'umask; /usr/bin/stat -c %a "$dir"') + mark + payload)
        r = subprocess.run(["bash", "-c", f"umask 027; bash '{file}'"], env=self.env, capture_output=True, text=True, timeout=60)
        self.assertEqual(r.stdout.splitlines()[-2:], ["0027", "700"], r.stderr)

    def test_a_folder_that_is_a_trap(self):
        (self.home / "elsewhere").mkdir()
        (self.home / ".cache").mkdir()
        os.symlink(self.home / "elsewhere", self.home / ".cache/omarchy-move")
        r = self.run_file(self.plain, "--yes")
        self.assertEqual(r.returncode, 1)
        self.assertIn("is not a folder of yours", r.stderr)
        self.assertEqual(list((self.home / "elsewhere").iterdir()), [])


if __name__ == "__main__":
    unittest.main()
