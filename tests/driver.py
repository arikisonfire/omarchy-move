"""Runs the engine on a fake machine.

Its root folder, its processor, its system programs, the answers to questions and
the downloads come from the tests (as JSON in MOVE_TEST). The engine has no such
switches: nothing in the environment can change where it looks or what it trusts.

Usage: driver.py <engine file> <arguments of the engine>
"""

import hashlib
import io
import json
import os
import re
import sys
import urllib.parse
from pathlib import Path

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(sys.argv[1]).resolve().parent))
import move  # noqa: E402

TEST = json.loads(os.environ["MOVE_TEST"])
SHIMS = Path(TEST["shims"])


def log(line: str) -> None:
    with open(TEST["log"], "a") as f:
        f.write(line + "\n")


def answer(_self, question: str) -> str:
    said = next((a for rx, a in TEST["answers"] if re.search(rx, question)), "no")
    log(f"question {question.strip()} -> {said}")
    return said


def release(repo: str) -> dict | None:
    known = json.loads(Path(TEST["github"]).read_text()).get(repo)
    if not known:
        return None
    assets = []
    for a in known["assets"]:
        data = Path(a["file"]).read_bytes()
        assets.append({"name": a["name"], "size": len(data), "digest": "sha256:" + hashlib.sha256(data).hexdigest(),
                       "browser_download_url": f"https://github.com/{repo}/releases/download/{known['tag_name']}/{a['name']}",
                       **{k: v for k, v in a.items() if k not in ("file", "name")}})
    return {"tag_name": known["tag_name"], "assets": assets}


def internet(url: str) -> bytes | None:
    parts = urllib.parse.urlsplit(url)
    aur = json.loads(Path(TEST["aur"]).read_text())
    if url.startswith("https://aur.archlinux.org/rpc/v5/info?"):
        names = [n for n in urllib.parse.parse_qs(parts.query).get("arg[]", []) if n in aur]
        return json.dumps({"results": [{"Name": n, "PackageBase": n, "Version": "1.0-1", "Maintainer": aur[n].get("by", "someone"),
                                        "Conflicts": aur[n].get("conflicts", []),
                                        "LastModified": 1760000000} for n in names]}).encode()
    if url.startswith("https://aur.archlinux.org/cgit/aur.git/plain/.SRCINFO?h="):
        return "".join(f"\tarch = {a}\n" for a in aur[urllib.parse.parse_qs(parts.query)["h"][0]]["arch"]).encode()
    if parts.hostname == "api.github.com":
        found = release("/".join(parts.path.split("/")[2:4]))
        return json.dumps(found).encode() if found else None
    if parts.hostname == "github.com":
        repo, name = "/".join(parts.path.split("/")[1:3]), parts.path.rsplit("/", 1)[-1]
        for a in json.loads(Path(TEST["github"]).read_text())[repo]["assets"]:
            if a["name"] == name:
                return Path(a["file"]).read_bytes()
    return None


def fetch(url, hosts, limit, *, seconds=60.0, sink=None):
    move.check_url(url, hosts)
    log(f"fetch {url}")
    data = internet(url) if not TEST.get("offline") else None
    if data is None:
        raise OSError("no connection")
    if len(data) > limit:
        raise ValueError(f"more than {limit} bytes")
    return sink.write(data) and b"" if sink else data


class Terminal(io.StringIO):
    def isatty(self):
        return True


for name in ("sudo", "pacman", "pacman-conf", "yay", "flatpak", "systemctl"):
    setattr(move, name.upper().replace("-", "_"), str(SHIMS / name))
move.fetch = fetch
move.socket.gethostname = lambda: TEST["user"] + "-laptop"
if TEST["answers"]:
    move.Restore.ask = answer
    if sys.argv[2:3] == ["run"]:
        sys.stdin = Terminal()
env = move.Env(home=Path(os.environ["HOME"]), omarchy=Path(TEST["omarchy"]), root=Path(TEST["root"]),
               root_uid=os.getuid(), user=TEST["user"], arch=TEST["arch"])
if sys.argv[2:] == ["items"]:       # the inventory with what the restore steps get to know
    found = move.Collector(env, move.load_rules(move.ENGINE_DIR, env.home), out=move.Out(porcelain=True, stream=sys.stderr),
                           selection=move.Selection.load(move.selection_path(env))).collect()
    print(json.dumps({**found.to_json(), "items": [{"data": {}, **i.record(), **i.public()} for i in found.items]}))
    sys.exit(0)
sys.exit(move.start(sys.argv[2:], env))
