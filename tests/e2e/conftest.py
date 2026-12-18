"""Fixtures to run fish.py inside a real headless WeeChat.

Each test gets a fresh WeeChat home directory, a fake IRC server
(fake_ircd.py) and a `Wee` object to drive WeeChat through its fifo pipe.
"""

import glob
import json
import os
import shutil
import socket
import subprocess
import sys
import time

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
FISH = os.path.join(REPO, "fish.py")
WEECHAT = shutil.which("weechat-headless")

if WEECHAT is None and os.environ.get("FISH_REQUIRE_E2E") == "1":
    # CI: fail instead of skipping every end-to-end test
    raise pytest.UsageError("FISH_REQUIRE_E2E=1 but weechat-headless is not installed")

pytestmark = pytest.mark.skipif(WEECHAT is None, reason="weechat-headless not installed")


def wait_until(predicate, timeout=10.0, what="condition"):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        result = predicate()
        if result:
            return result
        time.sleep(0.05)
    raise AssertionError("timed out waiting for %s" % what)


def load_fish():
    """Import fish.py as a module (without WeeChat) for its crypto functions."""
    import importlib.util
    spec = importlib.util.spec_from_file_location("fish_under_test", FISH)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class Ircd:
    def __init__(self, tmp, caps="", casemapping="rfc1459"):
        self.dir = tmp
        self.log = os.path.join(tmp, "ircd.log")
        self.control = os.path.join(tmp, "ircd.sock")
        port_file = os.path.join(tmp, "ircd.port")
        open(self.log, "w").close()
        self.proc = subprocess.Popen(
            [sys.executable, "-I", os.path.join(HERE, "fake_ircd.py"),
             "--port-file", port_file, "--log", self.log,
             "--control", self.control, "--caps", caps,
             "--casemapping", casemapping])
        wait_until(lambda: os.path.exists(port_file), what="ircd start")
        with open(port_file) as f:
            self.port = int(f.read())

    def wait_received(self, predicate, timeout=10.0, what="line received by ircd"):
        return wait_until(lambda: [l for l in self.received() if predicate(l)],
                          timeout=timeout, what=what)

    def received(self):
        """Lines the server received from WeeChat."""
        with open(self.log, encoding="utf-8", errors="surrogateescape") as f:
            return f.read().splitlines()

    def inject(self, line):
        """Send a raw line to WeeChat ({nick} = client's nick)."""
        with socket.socket(socket.AF_UNIX) as s:
            s.connect(self.control)
            s.sendall((line + "\n").encode("utf-8"))

    def stop(self):
        self.proc.terminate()
        self.proc.wait(5)


class Wee:
    def __init__(self, tmp, ircd, home, setup=(), load_fish=True, env=None, files=None,
                 nick="me"):
        self.home = home
        os.makedirs(self.home, exist_ok=True)
        for relpath, content in (files or {}).items():
            with open(os.path.join(self.home, relpath), "w", encoding="utf-8") as f:
                f.write(content)
        self.dump = os.path.join(tmp, "lines.jsonl")
        open(self.dump, "w").close()
        self.ircd = ircd
        commands = [
            "/set logger.file.flush_delay 0",
            "/set irc.server_default.autojoin_dynamic off",
            "/set irc.server_default.anti_flood 0",
            "/python load %s" % os.path.join(HERE, "linedump.py"),
        ]
        if load_fish:
            commands.append("/python load %s" % FISH)
        commands += list(setup)
        commands += [
            "/mute /server del test",  # left by a previous run on this home
            "/server add test 127.0.0.1/%d -notls" % ircd.port,
            "/set irc.server.test.nicks %s" % nick,
        ]
        full_env = dict(os.environ, FISH_TEST_LINEDUMP=self.dump)
        full_env.pop("WEECHAT_HOME", None)
        full_env.update(env or {})
        self.proc = subprocess.Popen(
            [WEECHAT, "--dir", self.home, "--run-command", ";".join(commands)],
            env=full_env, stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        fifo = os.path.join(self.home, "weechat_fifo_%d" % self.proc.pid)
        self.fifo = wait_until(lambda: os.path.exists(fifo) and fifo, what="weechat fifo")

    def send(self, text, buffer=None):
        """Send text or a command, like typing it in `buffer` (fifo syntax).

        A backslash-escaped form is used so "\\n" sends multi-line input.
        """
        line = "%s \\%s\n" % (buffer, text) if buffer else "\\%s\n" % text
        with open(self.fifo, "w", encoding="utf-8") as f:
            f.write(line)

    def connect(self, channels=()):
        self.send("/connect test")
        wait_until(lambda: any("irc_001" in l["tags"] for l in self.lines()),
                   what="registration")
        for chan in channels:
            self.send("/join %s" % chan, "irc.server.test")
            wait_until(lambda chan=chan: any(l["buffer"] == "irc.test.%s" % chan
                                             for l in self.lines()), what="join " + chan)

    def lines(self, buffer=None):
        with open(self.dump, encoding="utf-8") as f:
            entries = [json.loads(l) for l in f if l.strip()]
        if buffer:
            entries = [e for e in entries if e["buffer"] == buffer]
        return entries

    def wait_line(self, predicate, buffer=None, timeout=10.0, what="line"):
        return wait_until(
            lambda: next((l for l in self.lines(buffer) if predicate(l)), None),
            timeout=timeout, what=what)

    def logs(self):
        """Concatenated content of all logger files."""
        out = []
        for path in glob.glob(os.path.join(self.home, "logs", "*")):
            with open(path, encoding="utf-8", errors="replace") as f:
                out.append(f.read())
        return "\n".join(out)

    def stop(self):
        if self.proc.poll() is None:
            try:
                self.send("/quit")
                self.proc.wait(5)
            except Exception:
                self.proc.kill()
                self.proc.wait(5)


@pytest.fixture
def make_env(tmp_path):
    """Factory: make_env(caps=..., casemapping=..., setup=[...]) -> (wee, ircd).

    Each call gets its own ircd and work dir; pass home= to start a WeeChat
    again on the home of a previous one (stop that one first), and
    files={"fish.conf": ...} to create files in the home before start.
    """
    started = []

    def factory(caps="", casemapping="rfc1459", setup=(), load_fish=True, env=None,
                home=None, files=None, nick="me"):
        workdir = os.path.join(str(tmp_path), "env%d" % len(started))
        os.makedirs(workdir)
        ircd = Ircd(workdir, caps=caps, casemapping=casemapping)
        wee = Wee(workdir, ircd, home or os.path.join(workdir, "weechat"),
                  setup=setup, load_fish=load_fish, env=env, files=files, nick=nick)
        started.append((wee, ircd))
        return wee, ircd

    yield factory
    for wee, ircd in started:
        wee.stop()
        ircd.stop()
