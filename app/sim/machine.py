"""One student's running practice machine: its hosts, websites and open terminals."""
from __future__ import annotations

import hashlib
import hmac
import threading
import time

from .shell import Asking, Push, Shell

MAX_OUTPUT = 120_000
MAX_LINE = 2000
MAX_TERMS = 6
MAX_STACK = 8


class Secrets:
    """Per-student answers. The same student always gets the same flags, and no two students share them."""

    def __init__(self, key: bytes, student_id: int, room: str):
        self._k = hmac.new(key, f"{student_id}:{room}".encode(), hashlib.sha256).digest()

    def _h(self, name: str) -> bytes:
        return hmac.new(self._k, name.encode(), hashlib.sha256).digest()

    def flag(self, name: str) -> str:
        return f"FLAG{{{name}_{self._h(name).hex()[:8]}}}"

    def num(self, name: str, lo: int, hi: int) -> int:
        return lo + int.from_bytes(self._h("n:" + name)[:6], "big") % (hi - lo + 1)

    def pick(self, name: str, options):
        return options[self.num("p:" + name, 0, len(options) - 1)]


class Terminal:
    def __init__(self, shell, label: str):
        self.stack = [shell]
        self.label = label
        self.asking: Asking | None = None

    @property
    def top(self):
        return self.stack[-1]

    def state(self, chunks, clear=False, closed=False):
        total, safe = 0, []
        for t, d in chunks:
            if total > MAX_OUTPUT:
                safe.append(("\n[output cut short]\n", 0)); break
            if "\x1bc" in t:
                clear, t, safe = True, t.split("\x1bc")[-1], []
            if t:
                safe.append((t[:MAX_OUTPUT], min(d, 4000))); total += len(t)
        return {"chunks": safe, "prompt": self.asking.prompt if self.asking else self.top.prompt,
                "secret": bool(self.asking), "clear": clear, "closed": closed}

    def leave(self, verb: str):
        """Pop the top context. The first shell never closes, so the student cannot get locked out."""
        if len(self.stack) == 1:
            return [("logout\n(This is your first shell, so it stays open.)\n", 0)]
        gone = self.stack.pop()
        below = self.top
        if getattr(below, "kind", "") == "msf" and getattr(gone, "in_session", False):
            sid = next((k for k, s in below.sessions.items() if s["ctx"] is gone), None)
            if sid:
                if verb == "background":
                    return [(f"\x1b[34m[*]\x1b[0m Backgrounding session {sid}...\n", 0)]
                del below.sessions[sid]
                return [(f"\x1b[34m[*]\x1b[0m Session {sid} closed.\n", 0)]
        return [("exit\n", 0)] if gone.kind == "bash" else []

    def feed(self, line: str):
        line = line[:MAX_LINE].replace("\x00", "")
        if self.asking:
            ask, self.asking = self.asking, None
            if line == "\x03":
                return self.state([("\n", 0)])
            try:
                return self.state([(ask.then(line) or "", 700)])
            except Push as p:
                return self.push(p)
        if line == "\x03":
            return self.state([])
        if line == "\x1a":
            if getattr(self.top, "in_session", False):
                return self.state(self.leave("background"))
            return self.state([])
        if line == "\x04":
            return self.state(self.leave("exit"))
        try:
            return self.state(self.top.run(line))
        except Push as p:
            return self.push(p)
        except Asking as a:
            self.asking = a
            return self.state([])
        except EOFError:
            bg = self.top.kind == "meterpreter" and line.strip().split()[:1] in (["background"], ["bg"])
            return self.state(self.leave("background" if bg else "exit"))

    def push(self, p: Push):
        if len(self.stack) >= MAX_STACK:
            return self.state([("Too many shells open inside each other. Type exit first.\n", 0)])
        self.stack.append(p.ctx)
        return self.state(p.chunks)


class Machine:
    def __init__(self, secrets: Secrets, minutes: int, on_event=None):
        self.s = secrets
        self.lock = threading.RLock()
        self.started = time.time()
        self.expires = self.started + minutes * 60
        boot = secrets.num(f"ip{int(self.started) // 60}", 0, 10**9)
        self.ip = f"10.10.{boot % 250 + 2}.{boot // 250 % 250 + 2}"
        self.attack_ip = f"10.9.{secrets.num('a', 2, 250)}.{secrets.num('b', 2, 250)}"
        self.targets: dict[str, dict] = {}
        self.sites: dict[str, object] = {}
        self.hosts: dict[str, object] = {}
        self.logins: list[dict] = []
        self.cracked: dict = {}
        self.enc: dict = {}        # salt token -> (password, plaintext), for the simulated openssl
        self.signed: dict = {}
        self.terms: dict[str, Terminal] = {}
        self.jar: dict[str, str] = {}
        self.home_url = ""
        self._on_event = on_event
        self._n = 0

    def event(self, kind: str, text: str):
        if self._on_event:
            self._on_event(kind, text)

    def web(self, netloc: str):
        host, _, port = netloc.partition(":")
        return self.sites.get(host) if port in ("", "80") else None

    def open_term(self, login: int):
        if len(self.terms) >= MAX_TERMS:
            return None
        l = self.logins[login]
        self._n += 1
        tid = f"t{self._n}"
        self.terms[tid] = t = Terminal(l.get("cls", Shell)(self, self.hosts[l["host"]], l["user"]), l["label"])
        return tid, t
