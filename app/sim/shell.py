"""A simulated Linux shell. It parses command lines and runs Python functions on a VFS.

No line typed by a student ever reaches the server's real shell.
"""
from __future__ import annotations

import base64
import fnmatch
import hashlib
import re
import time
from dataclasses import dataclass, field

from .vfs import Cred, FSError, Node, VFS, mode_string, rwx

B, G, R, Y, Z = "\x1b[34m", "\x1b[32m", "\x1b[31m", "\x1b[33m", "\x1b[0m"


@dataclass
class Host:
    """One simulated computer."""
    name: str
    fs: VFS
    groups: dict[str, list[str]]  # user -> groups, primary first
    uids: dict[str, int]
    gids: dict[str, int]
    passwords: dict[str, str] = field(default_factory=dict)
    sudoers: dict[str, str] = field(default_factory=dict)  # user -> 'nopasswd' or 'passwd'
    ip: str = ""
    interfaces: list[tuple[str, str]] = field(default_factory=list)
    tools: set[str] = field(default_factory=set)
    homes: dict[str, str] = field(default_factory=dict)

    def cred(self, user: str) -> Cred:
        return Cred(user, self.groups[user])

    def home(self, user: str) -> str:
        return self.homes.get(user, "/root" if user == "root" else f"/home/{user}")


@dataclass
class Res:
    out: str = ""
    err: str = ""
    code: int = 0
    chunks: list[tuple[str, int]] | None = None  # (text, delay in ms before it appears)


class Asking(Exception):
    """Raised by a command that needs a typed password."""

    def __init__(self, prompt: str, then):
        self.prompt, self.then = prompt, then


class Push(Exception):
    """Raised by a command that opens another shell or console on top."""

    def __init__(self, ctx, chunks=None):
        self.ctx, self.chunks = ctx, chunks or []


class Usage(Exception):
    pass


OPS = ("&&", "||", "2>&1", "2>>", "2>", "&>", ">>", ">", "<", "|", ";")


def tokenize(line: str, env: dict[str, str]):
    """Split into ('op', text) and ('word', text, quoted). Expands $VARS outside single quotes."""
    toks, i, n = [], 0, len(line)
    word, has, quoted = "", False, False

    def var(j):
        m = re.match(r"\$(\w+|\?|\{\w+\})", line[j:])
        if not m:
            return "$", j + 1
        return env.get(m.group(1).strip("{}"), ""), j + m.end()

    def flush():
        nonlocal word, has, quoted
        if has:
            toks.append(("word", word, quoted))
        word, has, quoted = "", False, False

    while i < n:
        c = line[i]
        if c.isspace():
            flush(); i += 1; continue
        if c == "#" and not has:
            break
        op = next((o for o in OPS if line.startswith(o, i)), None)
        if op and not (op[0] == "2" and has):
            flush(); toks.append(("op", op, False)); i += len(op); continue
        if c == "&":
            flush(); i += 1; continue
        has = True
        if c == "'":
            j = line.find("'", i + 1)
            if j < 0:
                raise Usage("bash: unexpected EOF while looking for matching `''")
            word += line[i + 1:j]; quoted = True; i = j + 1
        elif c == '"':
            i += 1; quoted = True
            while i < n and line[i] != '"':
                if line[i] == "\\" and i + 1 < n and line[i + 1] in '"\\$`':
                    word += line[i + 1]; i += 2
                elif line[i] == "$":
                    v, i = var(i); word += v
                else:
                    word += line[i]; i += 1
            if i >= n:
                raise Usage("bash: unexpected EOF while looking for matching `\"'")
            i += 1
        elif c == "\\" and i + 1 < n:
            word += line[i + 1]; quoted = True; i += 2
        elif c == "$":
            v, i = var(i); word += v
        else:
            word += c; i += 1
        if len(word) > 8000:
            raise Usage("bash: argument too long")
    flush()
    return toks


def flags(args, allowed, takes=""):
    """Tiny getopt: returns (set of flags, {flag: value}, positional)."""
    fl, vals, pos, i = set(), {}, [], 0
    while i < len(args):
        a = args[i]
        if a == "--":
            pos += args[i + 1:]; break
        if a.startswith("-") and len(a) > 1 and not a.startswith("--"):
            j = 1
            while j < len(a):
                ch = a[j]
                if ch in takes:
                    v = a[j + 1:] or (args[i + 1] if i + 1 < len(args) else None)
                    if not a[j + 1:]:
                        i += 1
                    if v is None:
                        raise Usage(f"option requires an argument -- '{ch}'")
                    vals[ch] = v
                    break
                if ch not in allowed:
                    raise Usage(f"invalid option -- '{ch}'")
                fl.add(ch); j += 1
        else:
            pos.append(a)
        i += 1
    return fl, vals, pos


def line_matcher(pattern: str, ignore_case=False, extended=False, fixed=False):
    """grep patterns in linear time: literals, '.', [sets], '.*', ^, $ and alternation."""
    fl = re.I if ignore_case else 0
    if fixed:
        alts = [pattern]
    else:
        alts = re.split(r"\||\\\|" if extended else r"\\\|", pattern)

    def one(p):
        if fixed:
            rx = re.compile(re.escape(p), fl)
            return lambda s: bool(rx.search(s))
        start, end = p.startswith("^"), p.endswith("$") and not p.endswith("\\$")
        p = p[1:] if start else p
        p = p[:-1] if end else p
        segs = []
        for seg in p.split(".*"):
            out, i = "", 0
            while i < len(seg):
                if seg[i] == "\\" and i + 1 < len(seg):
                    out += re.escape(seg[i + 1]); i += 2; continue
                m = re.match(r"\[\^?\]?[^\]]*\]", seg[i:])
                if m:
                    out += m.group(0).replace("[[", "[\\["); i += m.end(); continue
                out += "." if seg[i] == "." else re.escape(seg[i]); i += 1
            try:
                segs.append(re.compile(out, fl))
            except re.error:
                segs.append(re.compile(re.escape(seg), fl))

        def match(s):
            pos = 0
            for k, rx in enumerate(segs):
                last = k == len(segs) - 1
                if k == 0 and start:
                    m = rx.match(s)
                else:
                    m = rx.search(s, pos)
                if last and end:
                    m = None
                    for q in range(pos if (k or not start) else 0, len(s) + 1):
                        mm = rx.match(s, q)
                        if mm and mm.end() == len(s):
                            m = mm; break
                        if k == 0 and start:
                            break
                if not m:
                    return False
                pos = m.end()
            return True
        return match

    fns = [one(a) for a in alts]
    return lambda s: any(f(s[:2000]) for f in fns)


def human(n: int) -> str:
    return str(n) if n < 1024 else f"{n / 1024:.1f}K"


PERM = re.compile(r"^[rwxX-]{0,3}$|^[0-7]$")


def parse_perm(s: str) -> int:
    if not PERM.match(s):
        raise ValueError
    if s.isdigit():
        return int(s)
    return (4 if "r" in s else 0) | (2 if "w" in s else 0) | (1 if "x" in s.lower() else 0)


class Shell:
    """One login on one host."""

    kind = "bash"

    def __init__(self, machine, host: Host, user: str):
        self.m, self.host, self.user = machine, host, user
        self.cwd = host.home(user) if host.fs.peek(host.home(user)) else "/"
        self.umask = 0o022
        self.env = {"HOME": host.home(user), "USER": user, "SHELL": "/bin/bash", "HOSTNAME": host.name,
                    "PATH": "/usr/local/bin:/usr/bin:/bin", "?": "0", "LANG": "en_IN.UTF-8"}
        self.history: list[str] = []

    @property
    def cred(self) -> Cred:
        return self.host.cred(self.user)

    @property
    def prompt(self) -> str:
        home = self.host.home(self.user)
        d = "~" + self.cwd[len(home):] if self.cwd == home or self.cwd.startswith(home + "/") else self.cwd
        return f"{G}{self.user}@{self.host.name}{Z}:{B}{d}{Z}{'#' if self.user == 'root' else '$'} "

    # -- running a line ----------------------------------------------------------------------
    def run(self, line: str) -> list[tuple[str, int]]:
        line = line.strip()
        if line:
            self.history.append(line)
        self.env["PWD"] = self.cwd
        try:
            toks = tokenize(line, self.env)
        except Usage as e:
            return [(str(e) + "\n", 0)]
        out: list[tuple[str, int]] = []
        group, join, code, steps = [], ";", 0, 0
        try:
            for t in toks + [("op", ";", False)]:
                if t[0] == "op" and t[1] in (";", "&&", "||"):
                    if group and (join == ";" or (join == "&&") == (code == 0)):
                        steps += 1
                        if steps > 20:
                            out.append(("bash: too many commands on one line\n", 0)); break
                        code = self.pipeline(group, out)
                        self.env["?"] = str(code)
                    if group or t[1] == ";":
                        join = t[1]
                    group = []
                else:
                    group.append(t)
        except Push as p:
            p.chunks = out + p.chunks
            raise
        return out

    def pipeline(self, toks, out) -> int:
        stages, cur = [], []
        for t in toks:
            if t[0] == "op" and t[1] == "|":
                stages.append(cur); cur = []
            else:
                cur.append(t)
        stages.append(cur)
        data, code = None, 0
        for k, st in enumerate(stages):
            argv, redir, i = [], [], 0
            while i < len(st):
                kind, text, quoted = st[i]
                if kind == "op":
                    if text == "2>&1":
                        redir.append((text, "")); i += 1; continue
                    if i + 1 >= len(st) or st[i + 1][0] == "op":
                        out.append(("bash: syntax error near unexpected token `newline'\n", 0)); return 2
                    redir.append((text, self.tilde(st[i + 1][1]))); i += 2; continue
                argv += [text] if quoted else self.glob(self.tilde(text))
                i += 1
            if not argv:
                if redir:
                    argv = ["true"]
                else:
                    out.append(("bash: syntax error near unexpected token `|'\n", 0)); return 2
            for op, target in redir:
                if op == "<":
                    try:
                        data = self.host.fs.read(target, self.cwd, self.cred)
                    except FSError as e:
                        out.append((f"bash: {target}: {e}\n", 0)); return 1
            res = self.call(argv, data)
            code = res.code
            text, err = res.out, res.err
            if res.chunks is not None:
                if k == len(stages) - 1 and not redir:
                    out.extend(res.chunks); text = ""
                else:
                    text = "".join(c for c, _ in res.chunks)
            for op, target in redir:
                try:
                    if op == "2>&1":
                        text += err; err = ""
                    elif op in ("2>", "2>>"):
                        self.save(target, err, op == "2>>"); err = ""
                    elif op in (">", ">>"):
                        self.save(target, text, op == ">>"); text = ""
                    elif op == "&>":
                        self.save(target, text + err, False); text = err = ""
                except FSError as e:
                    out.append((f"bash: {target}: {e}\n", 0)); return 1
            if err:
                out.append((err, 0))
            data = text
        if data:
            out.append((data, 0))
        return code

    def save(self, target, text, append):
        if target == "/dev/null":
            return
        text = re.sub(r"\x1b\[\d*m", "", text)
        self.host.fs.write(target, text, self.cwd, self.cred, self.umask, append)

    def tilde(self, w: str) -> str:
        home = self.host.home(self.user)
        return home + w[1:] if w == "~" or w.startswith("~/") else w

    def glob(self, w: str) -> list[str]:
        if not any(c in w for c in "*?["):
            return [w]
        head, _, pat = w.rpartition("/")
        try:
            d = self.host.fs.get(head or ("/" if w.startswith("/") else "."), self.cwd, self.cred)
            if d.kind != "d" or not d.allows(self.cred, 4):
                return [w]
        except FSError:
            return [w]
        hits = [n for n in sorted(d.children) if fnmatch.fnmatchcase(n, pat) and (pat[0] == "." or n[0] != ".")]
        pre = w[: len(w) - len(pat)]
        return [pre + h for h in hits] or [w]

    def call(self, argv, stdin) -> Res:
        name, args = argv[0], argv[1:]
        base = name.rsplit("/", 1)[-1] if name.startswith(("/usr/bin/", "/bin/", "/usr/local/bin/")) else name
        fn = getattr(self, "c_" + base.replace("-", "_").replace("[", "test"), None)
        if fn is None or (base in NET_TOOLS and base not in self.host.tools):
            if "/" in name:
                try:
                    n = self.host.fs.get(name, self.cwd, self.cred)
                    msg = "Is a directory" if n.kind == "d" else (
                        "Permission denied" if not n.allows(self.cred, 1) else "cannot execute in this practice machine")
                except FSError as e:
                    msg = str(e)
                return Res(err=f"bash: {name}: {msg}\n", code=126)
            if name in EDITORS:
                return Res(err=f"{name}: full-screen editors are not available in this practice terminal.\n"
                               "To write a file use:  echo 'your text' > file.txt\n", code=1)
            return Res(err=f"bash: {name}: command not found\n", code=127)
        try:
            return fn(args, stdin) or Res()
        except Usage as e:
            return Res(err=f"{base}: {e}\n", code=2)
        except FSError as e:
            return Res(err=f"{base}: {e}\n", code=1)

    def complete(self, line: str) -> list[str]:
        word = re.split(r"[\s|;&<>]", line)[-1]
        first = not re.sub(r".*[|;&]", "", line).strip() or re.sub(r".*[|;&]", "", line).strip() == word
        if first and "/" not in word:
            names = [a[2:] for a in dir(self) if a.startswith("c_")]
            return sorted(n for n in names if n.startswith(word) and (n not in NET_TOOLS or n in self.host.tools))
        head, sep, pat = word.rpartition("/")
        try:
            d = self.host.fs.get(self.tilde(head) or ("/" if sep else "."), self.cwd, self.cred)
            if d.kind != "d" or not d.allows(self.cred, 4):
                return []
        except FSError:
            return []
        return [head + sep + n + ("/" if c.kind == "d" else "") for n, c in sorted(d.children.items())
                if n.startswith(pat) and (pat.startswith(".") or not n.startswith("."))]

    # -- helpers -------------------------------------------------------------------------------
    def inputs(self, cmd, files, stdin):
        """Yield (name, text) and collect errors."""
        errs, got = "", []
        if not files:
            got.append(("", stdin or ""))
        total = 0
        for f in files:
            try:
                got.append((f, self.host.fs.read(f, self.cwd, self.cred)))
                total += len(got[-1][1])
                if total > 400_000:
                    errs += f"{cmd}: output too large\n"
                    break
            except FSError as e:
                errs += f"{cmd}: {f}: {e}\n"
        return got, errs

    # -- files ---------------------------------------------------------------------------------
    def c_true(self, a, i): return Res()
    def c_false(self, a, i): return Res(code=1)

    def c_pwd(self, a, i): return Res(self.cwd + "\n")

    def c_cd(self, a, i):
        t = a[0] if a else self.host.home(self.user)
        if t == "-":
            t = self.env.get("OLDPWD", self.cwd)
        try:
            n = self.host.fs.get(t, self.cwd, self.cred)
            if n.kind != "d":
                raise FSError("Not a directory")
            if not n.allows(self.cred, 1):
                raise FSError("Permission denied")
        except FSError as e:
            return Res(err=f"bash: cd: {t}: {e}\n", code=1)
        self.env["OLDPWD"] = self.cwd
        self.cwd = self.host.fs.norm(t, self.cwd)

    def c_ls(self, a, i):
        fl, _, pos = flags([x for x in a if not x.startswith("--color")], "laAhdR1tri")
        out, err, files, dirs = "", "", [], []
        for p in pos or ["."]:
            try:
                n = self.host.fs.get(p, self.cwd, self.cred)
                (dirs if n.kind == "d" and "d" not in fl else files).append((p, n))
            except FSError as e:
                err += f"ls: cannot access '{p}': {e}\n"

        def show(items):
            if "t" in fl:
                items = sorted(items, key=lambda x: -x[1].mtime)
            if "r" in fl:
                items = items[::-1]
            if "l" not in fl:
                names = [(B + n + Z if x.kind == "d" else n) for n, x in items]
                return "".join(n + "\n" for n in names) if "1" in fl else ("  ".join(names) + "\n" if names else "")
            rows = []
            for n, x in items:
                size = 4096 if x.kind == "d" else len(x.content.encode())
                rows.append((mode_string(x), str(1 + sum(c.kind == "d" for c in x.children.values()) + (x.kind == "d")),
                             x.owner, x.group, human(size) if "h" in fl else str(size),
                             time.strftime("%b %e %H:%M", time.localtime(x.mtime)), B + n + Z if x.kind == "d" else n))
            w = [max((len(r[k]) for r in rows), default=0) for k in range(5)]
            return "".join(f"{r[0]:<{w[0]}} {r[1]:>{w[1]}} {r[2]:<{w[2]}} {r[3]:<{w[3]}} {r[4]:>{w[4]}} {r[5]} {r[6]}\n"
                           for r in rows)

        out += show(files)
        many = len(dirs) + len(files) > 1 or "R" in fl
        queue = list(dirs)
        while queue:
            p, d = queue.pop(0)
            if not d.allows(self.cred, 4):
                err += f"ls: cannot open directory '{p}': Permission denied\n"; continue
            items = [(n, c) for n, c in sorted(d.children.items()) if n[0] != "." or fl & {"a", "A"}]
            if "a" in fl:
                items = [(".", d), ("..", self.host.fs.root)] + items
            if many:
                out += ("\n" if out else "") + f"{p}:\n"
            if "l" in fl:
                out += f"total {4 * len(items)}\n"
            out += show(items)
            if "R" in fl:
                queue = [(p.rstrip("/") + "/" + n, c) for n, c in items if c.kind == "d" and n not in (".", "..")] + queue
        return Res(out, err, 2 if err else 0)

    def c_ll(self, a, i): return self.c_ls(["-l"] + a, i)

    def c_cat(self, a, i):
        fl, _, pos = flags(a, "nA")
        got, err = self.inputs("cat", pos, i)
        text = "".join(t for _, t in got)
        if "n" in fl:
            text = "".join(f"{k:>6}\t{l}\n" for k, l in enumerate(text.splitlines(), 1))
        return Res(text if not text or text.endswith("\n") else text + "\n", err, 1 if err else 0)

    c_less = c_more = c_cat

    def c_echo(self, a, i):
        nl, esc = "\n", False
        while a and a[0] in ("-n", "-e", "-ne", "-en"):
            nl = "" if "n" in a[0] else nl
            esc = esc or "e" in a[0]
            a = a[1:]
        s = " ".join(a)
        if esc:
            s = s.replace("\\n", "\n").replace("\\t", "\t")
        return Res(s + nl)

    def c_printf(self, a, i):
        return Res((a[0] if a else "").replace("\\n", "\n").replace("%s", a[1] if len(a) > 1 else ""))

    def c_tee(self, a, i):
        fl, _, pos = flags(a, "a")
        for p in pos:
            self.host.fs.write(p, i or "", self.cwd, self.cred, self.umask, "a" in fl)
        return Res(i or "")

    def c_touch(self, a, i):
        err = ""
        for p in a:
            try:
                par, name = self.host.fs.parent(p, self.cwd, self.cred)
                if name in par.children:
                    n = par.children[name]
                    if not n.allows(self.cred, 2):
                        raise FSError("Permission denied")
                    n.mtime = time.time()
                else:
                    self.host.fs.create(par, name, "f", self.cred, self.umask)
            except FSError as e:
                err += f"touch: cannot touch '{p}': {e}\n"
        return Res(err=err if a else "touch: missing file operand\n", code=1 if err or not a else 0)

    def c_mkdir(self, a, i):
        fl, _, pos = flags(a, "pv", "m")
        err = "" if pos else "mkdir: missing operand\n"
        for p in pos:
            full = self.host.fs.norm(p, self.cwd)
            parts = full.strip("/").split("/")
            todo = ["/" + "/".join(parts[:k]) for k in range(1, len(parts) + 1)] if "p" in fl else [full]
            try:
                for t in todo:
                    par, name = self.host.fs.parent(t, "/", self.cred)
                    if name in par.children:
                        if "p" in fl:
                            continue
                        raise FSError("File exists")
                    self.host.fs.create(par, name, "d", self.cred, self.umask)
            except FSError as e:
                err += f"mkdir: cannot create directory '{p}': {e}\n"
        return Res(err=err, code=1 if err else 0)

    def c_rm(self, a, i):
        fl, _, pos = flags(a, "rRfiv")
        err = "" if pos or "f" in fl else "rm: missing operand\n"
        for p in pos:
            try:
                if self.host.fs.norm(p, self.cwd) == "/":
                    err += "rm: it is dangerous to operate recursively on '/'\n"; continue
                self.host.fs.remove(p, self.cwd, self.cred, bool(fl & {"r", "R"}))
            except FSError as e:
                if not ("f" in fl and "No such" in str(e)):
                    err += f"rm: cannot remove '{p}': {e}\n"
        if not self.host.fs.peek(self.cwd):
            self.cwd = "/"
        return Res(err=err, code=1 if err else 0)

    def c_rmdir(self, a, i):
        for p in a:
            n = self.host.fs.get(p, self.cwd, self.cred)
            if n.kind != "d" or n.children:
                return Res(err=f"rmdir: failed to remove '{p}': "
                               f"{'Directory not empty' if n.children else 'Not a directory'}\n", code=1)
            self.host.fs.remove(p, self.cwd, self.cred, True)
        if not self.host.fs.peek(self.cwd):
            self.cwd = "/"

    def dest(self, src, dst):
        try:
            d = self.host.fs.get(dst, self.cwd, self.cred)
            if d.kind == "d":
                return dst.rstrip("/") + "/" + self.host.fs.norm(src, self.cwd).rsplit("/", 1)[-1]
        except FSError as e:
            if "No such" not in str(e):
                raise
        return dst

    def c_cp(self, a, i):
        fl, _, pos = flags(a, "rRafpv")
        if len(pos) < 2:
            raise Usage("missing file operand")
        for s in pos[:-1]:
            n = self.host.fs.get(s, self.cwd, self.cred)
            if n.kind == "d":
                return Res(err=f"cp: -r not supported in this practice terminal; omitting directory '{s}'\n", code=1)
            text = self.host.fs.read(s, self.cwd, self.cred)
            self.host.fs.write(self.dest(s, pos[-1]), text, self.cwd, self.cred, self.umask)

    def c_mv(self, a, i):
        _, _, pos = flags(a, "fvn")
        if len(pos) < 2:
            raise Usage("missing file operand")
        fs = self.host.fs
        for s in pos[:-1]:
            par, name = fs.parent(s, self.cwd, self.cred)
            n = fs.get(s, self.cwd, self.cred)
            t = fs.norm(self.dest(s, pos[-1]), self.cwd)
            full = fs.norm(s, self.cwd)
            if t == full:
                return Res(err=f"mv: '{s}' and '{pos[-1]}' are the same file\n", code=1)
            if (t + "/").startswith(full + "/"):
                return Res(err=f"mv: cannot move '{s}' to a subdirectory of itself\n", code=1)
            tp, tn = fs.parent(t, "/", self.cred)
            sticky = par.mode & 0o1000 and not self.cred.root and self.user not in (n.owner, par.owner)
            if not par.allows(self.cred, 3) or not tp.allows(self.cred, 3) or sticky:
                raise FSError(f"cannot move '{s}' to '{pos[-1]}': Permission denied")
            old = tp.children.get(tn)
            if old is not None:
                if old.kind == "d":
                    raise FSError(f"cannot overwrite directory '{tn}'")
                fs.count -= 1
            del par.children[name]
            tp.children[tn] = n

    def c_head(self, a, i, tail=False):
        cmd = "tail" if tail else "head"
        if a and re.match(r"^-\d+$", a[0]):
            a = ["-n", a[0][1:]] + a[1:]
        _, v, pos = flags(a, "fq", "nc")
        try:
            n = int(v.get("n", "10").lstrip("+-"))
        except ValueError:
            raise Usage("invalid number of lines")
        got, err = self.inputs(cmd, pos, i)
        out = ""
        for name, t in got:
            ls = t.splitlines(True)
            if len(got) > 1:
                out += f"==> {name} <==\n"
            out += "".join((ls[-n:] if n else []) if tail else ls[:n])
        return Res(out, err, 1 if err else 0)

    def c_tail(self, a, i): return self.c_head(a, i, True)

    def c_grep(self, a, i, ext=False):
        fl, v, pos = flags([x for x in a if not x.startswith("--color")], "inrRvcEFlwoh", "e")
        pat = v.get("e") or (pos.pop(0) if pos else None)
        if pat is None:
            return Res(err="Usage: grep [OPTION]... PATTERNS [FILE]...\n", code=2)
        hit = line_matcher(pat, "i" in fl, ext or "E" in fl, "F" in fl)
        items, err = [], ""
        if fl & {"r", "R"}:
            for p in pos or ["."]:
                try:
                    for path, n in self.host.fs.walk(self.host.fs.get(p, self.cwd, self.cred), p, self.cred):
                        if n is None:
                            err += f"grep: {path}: Permission denied\n"
                        elif n.kind == "f":
                            if n.allows(self.cred, 4):
                                items.append((path, n.content))
                            else:
                                err += f"grep: {path}: Permission denied\n"
                except FSError as e:
                    err += f"grep: {p}: {e}\n"
        else:
            items, err = self.inputs("grep", pos, i)
        out, found = "", False
        label = (len(items) > 1 or fl & {"r", "R"}) and "h" not in fl
        for name, t in items:
            c = 0
            for k, l in enumerate(t.splitlines(), 1):
                if hit(l) != ("v" in fl):
                    c += 1; found = True
                    if not fl & {"c", "l"}:
                        out += (f"{name}:" if label else "") + (f"{k}:" if "n" in fl else "") + l + "\n"
            if "c" in fl:
                out += (f"{name}:" if label else "") + f"{c}\n"
            if "l" in fl and c:
                out += name + "\n"
        return Res(out, err, 0 if found else 1)

    def c_egrep(self, a, i): return self.c_grep(a, i, True)

    def c_wc(self, a, i):
        fl, _, pos = flags(a, "lwcm")
        got, err = self.inputs("wc", pos, i)
        out = ""
        for name, t in got:
            vals = [(k, x) for k, x in (("l", t.count("\n")), ("w", len(t.split())), ("c", len(t.encode())))
                    if not fl or k in fl]
            out += " ".join(str(x) for _, x in vals) + (f" {name}" if name else "") + "\n"
        return Res(out, err)

    def c_sort(self, a, i):
        fl, _, pos = flags(a, "runk")
        got, err = self.inputs("sort", pos, i)
        ls = "".join(t if t.endswith("\n") or not t else t + "\n" for _, t in got).splitlines()
        if "u" in fl:
            ls = list(set(ls))

        def num(s):
            m = re.match(r"\s*-?\d+", s)
            return int(m.group()) if m and len(m.group()) < 30 else 0
        ls.sort(key=num if "n" in fl else None, reverse="r" in fl)
        return Res("".join(l + "\n" for l in ls), err)

    def c_uniq(self, a, i):
        fl, _, pos = flags(a, "cd")
        got, err = self.inputs("uniq", pos, i)
        runs = []
        for l in got[0][1].splitlines() if got else []:
            if runs and runs[-1][1] == l:
                runs[-1][0] += 1
            else:
                runs.append([1, l])
        return Res("".join((f"{n:>7} " if "c" in fl else "") + l + "\n" for n, l in runs), err)

    def c_cut(self, a, i):
        _, v, pos = flags(a, "", "dfc")
        got, err = self.inputs("cut", pos, i)
        try:
            idx = [int(x) - 1 for x in v.get("f", "1").split(",")]
        except ValueError:
            raise Usage("invalid field list")
        d = v.get("d", "\t")
        out = ""
        for _, t in got:
            for l in t.splitlines():
                p = l.split(d)
                out += d.join(p[k] for k in idx if 0 <= k < len(p)) + "\n"
        return Res(out, err)

    def c_base64(self, a, i):
        fl, _, pos = flags(a, "dw0")
        got, err = self.inputs("base64", pos, i)
        t = got[0][1] if got else ""
        if "d" in fl:
            try:
                return Res(base64.b64decode(t).decode("utf-8", "replace"), err)
            except ValueError:
                return Res(err="base64: invalid input\n", code=1)
        return Res(base64.b64encode(t.encode()).decode() + "\n", err)

    def digest(self, name, algo, a, i):
        got, err = self.inputs(name, a, i)
        return Res("".join(f"{hashlib.new(algo, t.encode(), usedforsecurity=False).hexdigest()}  {n or '-'}\n"
                           for n, t in got), err, 1 if err else 0)

    def c_md5sum(self, a, i): return self.digest("md5sum", "md5", a, i)
    def c_sha1sum(self, a, i): return self.digest("sha1sum", "sha1", a, i)
    def c_sha256sum(self, a, i): return self.digest("sha256sum", "sha256", a, i)

    def c_find(self, a, i):
        paths = []
        while a and not a[0].startswith("-"):
            paths.append(a[0]); a = a[1:]
        # -exec CMD ... ; (or +) runs CMD for each match. Here it is used to spawn a shell for privilege escalation.
        exec_cmd = None
        if "-exec" in a:
            j = a.index("-exec")
            end = next((e for e in range(j + 1, len(a)) if a[e] in (";", "+")), len(a))
            exec_cmd = a[j + 1:end]
            a = a[:j] + a[end + 1:]
        tests, k = [], 0
        while k < len(a):
            o, v = a[k], a[k + 1] if k + 1 < len(a) else ""
            if o in ("-name", "-iname"):
                tests.append(lambda p, n, v=v, o=o: fnmatch.fnmatchcase(
                    p.rsplit("/", 1)[-1].lower() if o == "-iname" else p.rsplit("/", 1)[-1],
                    v.lower() if o == "-iname" else v))
            elif o == "-type":
                tests.append(lambda p, n, v=v: n.kind == v)
            elif o == "-user":
                tests.append(lambda p, n, v=v: n.owner == v)
            elif o == "-group":
                tests.append(lambda p, n, v=v: n.group == v)
            elif o == "-perm":
                try:
                    bits = int(v.lstrip("-/"), 8)
                except ValueError:
                    raise Usage(f"invalid mode '{v}'")
                tests.append(lambda p, n, v=v, b=bits: n.shown_mode & b == b if v[0] == "-" else
                             (bool(n.shown_mode & b) if v[0] == "/" else n.shown_mode == b))
            elif o in ("-print", "-readable", "-writable", "-executable"):
                if o == "-readable":
                    tests.append(lambda p, n: n.allows(self.cred, 4))
                elif o == "-writable":
                    tests.append(lambda p, n: n.allows(self.cred, 2))
                elif o == "-executable":
                    tests.append(lambda p, n: n.allows(self.cred, 1))
                k -= 1
            else:
                raise Usage(f"unknown predicate `{o}'")
            k += 2
        if exec_cmd:
            prog = exec_cmd[0].rsplit("/", 1)[-1]
            if prog in ("sh", "bash", "dash", "zsh"):
                # GTFOBins: if find runs as root (via sudo or a SUID bit), the shell it spawns is root too.
                binf = self.host.fs.peek("/usr/bin/find")
                asroot = self.user == "root" or (binf and binf.mode & 0o4000 and binf.owner == "root")
                raise Push(Shell(self.m, self.host, "root" if asroot else self.user))
            return Res(err="find: this practice terminal only runs -exec with a shell, e.g. -exec /bin/sh \\;\n", code=1)
        out = err = ""
        for p in paths or ["."]:
            try:
                for path, n in self.host.fs.walk(self.host.fs.get(p, self.cwd, self.cred), p, self.cred):
                    if n is None:
                        err += f"find: '{path}': Permission denied\n"
                    elif all(t(path, n) for t in tests):
                        out += path + "\n"
            except FSError as e:
                err += f"find: '{p}': {e}\n"
        return Res(out, err, 1 if err else 0)

    def c_file(self, a, i):
        out = ""
        for p in a:
            try:
                n = self.host.fs.get(p, self.cwd, self.cred)
                out += f"{p}: {'directory' if n.kind == 'd' else 'ASCII text' if n.content else 'empty'}\n"
            except FSError as e:
                out += f"{p}: cannot open ({e})\n"
        return Res(out)

    def c_stat(self, a, i):
        fmt = None
        if a and a[0] in ("-c", "--format") and len(a) > 1:
            fmt, a = a[1], a[2:]
        out = ""
        for p in a:
            n = self.host.fs.get(p, self.cwd, self.cred)
            size = 4096 if n.kind == "d" else len(n.content.encode())
            octal, text = f"{n.shown_mode:o}", mode_string(n).rstrip("+")
            if fmt:
                for k, v in (("%a", octal), ("%A", text), ("%U", n.owner), ("%G", n.group), ("%n", p), ("%s", str(size))):
                    fmt = fmt.replace(k, v)
                out += fmt + "\n"; continue
            out += (f"  File: {p}\n  Size: {size}\t{'directory' if n.kind == 'd' else 'regular file'}\n"
                    f"Access: ({n.shown_mode:04o}/{text})  Uid: ({self.host.uids.get(n.owner, 0):>5}/{n.owner:>8})   "
                    f"Gid: ({self.host.gids.get(n.group, 0):>5}/{n.group:>8})\n"
                    f"Modify: {time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(n.mtime))}\n")
        return Res(out) if a else Res(err="stat: missing operand\n", code=1)

    # -- permissions -----------------------------------------------------------------------------
    def targets(self, pos, recursive):
        for p in pos:
            n = self.host.fs.get(p, self.cwd, self.cred)
            if recursive:
                yield from ((q, x) for q, x in self.host.fs.walk(n, p, self.cred) if x)
            else:
                yield p, n

    def must_own(self, what, p, n: Node):
        if not (self.cred.root or self.user == n.owner):
            raise FSError(f"{what} '{p}': Operation not permitted")

    def c_chmod(self, a, i):
        rec = "-R" in a
        a = [x for x in a if x not in ("-R", "-v")]
        if len(a) < 2:
            raise Usage("missing operand")
        spec = a[0]
        for p, n in self.targets(a[1:], rec):
            self.must_own("changing permissions of", p, n)
            mode = n.shown_mode
            if re.match(r"^[0-7]{1,4}$", spec):
                mode = int(spec, 8)
            else:
                for part in spec.split(","):
                    m = re.match(r"^([ugoa]*)([+=-])([rwxXst]*)$", part)
                    if not m:
                        raise Usage(f"invalid mode: '{spec}'")
                    who, op, perms = m.group(1) or "a", m.group(2), m.group(3)
                    bits = parse_perm("".join(c for c in perms if c in "rwx" or c == "X" and (n.kind == "d" or mode & 0o111)))
                    for w, sh in (("u", 6), ("g", 3), ("o", 0)):
                        if w in who or "a" in who:
                            b = bits << sh
                            mode = mode | b if op == "+" else mode & ~b if op == "-" else (mode & ~(7 << sh)) | b
                    if "s" in perms:
                        for w, b in (("u", 0o4000), ("g", 0o2000)):
                            if w in who or "a" in who:
                                mode = mode & ~b if op == "-" else mode | b
                    if "t" in perms:
                        mode = mode & ~0o1000 if op == "-" else mode | 0o1000
            if n.mask is not None:
                n.mask = mode >> 3 & 7
                n.mode = (mode & 0o7707) | (n.mode & 0o070)
            else:
                n.mode = mode

    def c_chown(self, a, i):
        rec = "-R" in a
        a = [x for x in a if x != "-R"]
        if len(a) < 2:
            raise Usage("missing operand")
        user, _, group = a[0].partition(":")
        if user and user not in self.host.uids:
            raise Usage(f"invalid user: '{a[0]}'")
        if group and group not in self.host.gids:
            raise Usage(f"invalid group: '{a[0]}'")
        for p, n in self.targets(a[1:], rec):
            if not self.cred.root and (user and user != n.owner or self.user != n.owner or group and group not in self.cred.groups):
                raise FSError(f"changing ownership of '{p}': Operation not permitted")
            n.owner, n.group = user or n.owner, group or n.group

    def c_chgrp(self, a, i):
        rec = [x for x in a if x == "-R"]
        a = [x for x in a if x != "-R"]
        if len(a) < 2:
            raise Usage("missing operand")
        return self.c_chown(rec + [":" + a[0]] + a[1:], i)

    def c_umask(self, a, i):
        if not a:
            return Res(f"{self.umask:04o}\n")
        if not re.match(r"^[0-7]{1,4}$", a[0]):
            raise Usage(f"{a[0]}: octal number out of range")
        self.umask = int(a[0], 8) & 0o777

    def c_getfacl(self, a, i):
        out = err = ""
        for p in [x for x in a if not x.startswith("-")]:
            try:
                n = self.host.fs.get(p, self.cwd, self.cred)
            except FSError as e:
                err += f"getfacl: {p}: {e}\n"; continue
            full = self.host.fs.norm(p, self.cwd)
            if p.startswith("/"):
                err += "getfacl: Removing leading '/' from absolute path names\n"
            out += f"# file: {full.strip('/') if p.startswith('/') else p}\n# owner: {n.owner}\n# group: {n.group}\n"
            mask = n.mask if n.mask is not None else 7

            def row(tag, bits, masked=True):
                eff = bits & mask
                return f"{tag}:{rwx(bits)}" + (f"\t\t\t#effective:{rwx(eff)}" if masked and eff != bits else "") + "\n"
            out += row("user:", n.mode >> 6 & 7, False)
            out += "".join(row(f"user:{u}", b) for u, b in sorted(n.acl_u.items()))
            out += row("group:", n.mode >> 3 & 7)
            out += "".join(row(f"group:{g}", b) for g, b in sorted(n.acl_g.items()))
            if n.mask is not None:
                out += f"mask::{rwx(n.mask)}\n"
            out += f"other::{rwx(n.mode & 7)}\n"
            if n.default:
                d = n.default
                out += f"default:user::{rwx(d['u'])}\n" + "".join(f"default:user:{u}:{rwx(b)}\n" for u, b in d["un"].items())
                out += f"default:group::{rwx(d['g'])}\n" + "".join(f"default:group:{g}:{rwx(b)}\n" for g, b in d["gn"].items())
                if d["m"] is not None:
                    out += f"default:mask::{rwx(d['m'])}\n"
                out += f"default:other::{rwx(d['o'])}\n"
            out += "\n"
        return Res(out, err)

    def c_setfacl(self, a, i):
        rec = deflt = False
        ops, pos, k = [], [], 0
        while k < len(a):
            x = a[k]
            if x in ("--modify", "--remove"):
                x = "-" + x[2]
                x = "-m" if x == "-m" else "-x"
            if x.startswith("-") and not x.startswith("--") and len(x) > 1:
                for ch in x[1:]:
                    if ch == "R": rec = True
                    elif ch == "d": deflt = True
                    elif ch in "bk": ops.append((ch, ""))
                    elif ch in "mx":
                        k += 1
                        if k >= len(a):
                            raise Usage(f"option requires an argument -- '{ch}'")
                        ops.append((ch, a[k]))
                    else:
                        raise Usage(f"invalid option -- '{ch}'")
            else:
                pos.append(x)
            k += 1
        if not ops or not pos:
            return Res(err="Usage: setfacl [-bkR] [-d] {-m|-x} acl_spec file ...\nExample: setfacl -m u:carol:r plan.txt\n", code=2)
        for p, n in self.targets(pos, rec):
            if not (self.cred.root or self.user == n.owner):
                return Res(err=f"setfacl: {p}: Operation not permitted\n", code=1)
            for op, spec in ops:
                if op == "b":
                    if n.mask is not None:
                        n.mode = (n.mode & 0o7707) | ((n.mode >> 3 & 7 & n.mask) << 3)
                    n.acl_u, n.acl_g, n.mask, n.default = {}, {}, None, None
                elif op == "k":
                    n.default = None
                else:
                    for entry in spec.split(","):
                        self.acl_entry(n, p, entry, op, deflt)
        return Res()

    def acl_entry(self, n: Node, path, entry, op, deflt):
        parts = entry.strip().split(":")
        if parts[0] in ("d", "default"):
            deflt, parts = True, parts[1:]
        if op == "x" and len(parts) == 2:
            parts.append("")
        if len(parts) == 2 and parts[0] in ("o", "other", "m", "mask"):
            parts = [parts[0], "", parts[1]]
        bad = Usage(f"Option -{op}: Invalid argument near character 1")
        if len(parts) != 3 or not parts[0]:
            raise bad
        tag, who = parts[0][0], parts[1]
        if parts[0] not in ("u", "user", "g", "group", "o", "other", "m", "mask"):
            raise bad
        try:
            bits = parse_perm(parts[2])
        except ValueError:
            raise bad
        if who and who not in (self.host.uids if tag == "u" else self.host.gids):
            raise bad
        if deflt:
            if n.kind != "d":
                raise FSError(f"{path}: Only directories can have default ACLs")
            if n.default is None:
                n.default = {"u": n.mode >> 6 & 7, "g": n.mode >> 3 & 7, "o": n.mode & 7, "un": {}, "gn": {}, "m": None}
            d = n.default
            box = d["un"] if tag == "u" else d["gn"]
            if op == "x":
                box.pop(who, None)
            elif who:
                box[who] = bits
            elif tag == "m":
                d["m"] = bits; return
            else:
                d[tag] = bits
            if d["un"] or d["gn"]:
                d["m"] = d["g"]
                for v in list(d["un"].values()) + list(d["gn"].values()):
                    d["m"] |= v
            else:
                d["m"] = None
            return
        if op == "x":
            (n.acl_u if tag == "u" else n.acl_g).pop(who, None)
            if not (n.acl_u or n.acl_g):
                n.mask = None
        elif who:
            (n.acl_u if tag == "u" else n.acl_g)[who] = bits
        elif tag == "m":
            n.mask = bits; return
        else:
            sh = {"u": 6, "g": 3, "o": 0}[tag]
            n.mode = (n.mode & ~(7 << sh)) | (bits << sh)
        n.fix_mask()

    # -- identity --------------------------------------------------------------------------------
    def c_whoami(self, a, i): return Res(self.user + "\n")

    def c_id(self, a, i):
        u = a[0] if a else self.user
        if u not in self.host.groups:
            return Res(err=f"id: '{u}': no such user\n", code=1)
        gs = self.host.groups[u]
        g = self.host.gids
        return Res(f"uid={self.host.uids[u]}({u}) gid={g[gs[0]]}({gs[0]}) groups=" + ",".join(f"{g[x]}({x})" for x in gs) + "\n")

    def c_groups(self, a, i):
        u = a[0] if a else self.user
        if u not in self.host.groups:
            return Res(err=f"groups: '{u}': no such user\n", code=1)
        return Res((f"{u} : " if a else "") + " ".join(self.host.groups[u]) + "\n")

    def c_su(self, a, i):
        pos = [x for x in a if x not in ("-", "-l")]
        u = pos[0] if pos else "root"
        if u not in self.host.uids:
            return Res(err=f"su: user {u} does not exist or the user entry does not contain all the required fields\n", code=1)
        if self.user == "root":
            raise Push(Shell(self.m, self.host, u))

        def then(pw):
            if self.host.passwords.get(u) and pw == self.host.passwords[u]:
                raise Push(Shell(self.m, self.host, u))
            return "su: Authentication failure\n"
        raise Asking("Password: ", then)

    def c_sudo(self, a, i):
        rule = self.host.sudoers.get(self.user)
        only = None
        if rule and rule.startswith("file:"):
            # the rule lives in a file on the machine, so deleting or editing that file really removes it
            n = self.host.fs.peek(rule[5:])
            lines = [l.strip() for l in (n.content if n else "").splitlines()]
            only = [c.strip() for l in lines if l.split()[:1] == [self.user] and "NOPASSWD:" in l
                    for c in l.split("NOPASSWD:", 1)[1].split(",") if c.strip()]
            rule = bool(only)
        if self.user != "root" and not rule:
            return Res(err=f"{self.user} is not in the sudoers file.\n", code=1)
        if not a:
            raise Usage("usage: sudo command")
        if a[0] == "-l":
            return Res(f"User {self.user} may run the following commands on {self.host.name}:\n" + (
                "".join(f"    (root) NOPASSWD: {c}\n" for c in only) if only is not None else "    (ALL) NOPASSWD: ALL\n"))
        if only is not None and self.user != "root" and a[0].rsplit("/", 1)[-1] not in [c.rsplit("/", 1)[-1] for c in only]:
            return Res(err=f"Sorry, user {self.user} is not allowed to execute '{' '.join(a)}' as root on {self.host.name}.\n", code=1)
        if a[0] in ("su", "-i", "-s", "bash"):
            raise Push(Shell(self.m, self.host, "root"))
        sub = Shell(self.m, self.host, "root")
        sub.cwd = self.cwd
        return sub.call(a, i)

    def c_exit(self, a, i): raise EOFError
    c_logout = c_exit

    # -- information -------------------------------------------------------------------------------
    def c_hostname(self, a, i): return Res((self.host.ip if a and a[0] == "-I" else self.host.name) + "\n")
    def c_uname(self, a, i): return Res(f"Linux {self.host.name} 6.8.0-31-generic x86_64 GNU/Linux\n" if a else "Linux\n")
    def c_date(self, a, i): return Res(time.strftime("%a %b %e %H:%M:%S %Z %Y\n"))
    def c_env(self, a, i): return Res("".join(f"{k}={v}\n" for k, v in self.env.items() if k != "?"))

    def c_export(self, a, i):
        for x in a:
            k, _, v = x.partition("=")
            if re.match(r"^[A-Za-z_]\w{0,40}$", k) and len(self.env) < 60:
                self.env[k] = v

    def c_history(self, a, i): return Res("".join(f"{k:>5}  {l}\n" for k, l in enumerate(self.history[-200:], 1)))

    def c_which(self, a, i):
        ok = [x for x in a if hasattr(self, "c_" + x) and (x not in NET_TOOLS or x in self.host.tools)]
        return Res("".join(f"/usr/bin/{x}\n" for x in ok), code=0 if len(ok) == len(a) else 1)

    def c_clear(self, a, i): return Res("\x1bc")

    def c_help(self, a, i):
        names = sorted(n[2:] for n in dir(self) if n.startswith("c_") and n[2:] not in ("true", "false", "ll", "help"))
        names = [n for n in names if n not in NET_TOOLS or n in self.host.tools]
        rows = ["  ".join(f"{n:<11}" for n in names[k:k + 6]).rstrip() for k in range(0, len(names), 6)]
        return Res("Commands you can use on this practice machine:\n\n" + "\n".join(rows) +
                   "\n\nPipes ( | ), redirects ( > >> < ), ; && || and wildcards work too.\n")

    def c_man(self, a, i):
        t = MAN.get(a[0] if a else "")
        return Res(t + "\n") if t else Res(err=f"No manual entry for {a[0] if a else '(nothing)'}\n", code=16)

    # -- network tools live in nettools.py ----------------------------------------------------------
    def c_ifconfig(self, a, i):
        out = ""
        for name, ip in self.host.interfaces + [("lo", "127.0.0.1")]:
            if a and a[0] != name:
                continue
            out += f"{name}: flags=4163<UP,RUNNING>  mtu 1500\n        inet {ip}  netmask {'255.0.0.0' if name == 'lo' else '255.255.0.0'}\n\n"
        return Res(out)

    def c_ip(self, a, i):
        if not a or not a[0].startswith("a"):
            return Res(err="Usage: ip a\n", code=1)
        out = ""
        for k, (name, ip) in enumerate([("lo", "127.0.0.1")] + self.host.interfaces, 1):
            out += f"{k}: {name}: <UP,LOWER_UP> mtu 1500 state UP\n    inet {ip}/{8 if name == 'lo' else 16} scope global {name}\n"
        return Res(out)


EDITORS = {"nano", "vi", "vim", "gedit", "emacs"}
NET_TOOLS = {"nmap", "msfconsole", "john", "hashcat", "curl", "ping"}

MAN = {
    "chmod": "chmod - change who can read, write or execute a file\n\n  chmod 640 file       owner rw, group r, others nothing\n"
             "  chmod u+x file       add execute for the owner\n  chmod o-r file       remove read from others\n  chmod -R g+w dir     change a whole folder",
    "setfacl": "setfacl - set file access control lists\n\n  setfacl -m u:carol:r file     give user carol read\n  setfacl -m g:audit:rx dir     give group audit read and enter\n"
               "  setfacl -m u:bob:--- file     block user bob\n  setfacl -x u:carol file       remove carol's entry\n"
               "  setfacl -d -m g:team:rw dir   default entry, inherited by new files\n  setfacl -b file               remove the whole ACL",
    "getfacl": "getfacl - show the full access control list of a file\n\n  getfacl file",
    "nmap": "nmap - network scanner\n\n  nmap IP              scan the 1000 most common ports\n  nmap -Pn IP          skip the ping check\n"
            "  nmap -sV IP          find service versions\n  nmap -p 1-1000 IP    choose ports\n  nmap --script vuln IP  run vulnerability checks",
    "john": "john - password cracker\n\n  john --format=NT --wordlist=WORDLIST hashfile\n  john --format=raw-md5 --wordlist=WORDLIST hashfile\n  john --show --format=NT hashfile",
    "ls": "ls - list files\n\n  -l  long format with permissions\n  -a  include hidden files\n  -d  show the folder itself",
    "curl": "curl - fetch a web address\n\n  curl http://IP/page\n  curl -i URL          show response headers\n  curl -d 'a=1&b=2' URL  send a POST\n  curl -b 'name=value' URL  send a cookie",
}
