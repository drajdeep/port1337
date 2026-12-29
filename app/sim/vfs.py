"""An in-memory Linux filesystem with real permission rules (mode bits and POSIX ACLs).

Nothing here touches the server's own disk.
"""
from __future__ import annotations

import time
from dataclasses import dataclass, field

MAX_FILE = 64 * 1024
MAX_NODES = 600
MAX_TOTAL = 1024 * 1024


class FSError(Exception):
    """Carries the message a real tool would print, e.g. 'Permission denied'."""


@dataclass
class Cred:
    name: str
    groups: list[str]

    @property
    def root(self) -> bool:
        return self.name == "root"


@dataclass
class Node:
    kind: str  # 'd' or 'f'
    owner: str
    group: str
    mode: int
    content: str = ""
    children: dict[str, "Node"] = field(default_factory=dict)
    acl_u: dict[str, int] = field(default_factory=dict)
    acl_g: dict[str, int] = field(default_factory=dict)
    mask: int | None = None
    default: dict | None = None  # {'u':int,'g':int,'o':int,'un':{},'gn':{},'m':int|None}
    mtime: float = field(default_factory=time.time)

    @property
    def has_acl(self) -> bool:
        return bool(self.acl_u or self.acl_g or self.mask is not None)

    @property
    def shown_mode(self) -> int:
        """With an extended ACL the group bits of ls -l show the mask."""
        if self.mask is None:
            return self.mode
        return (self.mode & 0o7707) | (self.mask << 3)

    def allows(self, cred: Cred, want: int) -> bool:
        """POSIX.1e access check. want is a mix of 4 (r), 2 (w), 1 (x)."""
        if cred.root:
            return not (want & 1 and self.kind == "f" and not self.mode & 0o111)
        mask = 7 if self.mask is None else self.mask
        if cred.name == self.owner:
            return (self.mode >> 6) & 7 & want == want
        if cred.name in self.acl_u:
            return self.acl_u[cred.name] & mask & want == want
        matched = False
        if self.group in cred.groups:
            matched = True
            if (self.mode >> 3) & 7 & mask & want == want:
                return True
        for g, perm in self.acl_g.items():
            if g in cred.groups:
                matched = True
                if perm & mask & want == want:
                    return True
        if matched:
            return False
        return self.mode & 7 & want == want

    def fix_mask(self) -> None:
        """Recalculate the mask the way setfacl does."""
        if not (self.acl_u or self.acl_g):
            return
        m = (self.mode >> 3) & 7
        for p in list(self.acl_u.values()) + list(self.acl_g.values()):
            m |= p
        self.mask = m


def rwx(bits: int) -> str:
    return "".join(c if bits & b else "-" for c, b in (("r", 4), ("w", 2), ("x", 1)))


def mode_string(n: Node) -> str:
    m = n.shown_mode
    s = list(rwx(m >> 6 & 7) + rwx(m >> 3 & 7) + rwx(m & 7))
    if m & 0o4000:
        s[2] = "s" if s[2] == "x" else "S"
    if m & 0o2000:
        s[5] = "s" if s[5] == "x" else "S"
    if m & 0o1000:
        s[8] = "t" if s[8] == "x" else "T"
    return ("d" if n.kind == "d" else "-") + "".join(s) + ("+" if n.has_acl or n.default else "")


class VFS:
    def __init__(self) -> None:
        self.root = Node("d", "root", "root", 0o755)
        self.count = 1

    # -- building (no permission checks) -------------------------------------------------
    def put(self, path: str, content: str | None = None, owner="root", group=None, mode=None) -> Node:
        group = group or owner
        parts = [p for p in path.split("/") if p]
        cur = self.root
        for p in parts[:-1]:
            if p not in cur.children:
                cur.children[p] = Node("d", "root", "root", 0o755)
                self.count += 1
            cur = cur.children[p]
        kind = "d" if content is None else "f"
        mode = mode if mode is not None else (0o755 if kind == "d" else 0o644)
        node = cur.children.get(parts[-1])
        if node is None:
            node = Node(kind, owner, group, mode, content or "")
            cur.children[parts[-1]] = node
            self.count += 1
        else:
            node.owner, node.group, node.mode = owner, group, mode
            if content is not None:
                node.content = content
        return node

    def peek(self, path: str) -> Node | None:
        cur = self.root
        for p in [p for p in path.split("/") if p]:
            if p not in cur.children:
                return None
            cur = cur.children[p]
        return cur

    # -- checked access --------------------------------------------------------------------
    @staticmethod
    def norm(path: str, cwd: str) -> str:
        if not path.startswith("/"):
            path = cwd.rstrip("/") + "/" + path
        out: list[str] = []
        for p in path.split("/"):
            if p in ("", "."):
                continue
            if p == "..":
                if out:
                    out.pop()
            else:
                out.append(p)
        return "/" + "/".join(out)

    def get(self, path: str, cwd: str, cred: Cred) -> Node:
        cur = self.root
        for p in [p for p in self.norm(path, cwd).split("/") if p]:
            if cur.kind != "d":
                raise FSError("Not a directory")
            if not cur.allows(cred, 1):
                raise FSError("Permission denied")
            if p not in cur.children:
                raise FSError("No such file or directory")
            cur = cur.children[p]
        return cur

    def parent(self, path: str, cwd: str, cred: Cred) -> tuple[Node, str]:
        full = self.norm(path, cwd)
        if full == "/":
            raise FSError("Is a directory")
        head, _, name = full.rpartition("/")
        par = self.get(head or "/", "/", cred)
        if par.kind != "d":
            raise FSError("Not a directory")
        return par, name

    def read(self, path: str, cwd: str, cred: Cred) -> str:
        n = self.get(path, cwd, cred)
        if n.kind == "d":
            raise FSError("Is a directory")
        if not n.allows(cred, 4):
            raise FSError("Permission denied")
        return n.content

    def create(self, par: Node, name: str, kind: str, cred: Cred, umask: int) -> Node:
        if not par.allows(cred, 3):
            raise FSError("Permission denied")
        if self.count >= MAX_NODES:
            raise FSError("No space left on device")
        if len(name) > 120:
            raise FSError("File name too long")
        base = 0o777 if kind == "d" else 0o666
        group = par.group if par.mode & 0o2000 else cred.groups[0]
        n = Node(kind, cred.name, group, base & ~umask)
        if par.default:
            d = par.default
            limit = base
            n.mode = ((d["u"] & (limit >> 6)) << 6) | (d["g"] << 3) | (d["o"] & limit & 7)
            n.acl_u, n.acl_g = dict(d["un"]), dict(d["gn"])
            if d["m"] is not None:
                n.mask = d["m"] & (limit >> 3) & 7
            else:
                n.mode &= base | 0o7000
            if kind == "d":
                n.default = {**d, "un": dict(d["un"]), "gn": dict(d["gn"])}
        if kind == "d" and par.mode & 0o2000:
            n.mode |= 0o2000
        par.children[name] = n
        par.mtime = time.time()
        self.count += 1
        return n

    def write(self, path: str, text: str, cwd: str, cred: Cred, umask: int, append=False) -> None:
        par, name = self.parent(path, cwd, cred)
        if not par.allows(cred, 1):
            raise FSError("Permission denied")
        n = par.children.get(name)
        if n is None:
            n = self.create(par, name, "f", cred, umask)
        if n.kind == "d":
            raise FSError("Is a directory")
        if not n.allows(cred, 2):
            raise FSError("Permission denied")
        new = (n.content + text) if append else text
        if len(new) > MAX_FILE or self.used() - len(n.content) + len(new) > MAX_TOTAL:
            raise FSError("No space left on device")
        n.content = new
        n.mtime = time.time()

    def used(self) -> int:
        total, todo = 0, [self.root]
        while todo:
            n = todo.pop()
            total += len(n.content)
            todo.extend(n.children.values())
        return total

    def size(self, n: Node) -> int:
        return 1 + sum(self.size(c) for c in n.children.values())

    def remove(self, path: str, cwd: str, cred: Cred, recursive=False) -> None:
        par, name = self.parent(path, cwd, cred)
        n = self.get(path, cwd, cred)
        if n.kind == "d" and not recursive:
            raise FSError("Is a directory")
        if not par.allows(cred, 3):
            raise FSError("Permission denied")
        if par.mode & 0o1000 and not cred.root and cred.name not in (n.owner, par.owner):
            raise FSError("Operation not permitted")
        self.count -= self.size(n)
        del par.children[name]

    def walk(self, node: Node, path: str, cred: Cred):
        yield path, node
        if node.kind == "d":
            if not node.allows(cred, 5):
                yield path, None
                return
            for name in sorted(node.children):
                yield from self.walk(node.children[name], path.rstrip("/") + "/" + name, cred)
