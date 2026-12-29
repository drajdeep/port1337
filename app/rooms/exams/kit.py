"""Small helpers shared by the test rooms. Test rooms give no commands, no hints and no detailed feedback."""
from ...sim.shell import Host
from ...sim.vfs import VFS
from ..base import Q, Room, Task  # noqa: F401  (re-exported)
from ..common import add_attackbox  # noqa: F401

NO = "Not correct yet. Check your work and try again."


def verdict(fn):
    """Turn a yes/no test of the machine into a check that does not explain what is wrong."""
    return lambda m, *a: (True, "Correct.") if fn(m, *a) else (False, NO)


def flag(name):
    return lambda s: s.flag(name)


def exam(**k):
    return Room(level="100 points", exam=True, **k)


def linux(name, ip, people, passwords=None, groups=None, sudoers=None, homes=None):
    """A simulated Linux computer. people: {user: uid}; groups: {group: (gid, [members])}."""
    fs, groups = VFS(), groups or {}
    uids = {"root": 0, **people}
    member = {u: [u] + [g for g, (_, who) in groups.items() if u in who] for u in uids}
    fs.put("/tmp", mode=0o1777)
    fs.put("/root", mode=0o700)
    fs.put("/etc/hostname", name + "\n")
    homes = homes or {}
    fs.put("/etc/passwd", "root:x:0:0:root:/root:/bin/bash\n" + "".join(f"{u}:x:{i}:{i}::{homes.get(u, '/home/' + u)}:/bin/bash\n" for u, i in people.items()))
    fs.put("/etc/group", "".join(f"{u}:x:{i}:\n" for u, i in uids.items()) + "".join(f"{g}:x:{i}:{','.join(w)}\n" for g, (i, w) in groups.items()))
    for u in people:
        if u not in homes:
            fs.put(f"/home/{u}", owner=u)
    return Host(name, fs, member, uids, {**uids, **{g: i for g, (i, _) in groups.items()}}, passwords or {}, sudoers or {}, ip=ip,
                interfaces=[("eth0", ip)], homes=homes)
