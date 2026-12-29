"""A simulated Windows 7 computer and its command prompt."""
from __future__ import annotations

import fnmatch

from .hashes import EMPTY_LM, ntlm


class WinHost:
    def __init__(self, name, ip, users, files):
        """users: {name: (rid, password, is_admin)}; files: {path: text}."""
        self.name, self.ip, self.users = name, ip, users
        self.tree: dict[str, dict] = {}
        for p, text in files.items():
            self.put(p, text)
        self.procs = [
            (4, 0, "System", "x64", "NT AUTHORITY\\SYSTEM"), (268, 4, "smss.exe", "x64", "NT AUTHORITY\\SYSTEM"),
            (356, 348, "csrss.exe", "x64", "NT AUTHORITY\\SYSTEM"), (404, 348, "wininit.exe", "x64", "NT AUTHORITY\\SYSTEM"),
            (452, 396, "winlogon.exe", "x64", "NT AUTHORITY\\SYSTEM"), (500, 404, "services.exe", "x64", "NT AUTHORITY\\SYSTEM"),
            (508, 404, "lsass.exe", "x64", "NT AUTHORITY\\SYSTEM"), (628, 500, "svchost.exe", "x64", "NT AUTHORITY\\SYSTEM"),
            (704, 500, "svchost.exe", "x64", "NT AUTHORITY\\NETWORK SERVICE"), (1296, 500, "spoolsv.exe", "x64", "NT AUTHORITY\\SYSTEM"),
            (1820, 1788, "explorer.exe", "x64", f"{name}\\meera"), (2204, 1820, "notepad.exe", "x64", f"{name}\\meera"),
        ]

    def put(self, path, text):
        parts = path.split("\\")[1:]
        cur = self.tree
        for p in parts[:-1]:
            cur = cur.setdefault(p, {})
        cur[parts[-1]] = text

    @staticmethod
    def norm(path, cwd):
        path = path.strip('"').replace("/", "\\")
        while "\\\\" in path:
            path = path.replace("\\\\", "\\")
        if path[1:2] == ":":
            path = path[2:] or "\\"
        elif not path.startswith("\\"):
            path = cwd[2:].rstrip("\\") + "\\" + path
        out = []
        for p in path.split("\\"):
            if p in ("", "."):
                continue
            if p == "..":
                out = out[:-1]
            else:
                out.append(p)
        return out

    def find(self, path, cwd):
        """Return (real path, node) or (None, None). Names are case-insensitive."""
        cur, real = self.tree, []
        for p in self.norm(path, cwd):
            if not isinstance(cur, dict):
                return None, None
            k = next((k for k in cur if k.lower() == p.lower()), None)
            if k is None:
                return None, None
            cur = cur[k]; real.append(k)
        return "C:\\" + "\\".join(real), cur

    def walk(self, node=None, path="C:"):
        node = self.tree if node is None else node
        for k, v in node.items():
            if isinstance(v, dict):
                yield from self.walk(v, path + "\\" + k)
            else:
                yield path + "\\" + k, v

    def search(self, pat):
        return [(p, len(t)) for p, t in self.walk() if fnmatch.fnmatchcase(p.rsplit("\\", 1)[-1].lower(), pat.lower())]

    def hashdump(self):
        return "".join(f"{u}:{rid}:{EMPTY_LM}:{ntlm(pw)}:::\n" for u, (rid, pw, _) in self.users.items())


class CmdShell:
    kind = "cmd"

    def __init__(self, host: WinHost, cwd="C:\\Windows\\system32"):
        self.h, self.cwd = host, cwd

    @property
    def prompt(self):
        return f"{self.cwd}>"

    banner = "Microsoft Windows [Version 6.1.7601]\nCopyright (c) 2009 Microsoft Corporation.  All rights reserved.\n\n"

    def complete(self, line):
        return []

    def run(self, line):
        line = line.strip()
        if not line:
            return []
        name, _, rest = line.partition(" ")
        rest = rest.strip()
        low = name.lower()
        for pre in ("cd", "dir", "type"):  # cd.. and cd\ work without a space
            if low.startswith(pre) and low != pre and low[len(pre)] in ".\\/":
                rest, low = line[len(pre):].strip(), pre
        fn = getattr(self, "w_" + low.removesuffix(".exe"), None)
        out = fn(rest) if fn else (f"'{name}' is not recognized as an internal or external command,\n"
                                   "operable program or batch file.\n")
        return [(out + ("\n" if out and out != "\x1bc" else ""), 0)] if out else []

    def w_exit(self, r): raise EOFError
    def w_cls(self, r): return "\x1bc"
    def w_ver(self, r): return "Microsoft Windows [Version 6.1.7601]\n"
    def w_hostname(self, r): return self.h.name + "\n"
    def w_echo(self, r): return r + "\n"

    def w_help(self, r):
        return "Commands here: cd  dir  type  whoami  hostname  ipconfig  systeminfo  tasklist  net  ver  echo  cls  exit\n"

    def w_whoami(self, r):
        return "nt authority\\system\n" if not r else "nt authority\\system\nMandatory Label\\System Mandatory Level\n"

    def w_cd(self, r):
        r = r.removeprefix("/d ").strip()
        if not r:
            return self.cwd + "\n"
        p, n = self.h.find(r, self.cwd)
        if p is None:
            return "The system cannot find the path specified.\n"
        if not isinstance(n, dict):
            return "The directory name is invalid.\n"
        self.cwd = p
        return ""

    w_chdir = w_cd

    def w_dir(self, r):
        args = r.split()
        sub = any(x.lower() == "/s" for x in args)
        pos = " ".join(x for x in args if not x.startswith("/")).strip('"')
        if sub:
            pat = pos.rsplit("\\", 1)[-1] or "*"
            hits = self.h.search(pat)
            return "".join(f" {p}\n" for p, _ in hits[:200]) or "File Not Found\n"
        p, n = self.h.find(pos or ".", self.cwd)
        if p is None:
            return "File Not Found\n"
        items = n.items() if isinstance(n, dict) else [(p.rsplit("\\", 1)[-1], n)]
        out = f" Volume in drive C has no label.\n\n Directory of {p}\n\n"
        files = dirs = size = 0
        for k, v in sorted(items, key=lambda x: x[0].lower()):
            if isinstance(v, dict):
                dirs += 1; out += f"14/03/2025  09:12    <DIR>          {k}\n"
            else:
                files += 1; size += len(v); out += f"14/03/2025  09:12    {len(v):>14,} {k}\n"
        return out + f"{files:>16} File(s) {size:>14,} bytes\n{dirs:>16} Dir(s)\n"

    def w_type(self, r):
        if not r:
            return "The syntax of the command is incorrect.\n"
        p, n = self.h.find(r, self.cwd)
        if p is None:
            return "The system cannot find the file specified.\n"
        return "Access is denied.\n" if isinstance(n, dict) else n + ("" if n.endswith("\n") else "\n")

    w_more = w_type

    def w_ipconfig(self, r):
        return (f"\nWindows IP Configuration\n\nEthernet adapter Local Area Connection:\n\n"
                f"   IPv4 Address. . . . . . . . . . . : {self.h.ip}\n   Subnet Mask . . . . . . . . . . . : 255.255.0.0\n")

    def w_systeminfo(self, r):
        return (f"\nHost Name:                 {self.h.name}\nOS Name:                   Microsoft Windows 7 Professional\n"
                "OS Version:                6.1.7601 Service Pack 1 Build 7601\nSystem Type:               x64-based PC\n"
                "Domain:                    WORKGROUP\nHotfix(s):                 2 Hotfix(s) Installed.\n"
                "                           [01]: KB2534111\n                           [02]: KB976902\n")

    def w_tasklist(self, r):
        return f"\n{'Image Name':<26}{'PID':>8}\n{'=' * 25} {'=' * 8}\n" + "".join(f"{p[2]:<26}{p[0]:>8}\n" for p in self.h.procs)

    def w_net(self, r):
        a = r.lower().split()
        if a[:1] in (["user"], ["users"]):
            if len(a) > 1:
                u = next((u for u in self.h.users if u.lower() == a[1]), None)
                if not u:
                    return "The user name could not be found.\n"
                return (f"User name                    {u}\nAccount active               {'No' if u == 'Guest' else 'Yes'}\n"
                        f"Local Group Memberships      {'*Administrators' if self.h.users[u][2] else '*Users'}\nThe command completed successfully.\n")
            return f"\nUser accounts for \\\\\n\n{'-' * 60}\n" + "".join(f"{u:<25}" for u in self.h.users) + "\nThe command completed successfully.\n"
        if a[:1] == ["localgroup"]:
            return ("Alias name     Administrators\nMembers\n\n" + "-" * 60 + "\n" +
                    "".join(u + "\n" for u, v in self.h.users.items() if v[2]) + "The command completed successfully.\n")
        return "The syntax of this command is:\n\nNET [ USER | LOCALGROUP ]\n"
