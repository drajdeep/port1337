"""A simulated exploitation console.

There is no exploit code in here. A "successful exploit" only means the student chose the right
module and settings, so the console opens a pretend session on the pretend Windows machine.
"""
from __future__ import annotations

import re

from .nettools import IP, split_args
from .shell import Push
from .windows import CmdShell

BL, GR, RD, YL, UL, Z = "\x1b[34m", "\x1b[32m", "\x1b[31m", "\x1b[33m", "\x1b[4m", "\x1b[0m"
I, OK, BAD, WARN = f"{BL}[*]{Z} ", f"{GR}[+]{Z} ", f"{RD}[-]{Z} ", f"{YL}[!]{Z} "

MODULES = [
    ("exploit/windows/smb/ms17_010_eternalblue", "2017-03-14", "average", "Yes", "MS17-010 EternalBlue SMB Remote Windows Kernel Pool Corruption"),
    ("exploit/windows/smb/ms17_010_psexec", "2017-03-14", "normal", "Yes", "MS17-010 EternalRomance/EternalSynergy/EternalChampion SMB Remote Windows Code Execution"),
    ("auxiliary/scanner/smb/smb_ms17_010", "", "normal", "No", "MS17-010 SMB RCE Detection"),
    ("auxiliary/scanner/smb/smb_version", "", "normal", "No", "SMB Version Detection"),
    ("auxiliary/scanner/rdp/cve_2019_0708_bluekeep", "2019-05-14", "normal", "Yes", "CVE-2019-0708 BlueKeep Microsoft Remote Desktop RCE Check"),
    ("exploit/windows/http/icecast_header", "2004-09-28", "great", "No", "Icecast Header Overwrite"),
    ("exploit/windows/http/rejetto_hfs_exec", "2014-09-11", "excellent", "Yes", "Rejetto HttpFileServer (HFS) Remote Command Execution"),
    ("exploit/unix/ftp/vsftpd_234_backdoor", "2011-07-03", "excellent", "No", "VSFTPD v2.3.4 Backdoor Command Execution"),
    ("exploit/multi/samba/usermap_script", "2007-05-14", "excellent", "No", "Samba \"username map script\" Command Execution"),
    ("exploit/multi/handler", "", "manual", "No", "Generic Payload Handler"),
    ("post/multi/manage/shell_to_meterpreter", "", "normal", "No", "Shell to Meterpreter Upgrade"),
]
PAYLOADS = [
    ("windows/x64/meterpreter/reverse_tcp", "Windows Meterpreter (Reflective Injection x64), Windows x64 Reverse TCP Stager"),
    ("windows/x64/shell/reverse_tcp", "Windows x64 Command Shell, Windows x64 Reverse TCP Stager"),
    ("windows/x64/shell_reverse_tcp", "Windows x64 Command Shell, Reverse TCP Inline"),
]


# Which exploit module needs which vuln tag, port and target OS. EternalBlue keeps its own detailed path above.
EXPLOIT_REQS = {
    "exploit/windows/http/icecast_header": {"vuln": "icecast", "port": "8000", "os": "win", "svc": "Icecast"},
    "exploit/windows/http/rejetto_hfs_exec": {"vuln": "hfs", "port": "80", "os": "win", "svc": "HttpFileServer"},
    "exploit/unix/ftp/vsftpd_234_backdoor": {"vuln": "vsftpd", "port": "21", "os": "nix", "svc": "VSFTPD"},
    "exploit/multi/samba/usermap_script": {"vuln": "samba", "port": "139", "os": "nix", "svc": "Samba"},
}


class Console:
    kind = "msf"

    def __init__(self, machine, shell):
        self.m, self.sh = machine, shell
        self.mods = MODULES
        self.mod = None
        self.opts: dict[str, dict[str, str]] = {}
        self.glob: dict[str, str] = {}
        self.sessions: dict[int, dict] = {}
        self.last: list[str] = []
        self.next = 1

    @property
    def prompt(self):
        if not self.mod:
            return f"{UL}msf6{Z} > "
        t, _, n = self.mod.partition("/")
        return f"{UL}msf6{Z} {t}({RD}{n}{Z}) > "

    def defaults(self, mod):
        o = {"RHOSTS": "", "RPORT": "445"}
        if "rdp" in mod: o["RPORT"] = "3389"
        elif "icecast" in mod: o["RPORT"] = "8000"
        elif "hfs" in mod: o["RPORT"] = "80"
        elif "vsftpd" in mod: o["RPORT"] = "21"
        elif "samba" in mod: o["RPORT"] = "139"
        if mod.startswith("exploit/"):
            eth = dict(self.sh.host.interfaces).get("eth0", "127.0.0.1")
            o |= {"PAYLOAD": PAYLOADS[0][0] if "windows" in mod else "cmd/unix/interact", "LHOST": eth, "LPORT": "4444"}
        if mod.startswith("post/"):
            o = {"SESSION": "", "LHOST": "", "LPORT": "4433"}
        if mod == "exploit/multi/handler":
            o.pop("RHOSTS"); o.pop("RPORT")
        return o

    def cur(self):
        return {**self.opts[self.mod], **{k: v for k, v in self.glob.items() if k in self.opts[self.mod]}}

    def complete(self, line):
        w = line.split(" ")[-1]
        if " " not in line:
            return [c for c in ("back", "check", "exit", "exploit", "help", "info", "options", "run", "search", "sessions", "set",
                                "setg", "show", "unset", "use") if c.startswith(w)]
        if line.startswith("use "):
            return [m[0] for m in self.mods if m[0].startswith(w)]
        if line.startswith(("set ", "unset ", "setg ")) and self.mod:
            if line.lower().startswith("set payload "):
                return [p[0] for p in PAYLOADS if p[0].startswith(w)]
            return [k for k in self.opts[self.mod] if k.startswith(w.upper())]
        return []

    def run(self, line):
        a = split_args(line)
        if not a:
            return []
        c, a = a[0].lower(), a[1:]
        fn = getattr(self, "m_" + c, None)
        if fn:
            r = fn(a)
            return r if isinstance(r, list) else [(r, 0)] if r else []
        if hasattr(self.sh, "c_" + c) and c not in ("msfconsole", "su", "sudo"):
            return [(f"{I}exec: {line}\n\n", 0)] + self.sh.run(line)
        return [(f"{BAD}Unknown command: {c}. Run the help command for more details.\n", 0)]

    def m_exit(self, a): raise EOFError
    m_quit = m_exit

    def m_help(self, a):
        return ("""
Commands
========

    search TEXT          Find modules by name or bulletin
    use MODULE or NUMBER Choose a module
    info                 Show details of the chosen module
    options              Show settings (same as show options)
    show payloads        List payloads
    set NAME VALUE       Change a setting
    check                Test if the target is vulnerable
    run                  Launch the module (same as exploit)
    sessions             List open sessions
    sessions -i ID       Interact with a session
    sessions -u ID       Upgrade a shell to meterpreter
    back                 Leave the current module
    exit                 Leave the console

""")

    m_question = m_help

    def m_banner(self, a): return "Metasploit practice console (simulated)\n"
    def m_version(self, a): return "Framework: 6.4 practice edition\n"

    def table(self, rows):
        self.last = [r[0] for r in rows]
        w = max(len(r[0]) for r in rows)
        out = f"\nMatching Modules\n================\n\n   #  {'Name':<{w}}  {'Date':<10}  {'Rank':<9}  Check  Description\n   -  {'----':<{w}}  {'----':<10}  {'----':<9}  -----  -----------\n"
        for k, (n, d, r, c, t) in enumerate(rows):
            out += f"   {k}  {n:<{w}}  {d:<10}  {r:<9}  {c:<5}  {t}\n"
        return out + "\n\nInteract with a module by name or index. For example: use 0\n\n"

    def m_search(self, a):
        if not a:
            return f"{BAD}Usage: search TEXT\n"
        terms = []
        for x in a:
            k, s, v = x.partition(":")
            terms.append((v if s and k in ("name", "type", "cve", "platform") else x).lower())
        canon = lambda s: re.sub(r"[-_ ]", "", s.lower())
        extra = {"ms17_010": "cve20170144 cve20170143", "bluekeep": "cve20190708"}
        rows = [m for m in self.mods if all(canon(t) in canon(m[0] + m[4]) + " ".join(v for k, v in extra.items() if k in m[0]) for t in terms)]
        return self.table(rows) if rows else f"{BAD}No results from search\n"

    def m_use(self, a):
        if not a:
            return f"{BAD}Usage: use MODULE\n"
        n = a[0]
        if n.isdigit():
            if int(n) >= len(self.last):
                return f"{BAD}Invalid module index: {n}\n"
            n = self.last[int(n)]
        hit = [m[0] for m in self.mods if m[0] == n or m[0].split("/", 1)[1] == n]
        if not hit:
            part = [m for m in self.mods if n.lower() in m[0]]
            if len(part) != 1:
                return (self.table(part) if part else "") + f"{BAD}No single module matches '{n}'\n"
            hit = [part[0][0]]
        self.mod = hit[0]
        self.opts.setdefault(self.mod, self.defaults(self.mod))
        p = self.opts[self.mod].get("PAYLOAD")
        return f"{I}Using configured payload {p}\n" if p else ""

    def m_back(self, a): self.mod = None

    def need(self): return f"{BAD}No module selected. Use search, then use.\n"

    def m_options(self, a):
        if not self.mod:
            return self.need()
        about = {"RHOSTS": "The target host(s)", "RPORT": "The target port (TCP)", "LHOST": "The listen address (your attack box)",
                 "LPORT": "The listen port", "SESSION": "The session to run this module on"}
        out = f"\nModule options ({self.mod}):\n\n   {'Name':<9} {'Current Setting':<18} {'Required':<9} Description\n   {'----':<9} {'---------------':<18} {'--------':<9} -----------\n"
        o = self.cur()
        for k in ("RHOSTS", "RPORT", "SESSION"):
            if k in o:
                out += f"   {k:<9} {o[k]:<18} {'yes':<9} {about[k]}\n"
        if "LHOST" in o:
            out += f"\n\nPayload options ({o.get('PAYLOAD', 'reverse')}):\n\n   {'Name':<9} {'Current Setting':<18} {'Required':<9} Description\n   {'----':<9} {'---------------':<18} {'--------':<9} -----------\n"
            for k in ("LHOST", "LPORT"):
                out += f"   {k:<9} {o[k]:<18} {'yes':<9} {about[k]}\n"
        return out + "\n"

    def m_show(self, a):
        w = a[0].lower() if a else ""
        if w == "options":
            return self.m_options([])
        if w == "payloads":
            return "\nCompatible Payloads\n===================\n\n" + "".join(f"   {k}  payload/{n:<38} {d}\n" for k, (n, d) in enumerate(PAYLOADS)) + "\n"
        if w in ("exploits", "auxiliary", "post"):
            return self.table([m for m in self.mods if m[0].startswith(w.rstrip("s") if w == "exploits" else w)])
        return f"{BAD}Try: show options, show payloads, show exploits\n"

    def m_info(self, a):
        if a:
            r = self.m_use(a)
            if BAD in r:
                return r
        if not self.mod:
            return self.need()
        m = next(x for x in self.mods if x[0] == self.mod)
        txt = f"\n       Name: {m[4]}\n     Module: {m[0]}\n       Rank: {m[2]}\n  Disclosed: {m[1] or '-'}\n"
        if "ms17_010" in self.mod:
            txt += ("\nDescription:\n  Windows handled some SMBv1 messages wrongly, so a crafted message could\n  overwrite kernel memory and run code as SYSTEM with no login needed.\n"
                    "\nReferences:\n  Microsoft bulletin MS17-010\n  CVE-2017-0144\n")
        return txt + "\n"

    def m_set(self, a, store=None):
        if not self.mod and store is None:
            return self.need()
        if len(a) < 2:
            return f"{BAD}Usage: set NAME VALUE\n"
        k, v = a[0].upper(), a[1]
        if k in ("RHOST",): k = "RHOSTS"
        if store is None and k not in self.opts[self.mod]:
            return f"{WARN}Unknown datastore option: {a[0]}.\n"
        if k == "PAYLOAD":
            v = v.removeprefix("payload/")
            if v.isdigit() and int(v) < len(PAYLOADS):
                v = PAYLOADS[int(v)][0]
            if v not in [p[0] for p in PAYLOADS]:
                return f"{BAD}The value specified for PAYLOAD is not valid.\n"
        if k == "LHOST":
            v = dict(self.sh.host.interfaces).get(v, v)
        if k in ("RHOSTS", "LHOST") and not IP.match(v):
            return f"{BAD}The following options failed to validate: Value '{v}' is not valid for option '{k}'.\n"
        (self.opts[self.mod] if store is None else store)[k] = v
        return f"{k} => {v}\n"

    def m_setg(self, a): return self.m_set(a, self.glob)

    def m_unset(self, a):
        if self.mod and a and a[0].upper() in self.opts[self.mod]:
            self.opts[self.mod][a[0].upper()] = ""
            return f"Unsetting {a[0].upper()}...\n"
        return f"{BAD}Usage: unset NAME\n"

    def missing(self, names):
        o = self.cur()
        gone = [n for n in names if n in o and not o[n]]
        return f"{BAD}Msf::OptionValidateError One or more options failed to validate: {', '.join(gone)}.\n" if gone else ""

    def m_check(self, a):
        if not self.mod:
            return self.need()
        o = self.cur()
        if "RHOSTS" not in o:
            return f"{BAD}This module does not support check.\n"
        bad = self.missing(["RHOSTS"])
        if bad:
            return bad
        t = self.m.targets.get(o["RHOSTS"])
        if "ms17_010" not in self.mod:
            return f"{BAD}This module does not support check against this target.\n"
        if not t or "ms17-010" not in t["vulns"] or o.get("RPORT") != "445":
            return [(f"{BAD}{o['RHOSTS']}:{o.get('RPORT', '')} - Rex::ConnectionTimeout: The connection timed out.\n", 2000)]
        return [(f"{OK}{o['RHOSTS']}:445 - Host is likely VULNERABLE to MS17-010! - Windows 7 Professional 7601 Service Pack 1 x64 (64-bit)\n", 1200),
                (f"{I}{o['RHOSTS']}:445 - Scanned 1 of 1 hosts (100% complete)\n", 200)]

    def m_run(self, a):
        if not self.mod:
            return self.need()
        bad = self.missing(["RHOSTS", "RPORT", "LHOST", "LPORT", "SESSION"])
        if bad and not (self.mod.startswith("post/") and "LHOST" in bad and "SESSION" not in bad):
            return bad
        o = self.cur()
        if self.mod.startswith("post/"):
            return self.upgrade(o["SESSION"])
        if self.mod == "auxiliary/scanner/smb/smb_ms17_010":
            return self.m_check([]) + [(f"{I}Auxiliary module execution completed\n", 100)]
        ip = o.get("RHOSTS", "")
        t = self.m.targets.get(ip)
        if self.mod == "auxiliary/scanner/smb/smb_version":
            return [(f"{I}{ip}:445 - SMB Detected (versions:1, 2) (signatures:optional) Windows 7 Professional SP1 (build:7601) (name:{t['name']})\n"
                     if t and "ms17-010" in t["vulns"] else f"{BAD}{ip}:445 - Could not connect\n", 1000), (f"{I}Auxiliary module execution completed\n", 100)]
        if self.mod.startswith("auxiliary/"):
            return [(f"{I}{ip}:{o['RPORT']} - The target is not exploitable.\n{I}Auxiliary module execution completed\n", 1500)]
        start = [(f"{I}Started reverse TCP handler on {o['LHOST']}:{o['LPORT']}\n", 300)]
        if self.mod == "exploit/multi/handler":
            return start + [(f"{BAD}Nothing connected back. This room does not need the handler.\n", 2500)]
        none = [(f"{I}Exploit completed, but no session was created.\n", 900)]
        if not t:
            return start + [(f"{BAD}{ip}:{o['RPORT']} - Rex::ConnectionTimeout: The connection with ({ip}:{o['RPORT']}) timed out.\n", 2500)] + none
        reqs = EXPLOIT_REQS.get(self.mod)
        if reqs:
            pre = f"{ip}:{o['RPORT']} - "
            if reqs["vuln"] not in t["vulns"] or o["RPORT"] != t.get("vport", reqs["port"]):
                return start + [(f"{BAD}{pre}Exploit aborted: no vulnerable {reqs['svc']} service answered on this port.\n", 1600)] + none
            if "LHOST" in self.opts[self.mod] and o.get("LHOST") != self.m.attack_ip:
                return start + [(f"{WARN}{pre}The target could not connect back to {o.get('LHOST')}. Set LHOST to your tun0 address {self.m.attack_ip}.\n", 1600)] + none
            if reqs["os"] == "win":
                steps = start + [(f"{I}{pre}Sending malicious {reqs['svc']} request...\n", 800), (f"{OK}{pre}Payload is running on the target.\n", 600)]
                s = self.open(t["win"], "shell", f"{o['LHOST']}:{o['LPORT']} -> {ip}:{o['RPORT']}")
                self.m.event("shell", "got a shell on the target")
                steps += [(f"{I}Command shell session {s['id']} opened ({s['conn']})\n\n", 600)]
                raise Push(s["ctx"], steps + [(CmdShell.banner, 100)])
            steps = start + [(f"{I}{pre}Sending {reqs['svc']} backdoor command...\n", 800), (f"{OK}{pre}Backdoor triggered, sending stage.\n", 600)]
            s = self.open(t["nix"], "nixshell", f"{ip}:{o['RPORT']} -> {o['LHOST']}:{o['LPORT']}")
            self.m.event("shell", "got a root shell on the target")
            steps += [(f"{I}Command shell session {s['id']} opened ({s['conn']})\n\n", 600)]
            raise Push(s["ctx"], steps)
        if "eternalblue" not in self.mod or "ms17-010" not in t["vulns"] or o["RPORT"] != "445":
            why = ("Unable to find an accessible named pipe!" if "psexec" in self.mod and o["RPORT"] == "445" else "Connection refused or service not vulnerable.")
            return start + [(f"{BAD}{ip}:{o['RPORT']} - {why}\n", 1500)] + none
        pre = f"{ip}:445 - "
        steps = start + [
            (f"{I}{pre}Using auxiliary/scanner/smb/smb_ms17_010 as check\n", 400),
            (f"{OK}{pre}Host is likely VULNERABLE to MS17-010! - Windows 7 Professional 7601 Service Pack 1 x64 (64-bit)\n", 700),
            (f"{I}{pre}Connecting to target for exploitation.\n", 500),
            (f"{OK}{pre}Connection established for exploitation.\n", 400),
            (f"{OK}{pre}Target OS selected valid for OS indicated by SMB reply\n", 300),
            (f"{I}{pre}Trying exploit with 12 Groom Allocations.\n", 500),
            (f"{I}{pre}Sending all but last fragment of exploit packet\n", 900),
            (f"{I}{pre}Sending last fragment of exploit packet!\n", 700),
            (f"{OK}{pre}ETERNALBLUE overwrite completed successfully (0xC000000D)!\n", 500),
        ]
        if o["LHOST"] != self.m.attack_ip:
            return steps + [(f"{BAD}{pre}{'=-' * 15}=\n{BAD}{pre}{'=-=' * 3}FAIL{'=-=' * 6}\n{BAD}{pre}{'=-' * 15}=\n"
                             f"{WARN}The target could not connect back to {o['LHOST']}. Is LHOST an address it can reach?\n", 1600)] + none
        s = self.open(t["win"], "meterpreter" if "meterpreter" in o["PAYLOAD"] else "shell", f"{o['LHOST']}:{o['LPORT']} -> {ip}:49158")
        self.m.event("shell", "got a session on the Windows machine")
        kind = "Meterpreter" if s["type"] == "meterpreter" else "Command shell"
        steps += [(f"{I}{pre}Sending stage (201798 bytes) to {ip}\n" if kind == "Meterpreter" else "", 600),
                  (f"{OK}{pre}{'=-' * 15}=\n{OK}{pre}{'=-' * 6}WIN{'-=' * 7}\n{OK}{pre}{'=-' * 15}=\n", 400),
                  (f"{I}{kind} session {s['id']} opened ({s['conn']})\n\n", 600)]
        raise Push(s["ctx"], steps + ([(CmdShell.banner, 100)] if s["type"] == "shell" else []))

    m_exploit = m_run

    def open(self, host, typ, conn):
        sid = self.next
        self.next += 1
        if typ == "meterpreter":
            ctx, info, tlabel = Meterpreter(host, sid), f"NT AUTHORITY\\SYSTEM @ {host.name}", "meterpreter x64/windows"
        elif typ == "nixshell":
            from .shell import Shell
            ctx, info, tlabel = Shell(self.m, host, "root"), f"root @ {host.name}", "shell cmd/unix"
        else:
            ctx, info, tlabel = CmdShell(host), "Microsoft Windows [Version 6.1.7601]", "shell x64/windows"
        ctx.in_session = True
        self.sessions[sid] = {"id": sid, "type": typ, "conn": conn, "ctx": ctx, "win": host, "host": host, "info": info, "tlabel": tlabel}
        if len(self.sessions) > 20:
            del self.sessions[min(self.sessions)]
        return self.sessions[sid]

    def upgrade(self, sid):
        s = self.sessions.get(int(sid)) if str(sid).isdigit() else None
        if not s:
            return f"{BAD}Session not found: {sid}\n"
        if s["type"] == "meterpreter":
            return f"{I}Session {sid} is already a Meterpreter session.\n"
        if s["type"] == "nixshell":
            return f"{BAD}shell_to_meterpreter does not support this Unix session here. Use the shell as it is.\n"
        n = self.open(s["win"], "meterpreter", s["conn"].replace(":4444", ":4433").replace("49158", "49161"))
        return [(f"{I}Upgrading session ID: {sid}\n{I}Starting exploit/multi/handler\n{I}Started reverse TCP handler on {self.m.attack_ip}:4433\n", 500),
                (f"{I}Sending stage (201798 bytes) to {s['win'].ip}\n{I}Meterpreter session {n['id']} opened ({n['conn']})\n", 1800)]

    def m_sessions(self, a):
        if len(a) >= 2 and a[0] == "-u":
            return self.upgrade(a[1])
        if len(a) >= 2 and a[0] == "-k":
            if a[1].isdigit() and self.sessions.pop(int(a[1]), None):
                return f"{I}Killing session {a[1]}\n"
            return f"{BAD}Invalid session identifier: {a[1]}\n"
        sid = a[1] if len(a) >= 2 and a[0] == "-i" else a[0] if a and a[0].isdigit() else None
        if sid:
            s = self.sessions.get(int(sid)) if sid.isdigit() else None
            if not s:
                return f"{BAD}Invalid session identifier: {sid}\n"
            raise Push(s["ctx"], [(f"{I}Starting interaction with {sid}...\n\n", 200)])
        if not self.sessions:
            return "\nActive sessions\n===============\n\nNo active sessions.\n\n"
        out = f"\nActive sessions\n===============\n\n  {'Id':<4}{'Type':<24}{'Information':<42}Connection\n  {'--':<4}{'----':<24}{'-----------':<42}----------\n"
        for s in self.sessions.values():
            out += f"  {s['id']:<4}{s['tlabel']:<24}{s['info']:<42}{s['conn']}\n"
        return out + "\n"


class Meterpreter:
    kind = "meterpreter"
    COMMANDS = ("background", "cat", "cd", "dir", "download", "exit", "getpid", "getsystem", "getuid", "hashdump", "help", "ifconfig",
                "ipconfig", "ls", "migrate", "ps", "pwd", "search", "shell", "sysinfo")

    def __init__(self, win, sid):
        self.h, self.sid = win, sid
        self.cwd, self.pid = "C:\\Windows\\system32", 1296

    prompt = f"{UL}meterpreter{Z} > "

    def complete(self, line):
        return [c for c in self.COMMANDS if c.startswith(line)] if " " not in line else []

    def run(self, line):
        # Windows paths use backslashes, so keep them as typed
        a = [x.strip('"') for x in re.findall(r'"[^"]*"|\S+', line)]
        if not a:
            return []
        fn = getattr(self, "t_" + a[0].lower(), None)
        if not fn:
            return [(f"{BAD}Unknown command: {a[0]}. Run the help command for more details.\n", 0)]
        r = fn(a[1:])
        return r if isinstance(r, list) else [(r, 0)] if r else []

    def t_help(self, a):
        return """
Commands
========

    sysinfo         Details of the target computer
    getuid          Which user am I?
    getpid          Which process am I inside?
    ps              List processes
    migrate PID     Move into another process
    hashdump        Show password hashes from the SAM database
    pwd, cd, ls     Move around the target's disk
    cat FILE        Read a file
    search -f NAME  Find files, for example: search -f *.txt
    shell           Open a Windows command prompt
    background      Put this session aside and return to msf6
    exit            Close this session

"""

    def t_sysinfo(self, a):
        return (f"Computer        : {self.h.name}\nOS              : Windows 7 (6.1 Build 7601, Service Pack 1).\nArchitecture    : x64\n"
                "System Language : en_GB\nDomain          : WORKGROUP\nLogged On Users : 2\nMeterpreter     : x64/windows\n")

    def who(self):
        return next(p for p in self.h.procs if p[0] == self.pid)[4]

    def t_getuid(self, a): return f"Server username: {self.who()}\n"
    def t_getpid(self, a): return f"Current pid: {self.pid}\n"

    def t_getsystem(self, a):
        return f"{BAD}Already running as SYSTEM\n" if "SYSTEM" in self.who() else f"{BAD}priv_elevate_getsystem: Operation failed: Access is denied.\n"

    def t_ps(self, a):
        out = f"\nProcess List\n============\n\n {'PID':<6}{'PPID':<6}{'Name':<15}{'Arch':<6}User\n {'---':<6}{'----':<6}{'----':<15}{'----':<6}----\n"
        return out + "".join(f" {p[0]:<6}{p[1]:<6}{p[2]:<15}{p[3]:<6}{p[4]}\n" for p in self.h.procs) + "\n"

    def t_migrate(self, a):
        if not a or not a[0].isdigit():
            return "Usage: migrate PID\n"
        pid = int(a[0])
        if pid == self.pid:
            return f"{BAD}Process already running at PID {pid}\n"
        p = next((p for p in self.h.procs if p[0] == pid), None)
        if not p or pid == 4:
            return f"{BAD}Error running command migrate: Rex::RuntimeError Cannot migrate into this process (insufficient privileges)\n"
        if "SYSTEM" not in self.who() and "SYSTEM" in p[4]:
            return f"{BAD}core_migrate: Operation failed: Access is denied.\n"
        old, self.pid = self.pid, pid
        return [(f"{I}Migrating from {old} to {pid}...\n", 200), (f"{I}Migration completed successfully.\n", 1500)]

    def t_hashdump(self, a):
        if "SYSTEM" not in self.who():
            return f"{BAD}priv_passwd_get_sam_hashes: Operation failed: Access is denied.\n"
        return self.h.hashdump()

    def t_pwd(self, a): return self.cwd + "\n"
    t_getwd = t_pwd

    def t_cd(self, a):
        if not a:
            return "Usage: cd directory\n"
        p, n = self.h.find(" ".join(a), self.cwd)
        if not isinstance(n, dict):
            return f"{BAD}stdapi_fs_chdir: Operation failed: The system cannot find the file specified.\n"
        self.cwd = p

    def t_ls(self, a):
        p, n = self.h.find(" ".join(x for x in a if not x.startswith("-")) or ".", self.cwd)
        if p is None:
            return f"{BAD}stdapi_fs_stat: Operation failed: The system cannot find the file specified.\n"
        out = f"Listing: {p}\n{'=' * (9 + len(p))}\n\n{'Mode':<18}{'Size':<8}{'Type':<6}Name\n{'----':<18}{'----':<8}{'----':<6}----\n"
        for k, v in sorted(n.items() if isinstance(n, dict) else [(p.rsplit("\\")[-1], n)], key=lambda x: x[0].lower()):
            d = isinstance(v, dict)
            out += f"{'040777/rwxrwxrwx' if d else '100666/rw-rw-rw-':<18}{0 if d else len(v):<8}{'dir' if d else 'fil':<6}{k}\n"
        return out + "\n"

    t_dir = t_ls

    def t_cat(self, a):
        p, n = self.h.find(" ".join(a), self.cwd) if a else (None, None)
        if p is None:
            return f"{BAD}stdapi_fs_stat: Operation failed: The system cannot find the file specified.\n" if a else "Usage: cat file\n"
        return f"{BAD}{p} is a directory\n" if isinstance(n, dict) else n + ("" if n.endswith("\n") else "\n")

    def t_search(self, a):
        pat = a[a.index("-f") + 1] if "-f" in a[:-1] else (a[0] if a and a[0] != "-f" else "")
        if not pat:
            return "Usage: search -f *.txt\n"
        hits = self.h.search(pat)
        if not hits:
            return "No files matching your search were found.\n"
        w = max(len(p) for p, _ in hits[:100])
        return [(f"Found {len(hits)} result{'s' * (len(hits) != 1)}...\n{'=' * 20}\n\n{'Path':<{w}}  Size (bytes)\n{'----':<{w}}  ------------\n" +
                 "".join(f"{p:<{w}}  {s}\n" for p, s in hits[:100]) + "\n", 1200)]

    def t_download(self, a): return f"{BAD}Downloads are switched off in this room. Use cat to read the file.\n"

    def t_ipconfig(self, a):
        return f"\nInterface 11\n============\nName         : Intel(R) PRO/1000 MT Network Connection\nIPv4 Address : {self.h.ip}\nIPv4 Netmask : 255.255.0.0\n\n"

    t_ifconfig = t_ipconfig

    def t_shell(self, a):
        raise Push(CmdShell(self.h, self.cwd), [(f"Process 2960 created.\nChannel 1 created.\n{CmdShell.banner}", 500)])

    def t_background(self, a): raise EOFError
    t_bg = t_background

    def t_exit(self, a):
        self.closed = True
        raise EOFError

    t_quit = t_exit
