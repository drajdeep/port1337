from ..sim.hashes import WORDLIST
from ..sim.nettools import AttackShell
from ..sim.shell import Host
from ..sim.vfs import VFS

TOOLS = {"nmap", "msfconsole", "john", "hashcat", "curl", "ping"}


def add_attackbox(m):
    fs = VFS()
    fs.put("/tmp", mode=0o1777)
    fs.put("/home/student", owner="student")
    fs.put("/home/student/readme.txt", "This is your attack box. Type help to see the commands.\n"
           "The wordlist for password cracking is /usr/share/wordlists/rockyou.txt (a short practice copy).\n", "student")
    fs.put("/usr/share/wordlists/rockyou.txt", "\n".join(WORDLIST) + "\n")
    fs.put("/etc/hostname", "attackbox\n")
    fs.put("/etc/passwd", "root:x:0:0:root:/root:/bin/bash\nstudent:x:1000:1000::/home/student:/bin/bash\n")
    fs.put("/root", mode=0o700)
    h = Host("attackbox", fs, {"root": ["root"], "student": ["student", "sudo"]}, {"root": 0, "student": 1000},
             {"root": 0, "student": 1000, "sudo": 27}, sudoers={"student": "nopasswd"}, ip=m.attack_ip,
             interfaces=[("eth0", "172.17.0.14"), ("tun0", m.attack_ip)], tools=TOOLS)
    m.hosts["attackbox"] = h
    m.logins.append({"label": "Attack box", "host": "attackbox", "user": "student", "cls": AttackShell})
