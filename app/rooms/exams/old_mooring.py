"""Test room for Kioptrix. The Samba service is a decoy: it is patched."""
from ...sim.hashes import md5
from .kit import Q, Task, add_attackbox, exam, flag, linux, verdict

person = lambda s: s.pick("who", ["gopal", "ruma", "anil", "shreya"])
word = lambda s: s.pick("pw", ["pirate", "captain", "dragon", "mustang", "ranger", "hunter"])
BACKUP = "/var/backups/site-users.txt"


def build(m):
    add_attackbox(m)
    s, p = m.s, person(m.s)
    h = linux("old-mooring", m.ip, {p: 1001, "www-data": 33}, {p: "no-login-" + s.flag("x"), "root": "no-login-" + s.flag("y")}, homes={"www-data": "/var/www"})
    fs = h.fs
    fs.put("/var/www", owner="www-data")
    fs.put("/root/root.txt", s.flag("harbour_master") + "\n", mode=0o600)
    fs.put(f"/home/{p}/mail", owner=p)
    fs.put(f"/home/{p}/mail/draft.txt", f"To: harbour office\nThe FTP server has not been updated since 2011.\n{s.flag('unsent_warning')}\n", p, mode=0o600)
    fs.put("/etc/vsftpd.conf", "anonymous_enable=YES\nlisten=YES\n")
    fs.put(BACKUP, f"# website logins, md5\nwebadmin:{md5(word(s))}\n", mode=0o644)
    m.hosts["old-mooring"] = h
    ports = [(21, "ftp", "vsftpd 2.3.4"), (22, "ssh", "OpenSSH 9.6p1 Ubuntu 3 (protocol 2.0)"), (80, "http", "nginx 1.26.2"), (139, "netbios-ssn", "Samba smbd 4.19.5 (workgroup: HARBOUR)")]
    m.targets[m.ip] = {"name": "old-mooring", "ping": True, "ttl": 63, "nix": h, "vulns": {"vsftpd"}, "os": "Linux 5.4 - 6.8",
                       "ports": [{"port": a, "service": b, "version": c} for a, b, c in ports], "info": "Service Info: Host: OLD-MOORING; OS: Unix"}


@verdict
def closed(m):
    h = m.hosts["old-mooring"]
    n = h.fs.peek(BACKUP)
    return bool(n) and md5(word(m.s)) in n.content and n.owner == "root" and not n.mode & 0o077 and not n.has_acl


ROOM = exam(
    id="x-old-mooring", title="Old Mooring", day="Test, Day 10", minutes=50, build=build,
    summary="A harbour runs several services on one Linux server. Most are up to date. Find the one that is not, take the server and report what it exposed.",
    learn=["Judging service versions", "Exploiting one weak service", "Searching a Linux server", "Protecting password files"],
    tasks=[
        Task("Scan", "<p>The server is at <code>{IP}</code>.</p>", [
            Q("count", "How many ports are open?", answer=["4", "four"], shape="Number", points=5),
            Q("weak", "Which service and version has a known backdoor?", answer=["vsftpd 2.3.4", "vsftpd v2.3.4", "vsftpd2.3.4"], shape="Name and version", points=15)]),
        Task("Take the server", "<p>Use Metasploit to open a shell on the server.</p>", [
            Q("module", "What is the full path of the exploit module?", answer=["exploit/unix/ftp/vsftpd_234_backdoor", "unix/ftp/vsftpd_234_backdoor"], shape="exploit/...", points=15),
            Q("uid", "What is the numeric user ID (uid) of your new shell?", answer=["0", "uid=0", "uid=0(root)"], shape="Number", points=5),
            Q("root", "What flag is in root's home folder?", answer=flag("harbour_master"), shape="FLAG{...}", points=20)]),
        Task("Search and report", "<p>Look for what else an intruder could take.</p>", [
            Q("draft", "One user wrote a warning and never sent it. What flag is in it?", answer=flag("unsent_warning"), shape="FLAG{...}", points=10),
            Q("webadmin", "A backup on this server holds the website administrator's password hash. What is the password?", answer=word, shape="Password", points=20),
            Q("closed", "Keep that backup file, but change it so that only root can read it.", kind="check", check=closed, points=10)]),
    ])
