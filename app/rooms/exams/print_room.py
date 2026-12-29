"""Test room for Cargo Depot. The ways in are a sudo rule and a readable backup, not SUID."""
from .kit import Q, Task, exam, flag, linux, verdict

SUDO = "/etc/sudoers.d/printing"
admin = lambda s: s.pick("admin", ["omkar", "ishita", "farhan", "lopa"])
password = lambda s: f"Toner{s.num('pw', 1000, 9999)}#"
backup = lambda s: s.pick("bak", ["/var/backups/printers.conf.bak", "/opt/drivers/old/setup.conf.bak", "/srv/scans/archive/queue.conf.bak"])


def build(m):
    s, a = m.s, admin(m.s)
    h = linux("print-room", m.ip, {a: 1001, "print-svc": 998}, {a: password(s), "root": "no-login-" + s.flag("x"), "print-svc": "no-login-" + s.flag("y")},
              sudoers={"print-svc": "file:" + SUDO}, homes={"print-svc": "/var/spool/print"})
    fs = h.fs
    fs.put("/var/spool/print", owner="print-svc")
    fs.put("/var/spool/print/job-118.txt", "Exam timetable, 40 copies\n", "print-svc")
    fs.put("/var/spool/print/user.txt", s.flag("paper_jam") + "\n", "print-svc")
    fs.put("/root/root.txt", s.flag("master_tray") + "\n", mode=0o600)
    fs.put(SUDO, "# lets the print service clear old jobs\nprint-svc ALL=(root) NOPASSWD: /usr/bin/find\n", mode=0o644)
    for p in ("/var/backups", "/opt/drivers/old", "/srv/scans/archive"):
        fs.put(p)
    fs.put(backup(s), f"# printer server settings, old copy\nserver = 10.10.0.5\nadmin_user = {a}\nadmin_password = {password(s)}\n", mode=0o644)
    fs.put("/etc/printers.conf", "server = 10.10.0.5\nadmin_user = (moved to the vault)\n")
    fs.put(f"/home/{a}", owner=a, mode=0o700)
    fs.put(f"/home/{a}/private.txt", s.flag("spare_key") + "\n", a, mode=0o600)
    for p in ("/usr/bin/passwd", "/usr/bin/sudo", "/usr/bin/su", "/bin/mount", "/bin/umount"):
        fs.put(p, "", mode=0o4755)
    for p in ("/usr/bin/find", "/bin/bash", "/bin/sh", "/bin/cat", "/bin/ls"):
        fs.put(p, "", mode=0o755)
    m.hosts["print-room"] = h
    m.logins.append({"label": "Shell (print service)", "host": "print-room", "user": "print-svc"})


@verdict
def rule_gone(m):
    n = m.hosts["print-room"].fs.peek(SUDO)
    left = [l for l in (n.content if n else "").splitlines() if l.strip().startswith("print-svc") and "NOPASSWD" in l and ("find" in l or l.rstrip().endswith("ALL"))]
    return not left


@verdict
def backup_closed(m):
    h = m.hosts["print-room"]
    n = h.fs.peek(backup(m.s))
    return not n or password(m.s) not in n.content or not n.allows(h.cred("print-svc"), 4)


ROOM = exam(
    id="x-print-room", title="The Print Room", day="Test, Day 3", minutes=50, build=build,
    summary="You hold a weak service account on a print server. Find two different ways to gain more power, then close both.",
    learn=["Linux enumeration", "Privilege escalation", "Finding leaked passwords", "Hardening"],
    tasks=[
        Task("Look around", "<p>You have a shell as the account that runs the printers.</p>", [
            Q("who", "What is the name of your account?", answer="print-svc", shape="*****-***", points=5),
            Q("userflag", "What flag is in your account's home folder?", answer=flag("paper_jam"), shape="FLAG{...}", points=5),
            Q("rule", "One program on this server gives your account a way to become root. Give its full path.", answer="/usr/bin/find", shape="/***/***/****", points=15)]),
        Task("Become root", "<p>Use that program to open a root shell.</p>", [
            Q("rootflag", "What flag is in root's home folder?", answer=flag("master_tray"), shape="FLAG{...}", points=20)]),
        Task("The second way", "<p>An administrator of this server left a password in a file that your first account could already read. Its name ends in <code>.bak</code>.</p>", [
            Q("file", "Give the full path of that file.", answer=backup, shape="/...", points=10),
            Q("admin", "Which user does the password belong to?", answer=admin, shape="Username", points=5),
            Q("private", "Log in as that user. What flag is in private.txt in their home folder?", answer=flag("spare_key"), shape="FLAG{...}", points=15)]),
        Task("Close both ways", "<p>Now work as the administrator. Make these changes on the machine itself.</p>", [
            Q("fixrule", "Remove the rule that let the print service become root.", kind="check", check=rule_gone, points=10),
            Q("fixfile", "Make sure the print service can no longer read the leaked password.", kind="check", check=backup_closed, points=10),
            Q("rotate", "The password was exposed for months. After closing the file, what must still be done to that password?", answer=["change it", "change", "changed", "rotate it", "rotate", "rotated", "reset it", "reset", "change the password", "it must be changed", "change password", "replace it"], shape="****** it", points=5)]),
    ])
