"""Test room for The Incident. New evidence, and more noise in the logs."""
import hashlib

from .kit import Q, Task, exam, flag, linux

C = "/home/analyst/evidence/"
FILES = ["salary_revision.xlsx.scr", "holiday_list.pdf", "meeting_notes.docx", "update_tool.exe"]
FAMILIES = ["GreyFinch", "SilentTide", "RustLantern", "PaperWasp"]
sha = lambda t: hashlib.sha256(t.encode()).hexdigest()
body = lambda n: f"inert practice sample: {n}\n"
bad = lambda s: s.pick("bad", FILES)
family = lambda s: s.pick("family", FAMILIES)
domain = lambda s: s.pick("domain", ["payroll-harbourtech.com", "harb0urtech.com", "harbourtech-hr.net", "harbourtech.co"])
relay = lambda s: f"185.{s.num('r1', 11, 240)}.{s.num('r2', 11, 240)}.{s.num('r3', 11, 240)}"
intruder = lambda s: f"91.{s.num('i1', 11, 240)}.{s.num('i2', 11, 240)}.{s.num('i3', 11, 240)}"
noise = lambda s: f"103.{s.num('n1', 11, 240)}.{s.num('n2', 11, 240)}.{s.num('n3', 11, 240)}"
tries = lambda s: s.num("tries", 14, 38)
victim = lambda s: s.pick("victim", ["reports", "accounts", "scanner", "archive"])
added = lambda s: s.pick("added", ["sysmon", "ftpuser", "svc-help", "mailer"])
login = lambda s: f"03:{s.num('m', 30, 49)}:{s.num('s', 10, 59)}"
night = lambda s: s.num("night", 14, 18)      # the date of the break-in, in November
locked = lambda s: s.num("locked", 9, 17)


def build(m):
    s = m.s
    h = linux("soc-workstation", m.ip, {"analyst": 1000})
    put = lambda n, t: h.fs.put(C + n, t, "analyst")
    h.fs.put(C, owner="analyst")
    d, day = domain(s), night(s)
    put("reported.eml", f"Return-Path: <hr@{d}>\nReceived: from mailout.{d} ({relay(s)}) by mx.harbourtech.com; {day - 1} Nov 2026 09:12:40 +0530\n"
        f"Authentication-Results: mx.harbourtech.com; dkim=none; spf=fail\nFrom: \"HarbourTech HR (hr@harbourtech.com)\" <hr@{d}>\nTo: all-staff@harbourtech.com\n"
        "Subject: Salary revision, reply today\n\nDear colleague,\n\nThe revised salary sheet is ready. Open it before 5 pm today or your revision will lapse.\n\nHR\n")
    h.fs.put(C + "attachments", owner="analyst")
    for n in FILES:
        put("attachments/" + n, body(n))
    rows = [(sha(body(bad(s))), family(s))] + [(sha(f"{f}{k}{s.flag('t')}"), f) for f in FAMILIES for k in range(3)]
    put("known-bad.csv", "sha256,family\n" + "".join(f"{a},{b}\n" for a, b in sorted(rows)))
    lines, users = [], ["root", "admin", "oracle", "test", victim(s), "guest"]
    fail = lambda t, u, ip, k: lines.append((t, f"sshd[{3000 + k}]: Failed password for {'' if u in ('root', victim(s)) else 'invalid user '}{u} from {ip} port {41000 + k} ssh2"))
    for k in range(tries(s)):
        fail(f"03:{10 + k // 3:02d}:{(k * 17) % 60:02d}", users[k % 6], intruder(s), k)
    for k in range(tries(s) + 9):
        fail(f"02:{5 + k:02d}:{(k * 23) % 60:02d}", users[(k + 2) % 6], noise(s), 200 + k)
    ok = lambda t, u, ip, k: lines.append((t, f"sshd[{k}]: Accepted password for {u} from {ip} port 52{k % 1000:03d} ssh2"))
    ok("00:41:09", "backup", "10.0.4.12", 2711); ok("09:02:55", "meera", "10.0.4.31", 4120); ok(login(s), victim(s), intruder(s), 3900)
    lines.append((login(s)[:3] + "52:11", f"useradd[3921]: new user: name={added(s)}, UID=1099, GID=1099, home=/home/{added(s)}, shell=/bin/bash"))
    lines.append((login(s)[:3] + "52:40", f"sudo: {victim(s)} : TTY=pts/1 ; USER=root ; COMMAND=/usr/sbin/usermod -aG sudo {added(s)}"))
    put("auth.log", "".join(f"Nov {day} {t} files {x}\n" for t, x in sorted(lines)))
    h.fs.put(C + "share", owner="analyst")
    for k in range(locked(s)):
        put(f"share/{('finance', 'hr', 'projects')[k % 3]}/file-{k + 1:02d}.docx.sealed", "(encrypted)\n")
    for k in range(4):
        put(f"share/projects/readme-{k + 1}.txt", "not encrypted\n")
    put("share/hr/HOW_TO_OPEN_FILES.txt", f"Your files are sealed. Pay to open them.\nVictim ID: {s.flag('case_two')}\n")
    log = ""
    for k in range(day - 5, day + 2):
        state = "FAILED (disk full)" if k == day - 1 else "OK"
        log += f"2026-11-{k:02d} {'03:58' if k >= day else '01:30'}  files-{k:02d}.tar.gz  {state}\n"
    put("backups.log", "date       time   archive          result\n" + log)
    m.hosts["soc"] = h
    m.logins.append({"label": "Analyst workstation", "host": "soc", "user": "analyst"})


ROOM = exam(
    id="x-second-case", title="The Second Case", day="Test, Days 11 and 12", minutes=60, build=build,
    summary="HarbourTech's file share was encrypted overnight. You are the analyst. Work through the evidence and report exactly what happened. Nothing here attacks anyone.",
    learn=["Reading email headers", "Checking files against known-bad hashes", "Separating an intruder from noise in a log", "Choosing a safe backup"],
    tasks=[
        Task("The email", "<p>Open the <b>Analyst workstation</b> terminal. Everything is in the folder <code>evidence</code>. The company's real domain is <code>harbourtech.com</code>.</p>", [
            Q("domain", "From which domain was reported.eml really sent?", answer=domain, shape="Domain", points=10),
            Q("relay", "What is the IP address of the server that delivered it?", answer=relay, shape="IP address", points=10),
            Q("spf", "Which email authentication check failed?", answer="spf", shape="***", points=5)]),
        Task("The attachments", "<p>Do not judge the files by their names. <code>known-bad.csv</code> lists the hashes of known malware.</p>", [
            Q("bad", "Which attachment is known malware?", answer=bad, shape="File name", points=10),
            Q("family", "Which malware family does it belong to?", answer=family, shape="Name", points=5)]),
        Task("The break-in", "<p><code>auth.log</code> holds one night of SSH logins. Several addresses appear in it, and not all of them got in.</p>", [
            Q("intruder", "Which IP address guessed passwords and then got in?", answer=intruder, shape="IP address", points=10),
            Q("tries", "How many failed attempts came from that address?", answer=lambda s: str(tries(s)), shape="Number", points=10),
            Q("time", "At what time did the intruder log in?", answer=login, shape="HH:MM:SS", points=5),
            Q("added", "Which new account did the intruder create?", answer=added, shape="Username", points=10)]),
        Task("Damage and recovery", "<p>The encrypted share is in <code>share</code>, and the backup history is in <code>backups.log</code>.</p>", [
            Q("locked", "How many files in the share, including its subfolders, end in `.sealed`?", answer=lambda s: str(locked(s)), shape="Number", points=5),
            Q("victimid", "What is the victim ID in the ransom note?", answer=flag("case_two"), shape="FLAG{...}", points=10),
            Q("restore", "Which archive should be restored? It must be complete and made before the break-in.", answer=lambda s: f"files-{night(s) - 2:02d}.tar.gz", shape="files-**.tar.gz", points=10)]),
    ])
