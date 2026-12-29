"""Test room for Blue Harbour. Two computers, and only one has the flaw."""
from ...sim.windows import WinHost
from .kit import Q, Task, add_attackbox, exam, flag

NAMES = ["CLINIC-LAB", "CLINIC-DESK", "CLINIC-XRAY", "CLINIC-STORE"]
weak = lambda s: s.pick("weak", NAMES)
safe = lambda s: s.pick("safe", [n for n in NAMES if n != weak(s)])
person = lambda s: s.pick("who", ["nabanita", "joseph", "sudip", "farida"])
rogue = lambda s: s.pick("rogue", ["support_388", "help_svc", "defaultuser1", "sysupdate"])
word = lambda s: s.pick("pw", ["butterfly", "starwars", "monsoon99", "computer", "pepper", "moonlight"])

VULN = """| smb-vuln-ms17-010:
|   VULNERABLE:
|   Remote Code Execution vulnerability in Microsoft SMBv1 servers (ms17-010)
|     State: VULNERABLE
|     IDs:  CVE:CVE-2017-0143
|     Risk factor: HIGH
|_    Disclosure date: 2017-03-14
"""


def build(m):
    add_attackbox(m)
    s, p = m.s, person(m.s)
    head, last = m.ip.rsplit(".", 1)
    ips = [m.ip, f"{head}.{int(last) + 1}"]
    a, b = ips if s.num("order", 0, 1) else ips[::-1]   # a is the weak one
    m.hosts["attackbox"].fs.put("/home/student/scope.txt", "You may test these two addresses only:\n" + "".join(i + "\n" for i in ips), "student")
    win = WinHost(weak(s), a, {"Administrator": (500, "", True), "Guest": (501, "", False), p: (1001, word(s), False), rogue(s): (1004, "R!" + s.flag("r"), True)}, {
        "C:\\Clinic\\appointments.csv": "time,patient\n10:00,K. Ghosh\n10:30,M. Das\n", f"C:\\Users\\{p}\\Documents\\rota.txt": "Mon to Wed: morning shift\n",
        f"C:\\Users\\{p}\\Documents\\research\\trial.txt": f"Unpublished trial results\n{s.flag('second_opinion')}\n",
        "C:\\Windows\\Temp\\dropped.txt": f"left behind by the intruder\n{s.flag('night_visitor')}\n",
        "C:\\Windows\\System32\\config\\SAM": "(binary data)\n", "C:\\Users\\Administrator\\Desktop\\desktop.ini": "\n", "C:\\Windows\\win.ini": "; windows\n"})
    win.procs = [(i, j, n, x, u.replace("\\meera", "\\" + p)) for i, j, n, x, u in win.procs]
    old = [(135, "msrpc", "Microsoft Windows RPC"), (139, "netbios-ssn", "Microsoft Windows netbios-ssn"),
           (445, "microsoft-ds", "Windows 7 Professional 7601 Service Pack 1 microsoft-ds (workgroup: CLINIC)"), (3389, "ms-wbt-server", "Microsoft Terminal Service")]
    new = [(135, "msrpc", "Microsoft Windows RPC"), (139, "netbios-ssn", "Microsoft Windows netbios-ssn"), (445, "microsoft-ds", "Windows 10 Pro 19045 microsoft-ds (workgroup: CLINIC)")]
    P = lambda rows: [{"port": x, "service": y, "version": z} for x, y, z in rows]
    m.targets[a] = {"name": weak(s), "ping": False, "ttl": 127, "win": win, "vulns": {"ms17-010"}, "os": "Microsoft Windows 7 SP1", "ports": P(old),
                    "info": f"Service Info: Host: {weak(s)}; OS: Windows", "vuln_scripts": [("smb-vuln-ms17-010", 445, VULN)]}
    m.targets[b] = {"name": safe(s), "ping": False, "ttl": 127, "vulns": set(), "os": "Microsoft Windows 10", "ports": P(new), "info": f"Service Info: Host: {safe(s)}; OS: Windows"}


ROOM = exam(
    id="x-twin-clinics", title="Twin Clinics", day="Test, Day 9", minutes=60, build=build,
    summary="A clinic has two Windows computers, and an intruder has already been inside one of them. Find the weak one, get in the same way and trace what was left behind.",
    learn=["Comparing scan results", "Using Metasploit", "Windows password hashes", "Spotting a rogue account"],
    tasks=[
        Task("Two computers", "<p>The addresses you may test are listed in <code>scope.txt</code> on your attack box.</p>", [
            Q("weak", "One computer has a serious known flaw in its file sharing. What is that computer's name?", answer=weak, shape="CLINIC-***", points=15),
            Q("bulletin", "Which Microsoft security bulletin describes the flaw?", answer=["ms17-010", "ms17_010"], shape="MS**-***", points=10)]),
        Task("Get in", "<p>Use Metasploit to open a session on the weak computer.</p>", [
            Q("person", "Apart from the Windows defaults, one account is an ordinary user without administrator rights. What is its name?", answer=person, shape="Username", points=10),
            Q("rogue", "The intruder created an extra account with administrator rights. What is its name?", answer=rogue, shape="Username", points=15),
            Q("word", "What is the ordinary user's password?", answer=word, shape="Password", points=20)]),
        Task("Evidence", "<p>Search the computer's disk.</p>", [
            Q("trial", "What flag is in the ordinary user's research?", answer=flag("second_opinion"), shape="FLAG{...}", points=10),
            Q("dropped", "What flag is in the file the intruder left behind?", answer=flag("night_visitor"), shape="FLAG{...}", points=10),
            Q("worm", "Which ransomware spread around the world in May 2017 through this same flaw?", answer=["wannacry", "wanna cry", "wannacrypt", "wcry"], shape="********", points=10)]),
    ])
