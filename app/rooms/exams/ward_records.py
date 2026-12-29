"""Test room for Alice, Bob and the Locked Drawer."""
from ...sim.exam_sites import MediBill
from .kit import Q, Task, exam, flag, linux, verdict

W = "/srv/ward/"
MODES = [0o640, 0o750, 0o664, 0o604, 0o754, 0o460]
roster = lambda s: s.pick("roster", MODES)


def build(m):
    s = m.s
    h = linux("ward-server", m.ip, {"meera": 1001, "dev": 1002, "tara": 1003}, {"meera": "meera123", "dev": "dev123", "tara": "tara123"},
              {"ward": (2001, ["meera", "dev"]), "accounts": (2002, ["tara"])})
    fs = h.fs
    fs.put("/home/meera/notes.txt", f"Draft complaint about the canteen. Private.\n{s.flag('left_open')}\n", "meera", mode=0o644)
    fs.put(W[:-1], owner="meera", group="ward", mode=0o2775)
    fs.put(W + "roster.txt", "Mon: Dev\nTue: Meera\n", "meera", "ward", roster(s))
    fs.put(W + "charts.csv", "bed,temperature\n4,38.1\n7,36.9\n", "meera", "ward", 0o644)
    fs.put(W + "medicines.csv", "item,cost\nsaline,1200\ngloves,800\n", "meera", "ward", 0o640)
    fs.put(W + "counselling.txt", "Confidential session notes\n", "meera", "ward", 0o640)
    fs.put(W + "scans", owner="meera", group="ward", mode=0o2770)
    m.hosts["ward"] = h
    m.logins += [{"label": f"{u.title()} ({job})", "host": "ward", "user": u} for u, job in (("meera", "doctor"), ("dev", "nurse"), ("tara", "accounts"))]
    m.sites[m.ip] = MediBill(s)
    m.home_url = f"http://{m.ip}/"


def look(m, path):
    h = m.hosts["ward"]
    n = h.fs.peek(path)
    return n, lambda u, want: bool(n) and n.allows(h.cred(u), want)


@verdict
def notes(m):
    n, can = look(m, "/home/meera/notes.txt")
    return bool(n) and can("meera", 6) and not n.mode & 0o077 and not can("dev", 4) and not can("tara", 4)


@verdict
def charts(m):
    n, can = look(m, W + "charts.csv")
    return bool(n) and can("meera", 6) and can("dev", 6) and not n.mode & 7 and n.group == "ward" and not can("tara", 4)


@verdict
def medicines(m):
    n, can = look(m, W + "medicines.csv")
    return bool(n) and not n.mode & 7 and "tara" in n.acl_u and can("tara", 4) and not can("tara", 2) and can("dev", 4) and not can("dev", 2)


@verdict
def counselling(m):
    n, can = look(m, W + "counselling.txt")
    return bool(n) and can("meera", 6) and not can("dev", 4) and not can("tara", 4) and n.group == "ward" and bool(n.mode >> 3 & 4) and (n.mask is None or bool(n.mask & 4))


@verdict
def scans(m):
    n, _ = look(m, W + "scans")
    return (bool(n and n.default) and n.default["un"].get("tara", 0) & 6 == 4 and n.acl_u.get("tara", 0) & 5 == 5
            and any(c.kind == "f" and c.acl_u.get("tara", 0) & 4 for c in n.children.values()) and not n.mode & 7)


ROOM = exam(
    id="x-ward-records", title="Ward Records", day="Test, Day 3", minutes=60, build=build,
    summary="A hospital ward shares one server between a doctor, a nurse and the accounts office. Put the right limits on every file, then test the billing website.",
    learn=["Linux permissions", "Access control lists", "Access control policy", "Insecure direct object references"],
    tasks=[
        Task("Permissions", "<p>Meera is a doctor and Dev is a nurse. Both are in the <code>ward</code> group. Tara works in accounts and is not. You can open a terminal as any of them. The shared files are in <code>/srv/ward</code>.</p>", [
            Q("octal", "What are the permissions of roster.txt as a three-digit number?", answer=lambda s: f"{roster(s):o}", shape="***", points=5),
            Q("open", "Meera thinks notes.txt in her home folder is private. Dev can read it. What flag does he find?", answer=flag("left_open"), shape="FLAG{...}", points=5),
            Q("notes", "Change that file so that only Meera can read and write it.", kind="check", check=notes, points=10),
            Q("charts", "The ward group must be able to read and write charts.csv. Everyone else must have no access.", kind="check", check=charts, points=10)]),
        Task("Named people", "<p>Do not change anyone's group membership, and do not give access to others.</p>", [
            Q("medicines", "Give Tara read-only access to medicines.csv. The ward group must keep the access it has now.", kind="check", check=medicines, points=10),
            Q("counselling", "Stop Dev from reading counselling.txt. The rest of the ward group must still be able to read it.", kind="check", check=counselling, points=10),
            Q("scans", "Every new file made in the folder scans must be readable by Tara automatically, but not writable. She must be able to open the folder. Set this up, then create one file there as Meera.", kind="check", check=scans, points=15)]),
        Task("Policy", """<p>Fill in the access matrix from this policy. Give nobody more than it says.</p>
<ul><li>The doctor writes prescriptions, and must be able to read them back.</li><li>The nurse reads prescriptions. She records vital signs, and reads and corrects them.</li>
<li>The accountant prepares bills, and must be able to read and change them. She has no access to medical data.</li><li>The doctor can look at vital signs but not change them.</li></ul>""", [
            Q("matrix", "Fill in the matrix.", kind="matrix", points=10, rows=["Doctor", "Nurse", "Accountant"], cols=["Prescriptions", "Vital signs", "Bills"], options=["none", "read", "read and write"], button="Check matrix",
              answer={"0,0": "read and write", "0,1": "read", "0,2": "none", "1,0": "read", "1,1": "read and write", "1,2": "none", "2,0": "none", "2,1": "none", "2,2": "read and write"}),
            Q("model", "The hospital now gives rights to jobs, and staff receive them with the job. What is this access control model called? Give the abbreviation or the full name.", answer=["rbac", "role-based access control", "role based access control", "role-based access control (rbac)"], shape="Name", points=5)]),
        Task("The billing website", "<p>Patients see their bills in the <b>Browser</b> tab. Log in as the patient Ravi with <code>ravi</code> and <code>ravi123</code>. Bills are numbered in the order they were made, and the first was 7001.</p>", [
            Q("kabir", "Kabir Ghosh was billed immediately after Ravi. What is his total, in rupees?", answer=lambda s: [str(MediBill.next_total(s)), f"Rs {MediBill.next_total(s)}"], shape="Number", points=10),
            Q("first", "What flag is in the office note on the very first bill?", answer=flag("bill_number_one"), shape="FLAG{...}", points=5),
            Q("bug", "What is this type of weakness called?", answer=["idor", "insecure direct object reference", "insecure direct object references", "broken access control"], shape="Name or abbreviation", points=5)]),
    ])
