from ..sim.shell import Host
from ..sim.vfs import VFS
from ..sim.web import StaffDesk
from .base import Q, Room, Task

P = "/srv/project/"


def build(m):
    s, fs = m.s, VFS()
    for u in ("alice", "bob", "carol"):
        fs.put(f"/home/{u}", owner=u)
    fs.put("/tmp", mode=0o1777)
    fs.put("/root", mode=0o700)
    fs.put("/etc/hostname", "fileserver\n")
    fs.put("/etc/passwd", "root:x:0:0:root:/root:/bin/bash\n" + "".join(f"{u}:x:{i}:{i}::/home/{u}:/bin/bash\n" for i, u in ((1001, "alice"), (1002, "bob"), (1003, "carol"))))
    fs.put("/etc/group", "root:x:0:\nalice:x:1001:\nbob:x:1002:\ncarol:x:1003:\nproject:x:2001:alice,bob\naudit:x:2002:carol\n")
    fs.put("/home/alice/diary.txt", f"Dear diary, nobody else can read this. I hope.\n{s.flag('dear_diary')}\n", "alice", mode=0o644)
    fs.put("/home/bob/todo.txt", "Ask Alice for edit access to plan.txt\n", "bob")
    fs.put("/home/carol/todo.txt", "Audit the project budget this week\n", "carol")
    fs.put("/srv/project", owner="alice", group="project", mode=0o2775)
    fs.put(P + "plan.txt", "Launch plan\n1. Finish the app\n2. Test it\n", "alice", "project", 0o644)
    fs.put(P + "budget.csv", "item,cost\nservers,40000\nsnacks,38000\n", "alice", "project", 0o640)
    fs.put(P + "salary.csv", "name,pay\nalice,private\nbob,private\n", "alice", "project", 0o640)
    fs.put(P + "reports", owner="alice", group="project", mode=0o2770)
    users = {"root": 0, "alice": 1001, "bob": 1002, "carol": 1003}
    m.hosts["fileserver"] = Host("fileserver", fs, {"root": ["root"], "alice": ["alice", "project"], "bob": ["bob", "project"], "carol": ["carol", "audit"]},
                                 users, {**users, "project": 2001, "audit": 2002}, {"alice": "alice123", "bob": "bob123", "carol": "carol123"},
                                 ip=m.ip, interfaces=[("eth0", m.ip)])
    m.logins += [{"label": u.title(), "host": "fileserver", "user": u} for u in ("alice", "bob", "carol")]
    m.sites[m.ip] = StaffDesk(s)
    m.home_url = f"http://{m.ip}/"


def get(m, path):
    h = m.hosts["fileserver"]
    n = h.fs.peek(path)
    can = lambda u, want: bool(n) and n.allows(h.cred(u), want)
    return n, can


GONE = (False, "The file is missing. Stop and start the machine to get it back.")


def check_diary(m):
    n, can = get(m, "/home/alice/diary.txt")
    if not n: return GONE
    if not can("alice", 4): return False, "Now Alice cannot read her own diary either."
    if can("bob", 4): return False, "Bob can still read the diary."
    if can("carol", 4) or n.mode & 0o077: return False, "Someone other than Alice still has a permission on the diary."
    return True, "Only Alice can open it now."


def check_plan(m):
    n, can = get(m, P + "plan.txt")
    if not n: return GONE
    if not can("bob", 6): return False, "Bob still cannot both read and write plan.txt."
    if can("carol", 4): return False, "Carol can still read plan.txt."
    if n.mode & 7: return False, "Others still have a permission on plan.txt."
    if n.group != "project": return False, "Keep the file in the project group."
    return True, "Bob can edit it and Carol is shut out."


def check_budget(m):
    n, can = get(m, P + "budget.csv")
    if not n: return GONE
    if n.mode & 7: return False, "That lets everyone in. Carol should be the only addition."
    if "carol" not in n.acl_u or not can("carol", 4): return False, "Carol still has no read entry of her own."
    if can("carol", 2): return False, "Carol can change the budget. An auditor should only read it."
    if not can("bob", 4): return False, "Bob has lost access. The project group must still be able to read."
    return True, "Carol can read it, and nothing changed for anyone else."


def check_salary(m):
    n, can = get(m, P + "salary.csv")
    if not n: return GONE
    if can("bob", 4): return False, "Bob can still read salary.csv."
    if n.group != "project" or not (n.mode >> 3 & 4) or (n.mask is not None and not n.mask & 4):
        return False, "The rest of the project group has lost access too. Block only Bob."
    if can("carol", 4): return False, "Carol should not be able to read this file."
    return True, "Bob is blocked even though his group is allowed."


def check_default(m):
    n, _ = get(m, P + "reports")
    if not n: return GONE
    if not n.default or not n.default["un"].get("carol", 0) & 4: return False, "The reports folder has no default entry that lets Carol read."
    if n.default["un"]["carol"] & 2: return False, "The default entry also lets Carol write. Give her read only."
    if not any(c.kind == "f" and c.acl_u.get("carol", 0) & 4 for c in n.children.values()):
        return False, "The rule is set. Now create a new file inside reports as Alice and check again."
    if not n.acl_u.get("carol", 0) & 1: return False, "The new file is fine, but Carol cannot enter the folder. Give her rx on reports itself."
    return True, "New files now let Carol in automatically."


ROOM = Room(
    id="alice-bob", title="Alice, Bob and the Locked Drawer", day="Day 3", level="Easy", minutes=75,
    summary="Alice shares a server with Bob and Carol. Decide who may read, write or open each file, first with chmod and then with access control lists.",
    learn=["Linux permissions", "ACLs with setfacl", "access control models", "finding IDOR bugs"], build=build,
    tasks=[
        Task("Read the labels", """
<p>Alice leads a project. Bob is on her team. Carol is an auditor from another department. All three use the same server, and you can be any of them: the buttons above the terminal open a shell as Alice, Bob or Carol.</p>
<p>Start as Alice and look at the project folder:</p>
<pre class=cmd>ls -l /srv/project</pre>
<p>The first column is the label on each file. Take <code>-rw-r-----</code>. After the first dash it has three groups of three:</p>
<table><tr><td><code>rw-</code><td>the <b>owner</b> can read and write<tr><td><code>r--</code><td>the <b>group</b> can read<tr><td><code>---</code><td><b>others</b> get nothing</table>
<p>Each group is also a number. Read is 4, write is 2 and execute is 1, so <code>rw-</code> is 6 and <code>r--</code> is 4.</p>
<p>See who is in which group with <code>id alice</code>, <code>id bob</code> and <code>id carol</code>.</p>""", [
            Q("owner", "Who owns budget.csv?", answer="alice", shape="*****", hint="It is the third column of `ls -l`."),
            Q("octal", "What is `-rw-r-----` as a three-digit number?", answer=["640", "0640"], shape="***", hint="`rw-` is 4+2. `r--` is 4. `---` is 0."),
            Q("denied", "Open a shell as Carol and run `cat /srv/project/budget.csv`. What error do you get?", answer=["permission denied", "cat: /srv/project/budget.csv: permission denied"], shape="********** ******", hint="Carol is not the owner and not in the project group, so she counts as others.")]),
        Task("The open diary", """
<p>Alice keeps a diary in her home folder and believes it is private. Check her belief as Bob:</p>
<pre class=cmd>cat /home/alice/diary.txt</pre>
<p>Then go back to Alice and fix it. <code>chmod</code> changes the label, either with numbers or with letters:</p>
<pre class=cmd>chmod 640 somefile</pre>
<pre class=cmd>chmod o-r somefile</pre>
<p>Choose the number that lets only the owner read and write.</p>""", [
            Q("diary", "What flag did Bob find in the diary?", answer=lambda s: s.flag("dear_diary"), shape="FLAG{...}"),
            Q("diaryfix", "As Alice, change diary.txt so that only she can read and write it.", kind="check", check=check_diary, points=15, hint="Owner rw is 6, group 0, others 0.")]),
        Task("Sharing with a group", """
<p>Bob needs to edit <code>/srv/project/plan.txt</code>. Right now he can only read it, and so can everybody else on the server.</p>
<p>The file already belongs to the <code>project</code> group, and Bob is a member. Change the label so that the group can read and write and others get nothing. Only the owner of a file can change its label, so do this as Alice.</p>
<p>Then test it as Bob:</p>
<pre class=cmd>echo '3. Celebrate' &gt;&gt; /srv/project/plan.txt</pre>""", [
            Q("plan", "Let the project group edit plan.txt and shut everyone else out.", kind="check", check=check_plan, points=15, hint="chmod with 6 for the owner, 6 for the group and 0 for others."),
            Q("whochmod", "Bob tries `chmod 777` on plan.txt. What happens?", kind="choice", answer="It fails, because only the owner or root can change permissions",
              options=["It works, because he can write to the file", "It fails, because only the owner or root can change permissions", "It works, because he is in the group"], hint="Try it as Bob.")]),
        Task("Access control lists", """
<p>Carol must read <code>budget.csv</code> for her audit. With plain permissions you would have to add her to the project group, which opens every other file too, or let the whole world in.</p>
<p>An access control list, or ACL, solves this by adding an entry for one named person:</p>
<pre class=cmd>setfacl -m u:carol:r /srv/project/budget.csv</pre>
<pre class=cmd>getfacl /srv/project/budget.csv</pre>
<p>It can also keep one person out. An entry for a named user is checked before the group, so a user with <code>---</code> is blocked even if the group is allowed.</p>
<p>The <b>mask</b> in the getfacl output is the upper limit for every named user and group. If it cuts an entry down, getfacl shows what is left beside it.</p>""", [
            Q("budget", "Give Carol read-only access to budget.csv with an ACL.", kind="check", check=check_budget, points=15, hint="Run the setfacl line above as Alice."),
            Q("plus", "Run `ls -l` on budget.csv again. Which character now appears at the end of the permissions?", answer=["+", "plus"], shape="*", hint="It tells you there is an ACL."),
            Q("salary", "Bob must not read salary.csv, but the rest of the project group still should. Block only Bob.", kind="check", check=check_salary, points=20, hint="`setfacl -m u:bob:---` and the file name."),
            Q("effective", "As Alice, run `setfacl -m m::r` on plan.txt, then `getfacl`. Which word marks the group's reduced permission?", answer=["effective", "#effective", "#effective:r--"], shape="*********", hint="Look at the right side of the group line.")]),
        Task("Rules for files that do not exist yet", """
<p>Alice adds a new report to <code>/srv/project/reports</code> every week and Carol has to read each one. Setting an ACL every Friday is easy to forget.</p>
<p>A <b>default ACL</b> on a folder is copied onto every new file made inside it. The <code>-d</code> option sets it:</p>
<pre class=cmd>setfacl -d -m u:carol:r /srv/project/reports</pre>
<p>The default only affects new files. Carol also needs to enter the folder itself, and entering a folder takes <code>x</code>:</p>
<pre class=cmd>setfacl -m u:carol:rx /srv/project/reports</pre>
<p>Now create a report as Alice and read it as Carol.</p>""", [
            Q("default", "Set up the folder so that every new report is readable by Carol, then create one report.", kind="check", check=check_default, points=20, hint="Run both setfacl lines as Alice, then `echo 'week 1' > /srv/project/reports/week1.txt`")]),
        Task("Design the policy", """
<p>Before touching any command, security people write down who may do what. The result is an <b>access control matrix</b>. Read this policy and give each person only what it says:</p>
<ul><li>Alice sets the exam. She reads and writes the question paper.</li>
<li>Bob is a student. He can read the marks but not change them.</li>
<li>Carol is the exam controller. She reads the question paper without changing it, and she enters the marks, so she reads and writes them.</li>
<li>Everyone can read the notice. Only Carol can also change it.</li></ul>
<p>If the policy does not give someone access, the answer is none. That is the principle of least privilege.</p>""", [
            Q("matrix", "Fill in the matrix.", kind="matrix", points=20, rows=["Alice", "Bob", "Carol"], cols=["Question paper", "Marks", "Notice"], options=["none", "read", "read and write"], button="Check matrix",
              answer={"0,0": "read and write", "0,1": "none", "0,2": "read", "1,0": "none", "1,1": "read", "1,2": "read", "2,0": "read", "2,1": "read and write", "2,2": "read and write"}, hint="The policy never mentions Alice and the marks together."),
            Q("dac", "On Linux the owner of a file decides who may use it. Which model is that?", kind="choice", answer="Discretionary access control (DAC)",
              options=["Discretionary access control (DAC)", "Mandatory access control (MAC)", "Role-based access control (RBAC)"], hint="It is at the owner's discretion."),
            Q("rbac", "A college gives rights to the job, such as examiner or librarian, and people get them with the job. Which model is that?", kind="choice", answer="Role-based access control (RBAC)",
              options=["Discretionary access control (DAC)", "Mandatory access control (MAC)", "Role-based access control (RBAC)"])]),
        Task("The same mistake on a website", """
<p>Websites need access control too, and they often forget it. Open the <b>Browser</b> tab. It shows StaffDesk, where staff read their payslips. Log in as Bob with username <code>bob</code> and password <code>bob123</code>, and open his payslip.</p>
<p>Look at the address: it ends in <code>id=2041</code>. What happens if you ask for another number? This bug is called an insecure direct object reference, or IDOR. The site checks that you are logged in but not that the payslip is yours.</p>""", [
            Q("alicepay", "Alice joined just before Bob. What is her net pay?", answer=lambda s: [str(StaffDesk(s).slips[2040][3]), f"Rs {StaffDesk(s).slips[2040][3]}"], shape="Number", hint="Change the number in the address to 2040."),
            Q("director", "The director was the very first employee, and numbering began at 2001. What flag is on that payslip?", answer=lambda s: s.flag("someone_elses_payslip"), shape="FLAG{...}", points=15),
            Q("idorfix", "How should the developers fix it?", kind="choice", answer="Check on the server that the payslip belongs to the logged-in person",
              options=["Hide the number from the address bar", "Use longer payslip numbers", "Check on the server that the payslip belongs to the logged-in person", "Ask staff not to change the address"], hint="Anything the browser sends can be changed.")]),
    ])
