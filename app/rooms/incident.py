import hashlib

from ..sim.shell import Host
from ..sim.vfs import VFS
from .base import Q, Room, Task

# A fixed, inert stand-in for a downloaded file. It is never run; the student only inspects it.
SAMPLE = "This file pretends to be a scanned invoice but is really a program. (practice sample, inert)\n"
SAMPLE_HASH = hashlib.sha256(SAMPLE.encode()).hexdigest()
CLEAN = "Genuine purchase order, PDF text.\n"
CLEAN_HASH = hashlib.sha256(CLEAN.encode()).hexdigest()


def attacker_ip(s):
    return f"45.{s.num('o1', 11, 240)}.{s.num('o2', 11, 240)}.{s.num('o3', 11, 240)}"


def fail_count(s):
    return s.num("fails", 18, 55)


def compromised(s):
    return s.pick("acct", ["backupadmin", "svc_backup", "deploy_bot", "jenkins"])


def phish_domain(s):
    return s.pick("dom", ["depot-it-support.com", "dep0t-mail.com", "depot-secure.net", "mail-depot.co"])


def build(m):
    s = m.s
    fs = VFS()
    fs.put("/home/analyst", owner="analyst")
    c = "/home/analyst/case/"
    fs.put(c, owner="analyst")
    # 1. the phishing email, saved as a .eml file
    dom = phish_domain(s)
    fs.put(c + "suspicious.eml",
           "From: IT Helpdesk <support@" + dom + ">\n"
           "Reply-To: no-reply@" + dom + "\n"
           "To: staff@depot.local\n"
           "Subject: URGENT: your mailbox will be CLOSED within 24 hours\n"
           "Date: Mon, 03 Nov 2025 02:14:11 +0000\n\n"
           "Dear user,\n\n"
           "Our records show your mailbox is over quota and will be permanently closed within 24 hours.\n"
           "To keep your account active you MUST verify your password immediately.\n\n"
           "Verify now: https://mail.depot.local/verify\n"
           "  (the real link behind that text is: http://" + dom + "/login/verify.php)\n\n"
           "Failure to act will result in permanent loss of all email.\n\n"
           "IT Helpdesk\n", "analyst")
    # 2. two downloaded files and a threat-intelligence list of known-bad hashes
    fs.put(c + "downloads", owner="analyst")
    fs.put(c + "downloads/invoice_scan.pdf.exe", SAMPLE, "analyst")
    fs.put(c + "downloads/purchase_order.pdf", CLEAN, "analyst")
    fs.put(c + "threat-intel.csv",
           "sha256,verdict,family\n"
           f"{SAMPLE_HASH},malicious,DepotLocker\n"
           "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855,malicious,TestEmpty\n"
           "aaaa1111bbbb2222cccc3333dddd4444eeee5555ffff6666aaaa7777bbbb8888,malicious,Generic\n", "analyst")
    # 3. the authentication log of the break-in
    aip, fails, acct = attacker_ip(s), fail_count(s), compromised(s)
    names = ["admin", "root", "test", "oracle", "postgres", "ubuntu", "git", acct]
    lines = []
    for k in range(fails):
        u = names[k % len(names)]
        lines.append(f"Nov  3 02:1{k % 6}:{10 + k % 49:02d} depot sshd[{2000 + k}]: Failed password for {'invalid user ' if u not in ('root', acct) else ''}{u} from {aip} port {40000 + k} ssh2")
    lines.append(f"Nov  3 02:59:02 depot sshd[2600]: Accepted password for {acct} from {aip} port 44122 ssh2")
    lines.append(f"Nov  3 02:59:05 depot sudo: {acct} : TTY=pts/0 ; PWD=/home/{acct} ; USER=root ; COMMAND=/bin/bash")
    fs.put(c + "auth.log", "\n".join(lines) + "\n", "analyst", mode=0o644)
    # 4. the ransomware aftermath: renamed files and a ransom note
    fs.put(c + "fileshare", owner="analyst")
    for name in ("q3-report", "payroll", "contracts", "backup-plan"):
        fs.put(c + f"fileshare/{name}.xlsx.locked", "(encrypted by the attacker)\n", "analyst")
    fs.put(c + "fileshare/README_RESTORE_FILES.txt",
           "YOUR FILES HAVE BEEN ENCRYPTED\n\n"
           "All your important files are locked. To get them back, pay 0.5 BTC within 72 hours.\n"
           f"Your campaign ID: {s.flag('patient_zero')}\n"
           "Do not contact the police. Do not try to restore files yourself.\n", "analyst")
    fs.put("/etc/hostname", "soc-workstation\n")
    fs.put("/etc/passwd", "root:x:0:0:root:/root:/bin/bash\nanalyst:x:1000:1000::/home/analyst:/bin/bash\n")
    fs.put("/root", owner="root", mode=0o700)
    users = {"root": 0, "analyst": 1000}
    m.hosts["soc"] = Host("soc-workstation", fs, {"root": ["root"], "analyst": ["analyst"]}, users, {**users},
                          ip=m.ip, interfaces=[("eth0", m.ip)])
    m.logins.append({"label": "Analyst workstation", "host": "soc", "user": "analyst"})


ROOM = Room(
    id="the-incident", title="The Incident", day="Days 11 and 12", level="Medium", minutes=90,
    summary="A staff member clicked a link, and the next morning the file share was encrypted. You are the analyst. Read the email, check the file, follow the logs, and work out exactly what happened. Nothing here attacks anyone; you investigate.",
    learn=["Spotting phishing", "Checking a file against threat intelligence", "Reading logs to trace an attacker", "Responding to ransomware"], build=build,
    tasks=[
        Task("Read the email that started it", """
<p>Open the <b>Analyst workstation</b> terminal and go to the case folder:</p>
<pre class=cmd>cd case</pre>
<pre class=cmd>ls</pre>
<p>A staff member reported a strange email before the trouble began. Read it:</p>
<pre class=cmd>cat suspicious.eml</pre>
<p>Attackers rely on three tricks: a sense of <b>urgency</b>, a sender address that only <i>looks</i> official, and a link whose visible text hides where it really goes. Study the headers and the link.</p>""", [
            Q("sender", "What is the real domain the email was sent from? (after the @ in the From address)", answer=phish_domain, shape="Domain", points=15, hint="Read the From: line. It is not depot.local."),
            Q("mismatch", "The link text says https://mail.depot.local but it really goes somewhere else. What is this trick called?", kind="choice",
              answer="A disguised or spoofed link", options=["A redirect error", "A disguised or spoofed link", "A broken certificate"], hint="The visible text and the real destination do not match."),
            Q("action", "What should the staff member have done with this email?", kind="choice", answer="Not click anything and report it to IT",
              options=["Click the link quickly before the 24 hours ran out", "Reply asking if it is real", "Not click anything and report it to IT", "Forward it to all colleagues"], hint="Urgency is the pressure that makes people skip thinking."),
        ]),
        Task("Check the file they downloaded", """
<p>The email led the user to download a file. It is in <code>downloads</code>. First, notice the name:</p>
<pre class=cmd>ls downloads</pre>
<p>One file is called <code>invoice_scan.pdf.exe</code>. That double extension is a classic disguise: it looks like a PDF but ends in <code>.exe</code>, so it is a program.</p>
<p>You never run an unknown file. Instead you fingerprint it and look the fingerprint up. Compute its SHA-256, then search the threat-intelligence list for that hash:</p>
<pre class=cmd>sha256sum downloads/invoice_scan.pdf.exe</pre>
<pre class=cmd>cat threat-intel.csv</pre>
<p>You can search the list directly with the hash:</p>
<pre class=cmd>grep &lt;paste the hash here&gt; threat-intel.csv</pre>""", [
            Q("verdict", "Is the downloaded invoice file known to be malicious?", kind="choice", answer="Yes, its hash is on the known-bad list",
              options=["No, it is a normal PDF", "Yes, its hash is on the known-bad list", "There is no way to tell"], points=15, hint="Compare the sha256sum output against the hashes in threat-intel.csv."),
            Q("family", "What malware family does the threat-intel list name for that hash?", answer="DepotLocker", shape="**********", points=10, hint="It is the third column on the matching line."),
            Q("doubleext", "Why is the name invoice_scan.pdf.exe a warning sign on its own?", kind="choice", answer="The real extension is .exe, so it is a program disguised as a PDF",
              options=["PDFs cannot be scanned", "The real extension is .exe, so it is a program disguised as a PDF", "The name is too long"]),
        ]),
        Task("Trace the break-in", """
<p>Once the attacker had a foothold, they went after the servers over SSH. The authentication log recorded every attempt. Find the attacker.</p>
<p>Failed logins look like <code>Failed password</code>. Count how many came, and from which address. <code>grep</code> finds lines, and <code>wc -l</code> counts them:</p>
<pre class=cmd>grep "Failed password" auth.log | wc -l</pre>
<pre class=cmd>grep "Failed password" auth.log</pre>
<p>Then find the one that finally worked:</p>
<pre class=cmd>grep "Accepted password" auth.log</pre>""", [
            Q("attackerip", "What is the attacker's IP address?", answer=attacker_ip, shape="45.x.x.x", points=15, hint="Every failed and accepted line ends with the same source IP."),
            Q("fails", "How many failed password attempts were there?", answer=lambda s: str(fail_count(s)), shape="Number", points=15, hint='grep "Failed password" auth.log | wc -l'),
            Q("account", "Which account did the attacker finally log in as?", answer=compromised, shape="Username", points=15, hint="Read the Accepted password line."),
            Q("brute", "Many failed logins from one address, then a success, is the sign of which attack?", answer=["brute force", "brute-force", "password guessing", "bruteforce"], shape="***** *****", hint="Trying password after password until one works."),
        ]),
        Task("Assess the ransomware and respond", """
<p>By morning the file share was encrypted. Look at it:</p>
<pre class=cmd>ls fileshare</pre>
<p>Every file now ends in <code>.locked</code>, and the attacker left a note. Read it:</p>
<pre class=cmd>cat fileshare/README_RESTORE_FILES.txt</pre>
<p>The note carries a campaign ID, which is your flag. Then think about the response.</p>""", [
            Q("note", "What is the exact filename of the ransom note?", answer=["README_RESTORE_FILES.txt", "readme_restore_files.txt"], shape="README_***.txt", hint="ls fileshare shows it among the .locked files."),
            Q("campaign", "What is the campaign ID from the ransom note?", answer=lambda s: s.flag("patient_zero"), shape="FLAG{...}", points=15),
            Q("pay", "Should the organisation pay the ransom?", kind="choice", answer="No; paying funds crime and does not guarantee recovery. Restore from backups",
              options=["Yes, pay immediately", "No; paying funds crime and does not guarantee recovery. Restore from backups", "Pay half and negotiate"], hint="What do clean, tested backups make possible?"),
            Q("prevent", "Which set of measures would best have prevented this whole incident?", kind="choice",
              answer="Staff training, multi-factor authentication, patching, and offline backups",
              options=["A louder antivirus sound", "Staff training, multi-factor authentication, patching, and offline backups", "Changing the company name", "Paying for insurance only"], points=10,
              hint="It started with a click and ended with no backups. Address both ends."),
        ]),
    ])
