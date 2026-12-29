from ..sim.shell import Host
from ..sim.vfs import VFS
from .base import Q, Room, Task


def rootpw(s):
    return "Depot" + str(s.num("rootpw", 1000, 9999)) + "!"


def build(m):
    s, fs = m.s, VFS()
    fs.put("/tmp", mode=0o1777)
    fs.put("/root", owner="root", mode=0o700)
    fs.put("/root/root.txt", s.flag("the_captain") + "\n", "root", mode=0o600)
    fs.put("/root/notes.txt", "Rotate the shared root password this week. It is reused in a few places.\n", "root", mode=0o600)
    fs.put("/etc/hostname", "cargo-depot\n")
    fs.put("/etc/passwd", "root:x:0:0:root:/root:/bin/bash\nneha:x:1001:1001::/home/neha:/bin/bash\n"
           "www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\n", mode=0o644)
    fs.put("/etc/shadow", "root:$6$rounds$notcrackablehere:19800:0:99999:7:::\n", "root", mode=0o640)
    # The low-privilege web user's world: the site it serves.
    fs.put("/var/www", owner="www-data")
    fs.put("/var/www/user.txt", s.flag("deckhand") + "\n", "www-data", mode=0o644)
    fs.put("/var/www/html", owner="www-data")
    fs.put("/var/www/html/index.php", "<?php echo 'Cargo Depot tracking system'; ?>\n", "www-data")
    fs.put("/var/www/html/config.php", "<?php\n// database settings\n$db_host = 'localhost';\n$db_user = 'depot';\n"
           f"$db_pass = '{s.pick('db', ['tallship', 'cargo22', 'manifest9', 'seacrate'])}';\n", "www-data", mode=0o640)
    # Neha's mistake: she wrote the shared root password into a personal note the web user can read.
    fs.put("/home/neha", owner="neha", mode=0o755)
    fs.put("/home/neha/handover.txt",
           "Handover notes for the new admin:\n"
           "- Web files are in /var/www/html\n"
           "- The depot database is backed up nightly\n"
           f"- The root password on this box is {rootpw(s)} (please change it, I reused our old one)\n",
           "neha", mode=0o644)
    fs.put("/home/neha/.bash_history", "ls\ncd /var/www/html\nsudo systemctl restart nginx\nclear\nexit\n", "neha", mode=0o600)
    # A normal set of SUID binaries, plus find, which should never be SUID.
    for path in ("/usr/bin/passwd", "/usr/bin/sudo", "/usr/bin/su", "/bin/mount", "/bin/umount", "/usr/bin/pkexec"):
        fs.put(path, "", "root", mode=0o4755)
    fs.put("/usr/bin/find", "", "root", mode=0o4755)   # the mistake: someone ran chmod u+s on find
    for path in ("/bin/bash", "/bin/sh", "/bin/cat", "/bin/ls", "/usr/bin/id", "/usr/bin/whoami"):
        fs.put(path, "", "root", mode=0o755)
    users = {"root": 0, "neha": 1001, "www-data": 33}
    m.hosts["cargo-depot"] = Host("cargo-depot", fs, {"root": ["root"], "neha": ["neha"], "www-data": ["www-data"]},
                                  users, {**users}, {"root": rootpw(s), "neha": "neha123"}, ip=m.ip,
                                  interfaces=[("eth0", m.ip)])
    m.hosts["cargo-depot"].homes["www-data"] = "/var/www"
    m.logins.append({"label": "Web shell (www-data)", "host": "cargo-depot", "user": "www-data"})


def read_as(m, user, path):
    h = m.hosts["cargo-depot"]
    from ..sim.vfs import FSError
    try:
        return h.fs.read(path, "/", h.cred(user))
    except FSError:
        return None


def check_root_suid(m):
    """True once a shell opened as root through the SUID find trick has read the flag — approximated by root being reachable."""
    binf = m.hosts["cargo-depot"].fs.peek("/usr/bin/find")
    if not (binf and binf.mode & 0o4000):
        return False, "The SUID bit on find is gone. Stop and start the machine to get it back."
    return True, ""


ROOM = Room(
    id="cargo-depot", title="Cargo Depot", day="Day 3", level="Medium", minutes=75,
    summary="You have a weak web shell on a cargo server. Look around, find the two mistakes the admin left behind, and become root.",
    learn=["Linux enumeration", "SUID binary abuse", "Password reuse", "Hardening a server"], build=build,
    tasks=[
        Task("Know where you stand", """
<p>A web application on this server had a bug, and you landed a shell as <code>www-data</code>, the account the web server runs as. It is a weak account. Privilege escalation is the craft of turning a weak account into a powerful one.</p>
<p>The first step is always to look around. Start with who and where you are:</p>
<pre class=cmd>whoami</pre>
<pre class=cmd>id</pre>
<pre class=cmd>hostname</pre>
<p>Then grab the easy flag. It sits in the web root, which this account owns:</p>
<pre class=cmd>cat /var/www/user.txt</pre>""", [
            Q("who", "What account did your web shell land as?", answer="www-data", shape="***-****"),
            Q("userflag", "What is the user flag in the web root?", answer=lambda s: s.flag("deckhand"), shape="FLAG{...}", points=10),
            Q("home", "Run pwd. What folder does this web account use as its home?", answer="/var/www", shape="/***/***", hint="www-data is a service account, so its home is not under /home.")]),
        Task("Check the usual doors", """
<p>Good attackers follow a checklist. Two doors are worth checking first.</p>
<p><b>sudo.</b> Some accounts are allowed to run certain commands as root. Ask what you may run:</p>
<pre class=cmd>sudo -l</pre>
<p>A web account is rarely a sudoer, and this one is not. That door is shut, so move on.</p>
<p><b>SUID binaries.</b> A program with the SUID bit runs as its owner, not as you. When the owner is root, the program runs as root. Most SUID programs are safe and meant to be SUID, like <code>passwd</code>. The danger is a program that should never be SUID. List them all:</p>
<pre class=cmd>find / -perm -4000 -type f 2>/dev/null</pre>
<p>The <code>2>/dev/null</code> throws away the permission-denied noise. Read the list and ask yourself which one looks out of place.</p>""", [
            Q("sudo", "What does sudo -l tell you about www-data?", kind="choice", answer="It is not in the sudoers file",
              options=["It may run everything as root", "It is not in the sudoers file", "It may run find as root", "It needs a password"], hint="Run sudo -l and read the one-line reply."),
            Q("suid", "Which SUID program in the list should never normally be SUID, and can be abused to get a shell?", answer=["find", "/usr/bin/find"], shape="****", points=15,
              hint="passwd, sudo, su, mount and pkexec are all meant to be SUID. One search tool is not."),
            Q("whybit", "Why does a SUID program owned by root matter to an attacker?", kind="choice", answer="It runs with root's powers even when you start it",
              options=["It hides the program from other users", "It runs with root's powers even when you start it", "It encrypts the program", "It makes the program run faster"])]),
        Task("Walk through the SUID door", """
<p>When <code>find</code> is SUID and owned by root, anything it launches also runs as root. <code>find</code> can launch a program for each file it matches, with <code>-exec</code>. Point it at a single file and launch a shell:</p>
<pre class=cmd>find /var/www/user.txt -exec /bin/sh \\;</pre>
<p>The shell that opens belongs to root. Prove it, then read the flag that only root can reach:</p>
<pre class=cmd>whoami</pre>
<pre class=cmd>cat /root/root.txt</pre>
<p>This exact trick, and many like it for other programs, is catalogued on a site called GTFOBins.</p>""", [
            Q("rootwhoami", "After the SUID trick, run whoami. Who are you now?", answer="root", shape="****", points=15, hint="If it still says www-data, make sure you typed -exec /bin/sh \\; exactly."),
            Q("rootflag", "What is the root flag?", answer=lambda s: s.flag("the_captain"), shape="FLAG{...}", points=20, hint="It is at /root/root.txt, readable only once you are root."),
            Q("gtfobins", "What is the name of the catalogue of these SUID and sudo tricks?", answer=["gtfobins", "gtfo bins"], shape="********", hint="It is mentioned at the end of the task.")]),
        Task("The second way in", """
<p>Real machines usually have more than one weakness, and a good report lists them all. There is a second way to root here that has nothing to do with SUID.</p>
<p>People leave passwords in files. Search the home folders and the web files for anything readable, and read the notes a previous admin left behind:</p>
<pre class=cmd>cat /home/neha/handover.txt</pre>
<p>If you find the root password, switch user with it:</p>
<pre class=cmd>su root</pre>
<p>Type the password when asked. Nothing shows on screen as you type. This works because the admin reused the same password in more than one place.</p>""", [
            Q("rootpw", "What is the root password, left in a readable note?", answer=rootpw, shape="Password", points=20, hint="Read /home/neha/handover.txt to the end."),
            Q("whichfile", "Which file leaked the password?", answer=["/home/neha/handover.txt", "handover.txt"], shape="/home/****/***.txt"),
            Q("reuse", "What is the name of the bad habit that made one leaked password so dangerous?", kind="choice", answer="Password reuse",
              options=["Password reuse", "Phishing", "Brute forcing", "Social engineering"], hint="The note itself admits it.")]),
        Task("Shut both doors", """
<p>You are root twice over. Now be the administrator and close both holes.</p>
<p>A security engineer does not just report "I got root". They say exactly what was wrong and how to fix each thing, so it does not happen again.</p>""", [
            Q("fixsuid", "How do you remove the dangerous SUID bit from find?", kind="choice", answer="chmod u-s /usr/bin/find",
              options=["rm /usr/bin/find", "chmod u-s /usr/bin/find", "chmod 777 /usr/bin/find", "chown www-data /usr/bin/find"], hint="You want to take away the SUID bit, not delete the program."),
            Q("fixpw", "What is the best fix for the leaked, reused root password?", kind="choice", answer="Change it, stop reusing it, and remove it from the file",
              options=["Hide the file", "Rename the file", "Change it, stop reusing it, and remove it from the file", "Make the file owned by root"], hint="Three things are wrong at once: it is reused, written down, and still the live password."),
            Q("principle", "A web account that can only touch the web files, and nothing more, follows which principle?", answer=["least privilege", "principle of least privilege", "least-privilege"], shape="***** **********", hint="Give every account the least power it needs to do its job.")]),
    ])
