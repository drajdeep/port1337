from ..sim.web import Bookshop
from .base import Q, Room, Task
from .common import add_attackbox


def build(m):
    add_attackbox(m)
    m.sites[m.ip] = Bookshop(m.s)
    m.targets[m.ip] = {"name": "paperback", "ping": True, "ttl": 63, "vulns": set(), "os": "Linux 5.4 - 6.8",
                       "ports": [{"port": 80, "service": "http", "version": "nginx"}]}
    m.home_url = f"http://{m.ip}/"


FIXES = {"blacklist": "Delete the words OR, UNION and -- from whatever the user types", "hide": "Hide the database errors and the SQL from visitors",
         "param": "Send the SQL and the user's text separately, using ? placeholders"}


def apply_fix(m, value):
    site = m.sites[m.ip]
    key = next((k for k, v in FIXES.items() if v == value), None)
    if not key:
        return False, "Choose a fix first."
    site.patch = key
    report = site.attack_report()
    broken = [name for name, got in report if got]
    if not site.works():
        return False, "The shop itself stopped working."
    if broken:
        return False, "The fix is live, but these attacks still work: " + "; ".join(broken).lower() + "."
    return True, "All four attacks failed, and the shop still works. Try your old payloads in the browser."


ROOM = Room(
    id="paperback-lane", title="Paperback Lane", day="Day 5", level="Medium", minutes=90,
    summary="A small bookshop glues whatever you type straight into its database queries. Log in without a password, read hidden tables, then fix the code.",
    learn=["Login bypass", "UNION attacks", "blind SQL injection", "parameterised queries"], build=build,
    tasks=[
        Task("Break the search box", """
<p>Open the <b>Browser</b> tab to visit the bookshop, and search for <code>Godan</code>. Under the results the shop shows <b>What the server ran</b>. Real sites do not show this. It is here so you can see what your typing does.</p>
<p>The shop builds its query by gluing your text between two quote marks:</p>
<pre>... WHERE released = 1 AND title LIKE '%Godan%'</pre>
<p>So what if your text contains a quote mark? Search for a single one:</p>
<pre class=cmd>'</pre>
<p>The query breaks, because your quote closed the text too early. If a site breaks like this, your typing has become part of its code. That is SQL injection.</p>""", [
            Q("engine", "Which database does the error message name?", answer="sqlite", shape="******", hint="Search for one single quote and read the red line."),
            Q("hidden", "Search for `' OR 1=1--` and find the book that has not been released. What is its title?", answer=["the monsoon ledger", "monsoon ledger"], shape="*** ******* ******", points=15, hint="It is the last row. The `--` turns the rest of the query into a comment.")]),
        Task("Log in without a password", """
<p>The login page runs this query and lets you in if it returns a row:</p>
<pre>SELECT id, username, role FROM users
WHERE username = 'YOU' AND password = 'HASH'</pre>
<p>Put this in the username box with anything as the password:</p>
<pre class=cmd>' OR 1=1--</pre>
<p>Everything after <code>--</code> is ignored, so the password is never checked. The query returns every user and the site logs you in as the first one.</p>
<p>That is not the account you want. Log out and change the username so that it picks <code>admin</code> and ignores the rest.</p>""", [
            Q("first", "Who are you logged in as after using `' OR 1=1--`?", answer="ravi", shape="****"),
            Q("admin", "Log in as admin. What is the shop safe code on the account page?", answer=lambda s: s.flag("front_door"), shape="FLAG{...}", points=20, hint="Close the quote straight after the name admin, then comment out the rest.")]),
        Task("Read other tables", """
<p>The search page shows rows from <code>books</code>. <code>UNION</code> glues a second result underneath, from any table you like. Both halves need the same number of columns, so find that number first. Raise it until you get an error:</p>
<pre class=cmd>' ORDER BY 1--</pre>
<p>Say the answer is N. SQLite keeps a list of its tables in <code>sqlite_master</code>. This works for N columns when you fill the spare ones with numbers:</p>
<pre class=cmd>' UNION SELECT 1, name, sql, 4 FROM sqlite_master--</pre>
<p>The <code>sql</code> column shows the columns in each table. Now write your own UNION to read the table that looks interesting.</p>""", [
            Q("cols", "How many columns does the search query return?", answer=["4", "four"], shape="Number", hint="`ORDER BY 4` works. Does `ORDER BY 5`?"),
            Q("table", "Which table is not about books or users?", answer="back_office", shape="****_******", hint="Read the Title column of the sqlite_master results."),
            Q("union", "What flag is stored in that table?", answer=lambda s: s.flag("union_jack"), shape="FLAG{...}", points=20, hint="Its columns are id and note. Put note where the title goes.")]),
        Task("Steal and crack a password", """
<p>Use UNION again to read <code>username</code> and <code>password</code> from the <code>users</code> table. The passwords are MD5 hashes. MD5 is fast, which makes it a poor choice: an attacker can try a long list of guesses in seconds.</p>
<p>In the terminal, save the librarian's hash and crack it:</p>
<pre class=cmd>echo 'librarian:paste_hash_here' &gt; hash.txt</pre>
<pre class=cmd>john --format=raw-md5 --wordlist=/usr/share/wordlists/rockyou.txt hash.txt</pre>""", [
            Q("libpw", "What is the librarian's password?", answer=lambda s: Bookshop.staff_password(s), shape="Password", points=20, hint="`' UNION SELECT id, username, password, role FROM users--`"),
            Q("md5", "What should the shop use to store passwords?", kind="choice", answer="A slow, salted hash such as bcrypt or Argon2",
              options=["MD5, applied twice", "Plain text in a hidden table", "A slow, salted hash such as bcrypt or Argon2", "Base64"], hint="Slow for an attacker to guess, and different for each user.")]),
        Task("Attack without seeing anything", """
<p>The <b>Stock check</b> page uses a separate database and shows only two answers: In stock or Not in stock. You can still get data out, one yes-or-no question at a time. This is blind SQL injection.</p>
<p>Book 1 is in stock, so this stays in stock because 1=1 is true:</p>
<pre class=cmd>1 AND 1=1</pre>
<p>And this does not, because 1=2 is false:</p>
<pre class=cmd>1 AND 1=2</pre>
<p>That database has a table called <code>settings</code> with a row named <code>safe_pin</code>. Ask about its first digit:</p>
<pre class=cmd>1 AND (SELECT substr(value,1,1) FROM settings WHERE name='safe_pin')='5'</pre>
<p>Use <code>&gt;</code> instead of <code>=</code> to halve the possibilities each time. Then move on to the next digit with <code>substr(value,2,1)</code>.</p>""", [
            Q("len", "How many digits does the PIN have?", answer=["4", "four"], shape="Number", hint="`1 AND (SELECT length(value) FROM settings WHERE name='safe_pin')=3`"),
            Q("pin", "What is the PIN?", answer=Bookshop.pin, shape="****", points=30, hint="With `>` you need about four questions for each digit.")]),
        Task("Fix the shop", """
<p>Now be the developer. Three fixes have been suggested. Choose one to put it live on your copy of the shop. The room then attacks the site for real and reports what still gets through.</p>
<p>You can apply as many as you like, and you can test each one yourself in the browser.</p>""", [
            Q("fix", "Choose the fix that stops every attack.", kind="patch", check=apply_fix, options=list(FIXES.values()), button="Apply fix and attack", points=25, hint="The safest code never mixes user text into the SQL at all."),
            Q("why", "Why does that fix work?", kind="choice", answer="The database treats the user's text only as a value, never as SQL",
              options=["It removes every dangerous word", "The database treats the user's text only as a value, never as SQL", "It encrypts the query", "It limits how long the text can be"])]),
    ])
