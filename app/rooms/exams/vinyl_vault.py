"""Test room for Paperback Lane."""
from ...sim.exam_sites import VinylVault as V
from .kit import Q, Task, add_attackbox, exam, flag

FIXES = {"blacklist": "Remove the words OR, UNION and -- from everything the visitor types", "hide": "Show a plain error page instead of the database error",
         "length": "Limit every text box to 40 characters in the page", "param": "Use prepared statements, so the visitor's text is passed to the database separately from the SQL"}


def build(m):
    add_attackbox(m)
    m.sites[m.ip] = V(m.s)
    m.targets[m.ip] = {"name": "vinylvault", "ping": True, "ttl": 63, "vulns": set(), "os": "Linux 5.4 - 6.8", "ports": [{"port": 80, "service": "http", "version": "nginx"}]}
    m.home_url = f"http://{m.ip}/"


def apply(m, value):
    site = m.sites[m.ip]
    site.patch = next((k for k, v in FIXES.items() if v == value), "none")
    if any(got for _, got in site.attack_report()) or not site.works():
        return False, "The change is live, but at least one attack still works."
    return True, "Every attack failed, and the shop still works."


ROOM = exam(
    id="x-vinyl-vault", title="Vinyl Vault", day="Test, Day 5", minutes=75, build=build,
    summary="A record shop builds its database queries by joining text together. Get in, read what you should not, and then choose the repair.",
    learn=["Login bypass", "UNION attacks", "Cracking hashes", "Blind SQL injection", "Prepared statements"],
    tasks=[
        Task("Search and login", "<p>The shop is in the <b>Browser</b> tab. It does not show you the SQL it runs.</p>", [
            Q("unlisted", "One record is hidden from the normal search. What is its title?", answer=V.unlisted, shape="Title", points=10),
            Q("curator", "Log in as the user curator without knowing the password. What key is on the account page?", answer=flag("needle_drop"), shape="FLAG{...}", points=15)]),
        Task("Other tables", "<p>Use the search page to read the rest of this database.</p>", [
            Q("cols", "How many columns does the search query return?", answer=["5", "five"], shape="Number", points=5),
            Q("table", "Besides records and members, which table does this database have?", answer=V.secret_table, shape="Table name", points=10),
            Q("memo", "What flag is stored in that table?", answer=flag("b_side"), shape="FLAG{...}", points=15),
            Q("clerk", "What is the password of the member clerk? The usual wordlist is on your attack box.", answer=V.clerk_password, shape="Password", points=15)]),
        Task("The shelf check", "<p>This page uses a separate database, and only ever says that a record is on the shelf or not. That database has a table <code>config</code> with the columns <code>name</code> and <code>value</code>.</p>", [
            Q("alarm", "What is the five-digit value stored under the name `alarm_code`?", answer=V.alarm, shape="*****", points=20)]),
        Task("The repair", "<p>Choose the change to put live. The room then repeats the attacks.</p>", [
            Q("fix", "Which change stops all the attacks?", kind="patch", check=apply, options=list(FIXES.values()), button="Apply and test", points=10)]),
    ])
