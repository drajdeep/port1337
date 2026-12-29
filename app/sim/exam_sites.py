"""Websites used only by the test rooms. Same ideas as web.py, different sites, and no on-page help."""
from __future__ import annotations

import hashlib
import re
import sqlite3
from html import escape as e
from html.parser import HTMLParser
from urllib.parse import quote

from .hashes import md5
from .web import Bookshop, Resp, Site, intify, lab_db, query


def page(site, title, body, nav, dark, light, font="system-ui,sans-serif"):
    return f"""<!doctype html><html><head><meta charset=utf-8><title>{e(title)} | {site}</title><style>
body{{margin:0;font:16px/1.5 {font};color:#1d1d24;background:{light}}}header{{background:{dark};color:#fff;padding:12px 20px;display:flex;gap:18px;flex-wrap:wrap;align-items:baseline}}
header b{{font-size:20px;margin-right:auto}}header a{{color:#fff}}main{{padding:20px;max-width:760px}}table{{border-collapse:collapse;width:100%}}td,th{{text-align:left;padding:7px 10px;border-bottom:1px solid #d5d5dc;overflow-wrap:anywhere}}
input,textarea{{font:inherit;padding:8px;border:1px solid #8d8d99;width:100%;max-width:400px;box-sizing:border-box}}button{{font:inherit;padding:8px 18px;background:{dark};color:#fff;border:0;margin-top:8px;cursor:pointer}}
label{{display:block;margin-top:10px}}.err{{color:#a11}}.ok{{color:#17663a}}.item{{border-bottom:1px solid #d5d5dc;padding:10px 0}}</style></head>
<body><header><b>{site}</b>{nav}</header><main><h2>{e(title)}</h2>{body}</main></body></html>"""


LOGIN = ("<form action='{}' method=post><label>Username<br><input name=username autocomplete=off></label>"
         "<label>Password<br><input name=password type=password></label><button>Log in</button></form>")


# ------------------------------------------------------------------------------------------------ SQL injection

RECORDS = [(1, "Raga at Dawn", "S. Banerjee", 1968, 640, 1), (2, "Night Tram", "The Howrah Five", 1974, 520, 1), (3, "Paper Boats", "Leela Sen", 1981, 480, 1),
           (4, "Brass and Rain", "Park Street Band", 1979, 700, 1), (5, "Slow River", "Leela Sen", 1985, 450, 1), (6, "Signal Lamps", "A. Dutta", 1990, 390, 1)]


class VinylVault(Bookshop):
    TABLES = ("cellar_notes", "owner_memo", "vault_ledger", "till_audit")
    UNLISTED = ("The Lost Mixtape", "Winter Sessions", "Rooftop Tapes", "Unsent Letters")

    def __init__(self, s):
        self.s, self.patch = s, "none"
        self.table = self.secret_table(s)
        members = [(11, "joy", md5("sunshine1"), "buyer"), (12, "clerk", md5(self.clerk_password(s)), "staff"), (13, "curator", md5("Zq?" + s.flag("pw")), "curator")]
        self.db = lab_db(f"""CREATE TABLE records(id INTEGER, title TEXT, artist TEXT, year INTEGER, price INTEGER, listed INTEGER);
                             CREATE TABLE members(uid INTEGER, login TEXT, pass_md5 TEXT, level TEXT);
                             CREATE TABLE {self.table}(ref INTEGER, memo TEXT);""",
                         {"records": RECORDS + [(7, self.unlisted(s), "Unknown", 1977, 9999, 0)], "members": members,
                          self.table: [(1, "Dust the top shelf"), (2, s.flag("b_side"))]})
        self.stock = lab_db("CREATE TABLE shelf(record_id INTEGER, copies INTEGER); CREATE TABLE config(name TEXT, value TEXT);",
                            {"shelf": [(r[0], 0 if r[0] in (2, 5) else 2) for r in RECORDS], "config": [("currency", "INR"), ("alarm_code", self.alarm(s))]})

    @staticmethod
    def secret_table(s): return s.pick("table", VinylVault.TABLES)
    @staticmethod
    def unlisted(s): return s.pick("unlisted", VinylVault.UNLISTED)
    @staticmethod
    def clerk_password(s): return s.pick("clerk", ["mango123", "midnight", "butterfly", "peacock", "coffee", "rainbow"])
    @staticmethod
    def alarm(s): return str(s.num("alarm", 10000, 99999))

    def ran(self, sql): return ""  # a real site does not show its SQL

    def user(self, cookies):
        for uid, name, role in query(self.db, "SELECT uid, login, level FROM members"):
            if cookies.get("vv_session", "") == self.token(uid):
                return name, role
        return None

    def layout(self, title, body, cookies):
        u = self.user(cookies)
        who = f"<a href='/account'>{e(u[0])}</a><a href='/logout'>Log out</a>" if u else "<a href='/login'>Log in</a>"
        return page("Vinyl Vault", title, body, "<a href='/'>Records</a><a href='/shelf'>Shelf check</a>" + who, "#26324d", "#f6f7fb")

    def page_home(self, m, q, f, c):
        term = q.get("find", "")
        form = f"<form action='/' method=get><label>Find a record<br><input name=find value=\"{e(term)}\" autocomplete=off></label><button>Find</button></form><br>"
        sql = "SELECT id, title, artist, year, price FROM records WHERE listed = 1 AND title LIKE '%{}%'"
        try:
            _, rows = self.ask(self.db, sql, ["q"], [term])
        except (sqlite3.Error, sqlite3.Warning) as ex:
            return self.err(ex, c, "")
        body = "".join("<tr>" + "".join(f"<td>{e(str(v))}</td>" for v in r) + "</tr>" for r in rows)
        return Resp(self.layout("Records", form + (f"<table><tr><th>No.<th>Title<th>Artist<th>Year<th>Price (Rs)</tr>{body}</table>" if rows else "<p>Nothing found.</p>"), c))

    def page_login(self, m, q, f, c):
        form = LOGIN.format("/login")
        if m != "POST":
            return Resp(self.layout("Log in", form, c))
        try:
            _, rows = self.ask(self.db, "SELECT uid, login, level FROM members WHERE login = '{}' AND pass_md5 = '{}'", ["u", "p"], [f.get("username", ""), md5(f.get("password", ""))])
        except (sqlite3.Error, sqlite3.Warning) as ex:
            return self.err(ex, c, "")
        ok = [r for r in rows if isinstance(r[0], int)]
        if not ok:
            return Resp(self.layout("Log in", "<p class=err>Wrong username or password.</p>" + form, c))
        return Resp("", 302, [("Location", "/account"), ("Set-Cookie", f"vv_session={self.token(ok[0][0])}; HttpOnly")])

    def page_logout(self, m, q, f, c):
        return Resp("", 302, [("Location", "/"), ("Set-Cookie", "vv_session=; Max-Age=0")])

    def page_account(self, m, q, f, c):
        u = self.user(c)
        if not u:
            return Resp("", 302, [("Location", "/login")])
        extra = f"<p>Curator's key: <b>{self.s.flag('needle_drop')}</b></p>" if u[1] == "curator" else "<p>No messages.</p>"
        return Resp(self.layout("Your account", f"<p>Logged in as <b>{e(u[0])}</b> ({e(u[1])}).</p>{extra}", c))

    def page_stock(self, m, q, f, c): return Resp(self.layout("Not found", "<p>There is no page at this address.</p>", c), 404)

    def page_shelf(self, m, q, f, c):
        form = f"<form action='/shelf' method=get><label>Record number<br><input name=no value=\"{e(q.get('no', '1'))}\" autocomplete=off></label><button>Check</button></form>"
        if "no" not in q:
            return Resp(self.layout("Shelf check", form, c))
        try:
            _, rows = self.ask(self.stock, "SELECT copies FROM shelf WHERE copies > 0 AND record_id = {}", ["n"], [q["no"]])
        except (sqlite3.Error, sqlite3.Warning):
            rows = []
        return Resp(self.layout("Shelf check", form + f"<p><b>{'On the shelf' if rows else 'Not on the shelf'}</b></p>", c))

    def attack_report(self):
        get = lambda path, k, v: self.handle("GET", path, f"{k}={quote(v)}", "", {}, {}).body
        login = lambda u: self.handle("POST", "/login", "", f"username={quote(u)}&password=x", {}, {}).status == 302
        blind = "1 AND (SELECT length(value) FROM config WHERE name='alarm_code')={}"
        return [("login", login("curator'--") or login("curator' oR '1'='1")),
                ("search", any(self.unlisted(self.s) in get("/", "find", p) for p in ("' OR 1=1--", "' oR 1=1 oR title LIKE '"))),
                ("shelf", "<b>On the shelf" in get("/shelf", "no", blind.format(5)) and "<b>Not on" in get("/shelf", "no", blind.format(4)))]

    def works(self):
        return ("Leela Sen" in self.handle("GET", "/", "find=paper", "", {}, {}).body
                and self.handle("POST", "/login", "", "username=joy&password=sunshine1", {}, {}).status == 302)


# ------------------------------------------------------------------------------------------------ IDOR

class MediBill(Site):
    def __init__(self, s):
        self.s, self.mine = s, self.own(s)
        self.bills = {7001: ("Opening day account", s.num("first", 900, 1900), s.flag("bill_number_one")),
                      self.mine: ("Ravi Pal", s.num("ravi", 210, 390) * 10, ""), self.mine + 1: ("Kabir Ghosh", self.next_total(s), ""),
                      self.mine - 1: ("Mina Das", s.num("mina", 1000, 1900) * 10, "")}

    @staticmethod
    def own(s): return s.num("bill", 7120, 7890)
    @staticmethod
    def next_total(s): return s.num("kabir", 400, 990) * 10
    def tok(self): return hashlib.sha256(self.s.flag("ravi").encode()).hexdigest()[:20]
    def ok(self, c): return c.get("mb_session") == self.tok()

    def layout(self, title, body, c):
        return page("MediBill", title, body, "<a href='/bills'>My bills</a><a href='/logout'>Log out</a>" if self.ok(c or {}) else "", "#5a2a55", "#faf6fa")

    def page_home(self, m, q, f, c):
        if m == "POST" and f.get("username", "").lower() == "ravi" and f.get("password") == "ravi123":
            return Resp("", 302, [("Location", "/bills"), ("Set-Cookie", f"mb_session={self.tok()}; HttpOnly")])
        if self.ok(c):
            return Resp("", 302, [("Location", "/bills")])
        return Resp(self.layout("Patient login", ("<p class=err>Wrong username or password.</p>" if m == "POST" else "") + LOGIN.format("/"), c))

    def page_logout(self, m, q, f, c): return Resp("", 302, [("Location", "/"), ("Set-Cookie", "mb_session=; Max-Age=0")])

    def page_bills(self, m, q, f, c):
        if not self.ok(c):
            return Resp("", 302, [("Location", "/")])
        return Resp(self.layout("My bills", f"<p>1 bill: <a href='/bill?no={self.mine}'>Bill {self.mine}</a></p>", c))

    def page_bill(self, m, q, f, c):
        if not self.ok(c):
            return Resp("", 302, [("Location", "/")])
        b = self.bills.get(intify(q.get("no"), 0))
        if not b:
            return Resp(self.layout("Bill", "<p>No bill has that number.</p>", c), 404)
        return Resp(self.layout("Bill", f"<table><tr><th>Patient<td>{b[0]}<tr><th>Total<td>Rs {b[1]}</table>" + (f"<p>Office note: {b[2]}</p>" if b[2] else ""), c))


# ------------------------------------------------------------------------------------------------ request tampering

class FestPass(Site):
    EVENTS = {"concert": 2499, "comedy": 799, "workshop": 499}

    def __init__(self, s):
        self.s, self.patch = s, set()

    def layout(self, title, body, c=None):
        return page("FestPass", title, body, "<a href='/'>Events</a><a href='/profile'>Profile</a>", "#7a2e12", "#fbf8f5")

    def page_home(self, m, q, f, c):
        return Resp(self.layout("Events", "".join(
            f"<div class=item><b>{n.title()}</b>, Rs {p}<form method=post action='/book'><input type=hidden name=event value={n}><input type=hidden name=discount value=0>"
            "<label>Seats<br><input name=seats value=1></label><button>Book</button></form></div>" for n, p in self.EVENTS.items())))

    def page_book(self, m, q, f, c):
        if m != "POST" or f.get("event") not in self.EVENTS:
            return Resp("", 302, [("Location", "/")])
        seats, off = max(1, min(10, intify(f.get("seats"), 1))), max(0, min(100, intify(f.get("discount"), 0)))
        if "price" in self.patch:
            off = 0
        full = self.EVENTS[f["event"]] * seats
        code = f"<p class=ok>Discounted booking code: {self.s.flag('front_row')}</p>" if off >= 50 else ""
        return Resp(self.layout("Booking confirmed", f"<p>{seats} x {f['event'].title()}</p><p>You paid <b>Rs {full * (100 - off) // 100}</b></p>{code}"))

    def page_profile(self, m, q, f, c):
        return Resp(self.layout("Profile", "<p>Your tier: <b>guest</b>. The tiers on this site are guest, member and organiser.</p><form method=post action='/profile/save'>"
                                "<input type=hidden name=tier value=guest><label>Display name<br><input name=display value=Visitor></label><button>Save</button></form>"))

    def page_profile_save(self, m, q, f, c):
        if m != "POST":
            return Resp("", 302, [("Location", "/profile")])
        if f.get("tier", "").lower() == "organiser" and "role" not in self.patch:
            return Resp(self.layout("Saved", f"<p class=ok>Welcome, organiser. Backstage code: {self.s.flag('backstage')}</p>"))
        return Resp(self.layout("Saved", "<p>Profile saved.</p>"))

    def cheap(self): return "front_row" in self.handle("POST", "/book", "", "event=concert&seats=1&discount=100", {}, {}).body
    def promoted(self): return "backstage" in self.handle("POST", "/profile/save", "", "tier=organiser&display=x", {}, {}).body


# ------------------------------------------------------------------------------------------------ XSS and CSRF

class FormReader(HTMLParser):
    """Collects the forms on an attacker's page: (action, method, {field: value})."""

    def __init__(self, html):
        super().__init__(); self.forms = []; self.feed(html); self.close()

    def handle_starttag(self, tag, attrs):
        a = {k: v or "" for k, v in attrs}
        if tag == "form":
            self.forms.append((a.get("action", ""), a.get("method", "get").lower(), {}))
        elif tag in ("input", "textarea") and self.forms and a.get("name"):
            self.forms[-1][2][a["name"]] = a.get("value", "")


class CampusVoice(Site):
    """The twist: a weak filter deletes <script> tags, so another kind of payload is needed."""

    def __init__(self, s, collector, chost):
        self.s, self.collector, self.chost, self.patch = s, collector, chost, set()
        self.posts = [("Tuli", "The library fan is noisy again."), ("Imran", "Please open the reading room on Sundays.")]
        self.phone = "98300 00000"

    @staticmethod
    def strip(t): return re.sub(r"</?script[^>]*>", "", t, flags=re.I)
    def show(self, t): return e(t) if "encode" in self.patch else self.strip(t)
    def tok(self): return hashlib.sha256(self.s.flag("student").encode()).hexdigest()[:20]
    def ok(self, c): return c.get("cv_session") == self.tok()
    def csrf(self): return hashlib.sha256(self.s.flag("csrf").encode()).hexdigest()[:16]

    def runs(self, text):
        """Would this text run by itself in a browser, after the site has finished with it?"""
        t = self.show(text)
        return bool(re.search(r"<script[^>]*>", t, re.I) or re.search(r"<[a-z]\w*\b[^>]*[\s/\"']on(error|load|focus|toggle|begin|start|animationstart|pageshow)\s*=", t, re.I))

    def steals(self, text): return self.runs(text) and "document.cookie" in text.lower() and self.chost in text

    def layout(self, title, body, c):
        nav = "<a href='/'>Board</a><a href='/find'>Find</a>" + ("<a href='/settings'>Settings</a><a href='/logout'>Log out</a>" if self.ok(c) else "<a href='/login'>Log in</a>")
        return page("CampusVoice", title, body, nav, "#1f4e5f", "#f4f8f9")

    def page_home(self, m, q, f, c):
        if m == "POST":
            text = f.get("message", "")[:2000]
            self.posts.append(((f.get("name") or "Anonymous")[:40], text))
            if self.steals(text):  # the warden reads every new post
                self.collector.record("/log", f"cookie=cv_session={self.s.flag('warden_pass')}")
            return Resp("", 302, [("Location", "/")])
        return Resp(self.layout("Complaint board", "".join(f"<div class=item><b>{e(a)}</b><div>{self.show(t)}</div></div>" for a, t in self.posts[-12:]) +
                                "<form method=post action='/'><label>Name<br><input name=name autocomplete=off></label><label>Message<br><textarea name=message rows=3></textarea></label>"
                                "<button>Post</button></form><p>The warden reads every new post.</p>", c))

    def page_find(self, m, q, f, c):
        t = q.get("topic", "")
        return Resp(self.layout("Find", f"<form action='/find' method=get><label>Topic<br><input name=topic value=\"{e(t)}\" autocomplete=off></label><button>Find</button></form>" +
                                (f"<p>No posts about {self.show(t)}</p>" if t else ""), c))

    def page_login(self, m, q, f, c):
        if m == "POST" and f.get("username") == "student" and f.get("password") == "student123":
            return Resp("", 302, [("Location", "/settings"), ("Set-Cookie", f"cv_session={self.tok()}; HttpOnly")])
        return Resp(self.layout("Log in", ("<p class=err>Wrong username or password.</p>" if m == "POST" else "") + LOGIN.format("/login"), c))

    def page_logout(self, m, q, f, c): return Resp("", 302, [("Location", "/"), ("Set-Cookie", "cv_session=; Max-Age=0")])

    def page_settings(self, m, q, f, c):
        if not self.ok(c):
            return Resp("", 302, [("Location", "/login")])
        hid = f"<input type=hidden name=token value={self.csrf()}>" if "csrf" in self.patch else ""
        return Resp(self.layout("Settings", f"<p>Recovery phone: <b>{e(self.phone)}</b></p><form method=post action='/settings/phone'><label>New recovery phone<br><input name=phone autocomplete=off></label>{hid}<button>Save</button></form>", c))

    def page_settings_phone(self, m, q, f, c):
        if not self.ok(c) or m != "POST":
            return Resp("", 302, [("Location", "/settings" if self.ok(c) else "/login")])
        if "csrf" in self.patch and f.get("token") != self.csrf():
            return Resp(self.layout("Blocked", "<p class=err>Request refused.</p>", c), 403)
        self.phone = (f.get("phone") or self.phone)[:40]
        return Resp(self.layout("Settings saved", f"<p>Recovery phone: <b>{e(self.phone)}</b></p>", c))

    def warden_opens(self, html, host):
        """The logged-in warden opens the student's page. True if the warden's recovery phone changes."""
        low = html.lower()
        if "csrf" in self.patch or not (re.search(r"submit\(\)", low) or re.search(r"\.click\(\)", low)):
            return False
        try:
            forms = FormReader(html).forms
        except Exception:
            return False
        return any(a.strip().rstrip("/") == f"http://{host}/settings/phone" and me == "post" and v.get("phone", "").strip() for a, me, v in forms)
