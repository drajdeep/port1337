"""Accounts, class codes and class-scoped progress. One SQLite file in DATA_DIR.

A student has one account (email + password). A class code exposes a chosen set of rooms.
Progress, flags and events are scoped per (student, class), so the same room under an exam
code is a fresh, separate attempt.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import secrets
import sqlite3
import threading
import time

SCHEMA = """
CREATE TABLE IF NOT EXISTS classes(
  id INTEGER PRIMARY KEY AUTOINCREMENT, code TEXT UNIQUE NOT NULL, name TEXT NOT NULL,
  rooms TEXT NOT NULL DEFAULT '"*"', active INTEGER NOT NULL DEFAULT 1, created REAL NOT NULL);
CREATE TABLE IF NOT EXISTS students(
  id INTEGER PRIMARY KEY AUTOINCREMENT, email TEXT UNIQUE NOT NULL, name TEXT NOT NULL,
  roll TEXT NOT NULL, stream TEXT NOT NULL, pw TEXT NOT NULL, created REAL NOT NULL,
  failed INTEGER NOT NULL DEFAULT 0, locked REAL NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS members(
  student INTEGER NOT NULL, class INTEGER NOT NULL, joined REAL NOT NULL, seen REAL NOT NULL,
  room TEXT, PRIMARY KEY(student, class));
CREATE TABLE IF NOT EXISTS solves(
  student INTEGER NOT NULL, class INTEGER NOT NULL, room TEXT NOT NULL, q TEXT NOT NULL,
  points INTEGER NOT NULL, at REAL NOT NULL, PRIMARY KEY(student, class, room, q));
CREATE TABLE IF NOT EXISTS tries(
  student INTEGER NOT NULL, class INTEGER NOT NULL, room TEXT NOT NULL, q TEXT NOT NULL,
  wrong INTEGER NOT NULL DEFAULT 0, hint INTEGER NOT NULL DEFAULT 0, at REAL NOT NULL,
  PRIMARY KEY(student, class, room, q));
CREATE TABLE IF NOT EXISTS events(
  id INTEGER PRIMARY KEY AUTOINCREMENT, student INTEGER NOT NULL, class INTEGER NOT NULL,
  kind TEXT NOT NULL, room TEXT, text TEXT NOT NULL, at REAL NOT NULL);
CREATE TABLE IF NOT EXISTS commands(
  id INTEGER PRIMARY KEY AUTOINCREMENT, student INTEGER NOT NULL, class INTEGER NOT NULL,
  room TEXT NOT NULL, term TEXT NOT NULL, line TEXT NOT NULL, at REAL NOT NULL);
CREATE INDEX IF NOT EXISTS ev_sc ON events(student, class);
CREATE INDEX IF NOT EXISTS cmd_sc ON commands(student, class);
CREATE INDEX IF NOT EXISTS mem_c ON members(class);
"""
STUCK_TRIES, STUCK_WINDOW = 5, 15 * 60
PBKDF2_ROUNDS = 210_000
LOCK_AFTER, LOCK_FOR = 8, 10 * 60      # 8 wrong passwords -> locked 10 minutes
EMAIL_RE = re.compile(r"^[^@\s]{1,64}@[^@\s]{1,190}\.[^@\s]{2,}$")


# -- password hashing (stdlib only) --------------------------------------------------------------------
def hash_pw(password: str) -> str:
    salt = secrets.token_bytes(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, PBKDF2_ROUNDS)
    return f"pbkdf2_sha256${PBKDF2_ROUNDS}${salt.hex()}${dk.hex()}"


def verify_pw(password: str, stored: str) -> bool:
    try:
        algo, rounds, salt_hex, hash_hex = stored.split("$")
        dk = hashlib.pbkdf2_hmac("sha256", password.encode(), bytes.fromhex(salt_hex), int(rounds))
        return hmac.compare_digest(dk.hex(), hash_hex)
    except (ValueError, AttributeError):
        return False


class Store:
    def __init__(self, folder: str):
        os.makedirs(folder, exist_ok=True)
        self.db = sqlite3.connect(os.path.join(folder, "progress.db"), check_same_thread=False, isolation_level=None)
        self.db.row_factory = sqlite3.Row
        self.lock = threading.RLock()
        self._migrate_from_old()
        self.db.executescript("PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL; PRAGMA foreign_keys=ON;" + SCHEMA)

    def _migrate_from_old(self):
        """The old (no-password) schema keyed students by roll and had no classes. It cannot map to
        the account model, so drop those tables once. A fresh database has nothing to drop."""
        cols = [r[1] for r in self.db.execute("PRAGMA table_info(students)").fetchall()]
        if cols and "email" not in cols:
            for t in ("students", "solves", "tries", "events", "commands"):
                self.db.execute(f"DROP TABLE IF EXISTS {t}")

    def run(self, sql, *args):
        with self.lock:
            return self.db.execute(sql, args)

    def all(self, sql, *args):
        with self.lock:
            return [dict(r) for r in self.db.execute(sql, args).fetchall()]

    def one(self, sql, *args):
        r = self.all(sql, *args)
        return r[0] if r else None

    # -- classes -------------------------------------------------------------------------------------
    @staticmethod
    def _class(row):
        if row:
            row["rooms"] = json.loads(row["rooms"])
        return row

    def classes(self):
        return [self._class(c) for c in self.all("SELECT * FROM classes ORDER BY created")]

    def klass(self, cid):
        return self._class(self.one("SELECT * FROM classes WHERE id=?", cid))

    def class_by_code(self, code):
        return self._class(self.one("SELECT * FROM classes WHERE code=?", code.strip().casefold()))

    def create_class(self, code, name, rooms, active=True):
        with self.lock:
            if self.class_by_code(code):
                return None
            self.run("INSERT INTO classes(code,name,rooms,active,created) VALUES(?,?,?,?,?)",
                     code.strip().casefold(), name.strip(), json.dumps(rooms), 1 if active else 0, time.time())
            return self.class_by_code(code)

    def update_class(self, cid, name=None, rooms=None, active=None, code=None):
        with self.lock:
            c = self.klass(cid)
            if not c:
                return None
            if code is not None:
                other = self.class_by_code(code)
                if other and other["id"] != cid:
                    return "dup"
                self.run("UPDATE classes SET code=? WHERE id=?", code.strip().casefold(), cid)
            if name is not None:
                self.run("UPDATE classes SET name=? WHERE id=?", name.strip(), cid)
            if rooms is not None:
                self.run("UPDATE classes SET rooms=? WHERE id=?", json.dumps(rooms), cid)
            if active is not None:
                self.run("UPDATE classes SET active=? WHERE id=?", 1 if active else 0, cid)
            return self.klass(cid)

    def delete_class(self, cid):
        with self.lock:
            for t in ("solves", "tries", "events", "commands", "members"):
                self.run(f"DELETE FROM {t} WHERE class=?", cid)
            self.run("DELETE FROM classes WHERE id=?", cid)

    # -- accounts ------------------------------------------------------------------------------------
    def account(self, sid):
        return self.one("SELECT * FROM students WHERE id=?", sid)

    def account_by_email(self, email):
        return self.one("SELECT * FROM students WHERE email=?", email.strip().casefold())

    def create_account(self, email, name, roll, stream, password):
        with self.lock:
            if self.account_by_email(email):
                return None
            self.run("INSERT INTO students(email,name,roll,stream,pw,created) VALUES(?,?,?,?,?,?)",
                     email.strip().casefold(), name, roll, stream, hash_pw(password), time.time())
            return self.account_by_email(email)

    def set_password(self, sid, password):
        self.run("UPDATE students SET pw=?, failed=0, locked=0 WHERE id=?", hash_pw(password), sid)

    def edit_account(self, sid, name=None, roll=None, stream=None):
        for col, val in (("name", name), ("roll", roll), ("stream", stream)):
            if val is not None:
                self.run(f"UPDATE students SET {col}=? WHERE id=?", val, sid)
        return self.account(sid)

    def delete_account(self, sid):
        with self.lock:
            for t in ("solves", "tries", "events", "commands", "members"):
                self.run(f"DELETE FROM {t} WHERE student=?", sid)
            self.run("DELETE FROM students WHERE id=?", sid)

    def accounts(self, query=""):
        q = f"%{query.strip().casefold()}%"
        return self.all("SELECT * FROM students WHERE ?='%%' OR lower(email) LIKE ? OR lower(name) LIKE ? OR lower(roll) LIKE ? ORDER BY roll",
                        query.strip().casefold() or "", q, q, q)

    # login throttling on the account
    def note_fail(self, sid):
        with self.lock:
            n = (self.account(sid)["failed"] or 0) + 1
            locked = time.time() + LOCK_FOR if n >= LOCK_AFTER else 0
            self.run("UPDATE students SET failed=?, locked=? WHERE id=?", n, locked, sid)

    def clear_fail(self, sid):
        self.run("UPDATE students SET failed=0, locked=0 WHERE id=?", sid)

    # -- membership ----------------------------------------------------------------------------------
    def join_class(self, sid, cid):
        now = time.time()
        self.run("INSERT INTO members(student,class,joined,seen) VALUES(?,?,?,?) "
                 "ON CONFLICT(student,class) DO UPDATE SET seen=excluded.seen", sid, cid, now, now)

    def is_member(self, sid, cid):
        return self.one("SELECT 1 FROM members WHERE student=? AND class=?", sid, cid) is not None

    def touch(self, sid, cid, room):
        self.run("UPDATE members SET seen=?, room=? WHERE student=? AND class=?", time.time(), room, sid, cid)

    # -- progress (all scoped to a class) ------------------------------------------------------------
    def solve(self, sid, cid, room, q, points) -> bool:
        return self.run("INSERT OR IGNORE INTO solves VALUES(?,?,?,?,?,?)", sid, cid, room, q, points, time.time()).rowcount > 0

    def wrong(self, sid, cid, room, q):
        self.run("INSERT INTO tries(student,class,room,q,wrong,at) VALUES(?,?,?,?,1,?) "
                 "ON CONFLICT DO UPDATE SET wrong=wrong+1, at=excluded.at", sid, cid, room, q, time.time())

    def hint(self, sid, cid, room, q) -> bool:
        with self.lock:
            old = self.one("SELECT hint FROM tries WHERE student=? AND class=? AND room=? AND q=?", sid, cid, room, q)
            self.run("INSERT INTO tries(student,class,room,q,hint,at) VALUES(?,?,?,?,1,?) "
                     "ON CONFLICT DO UPDATE SET hint=1", sid, cid, room, q, time.time())
            return not (old and old["hint"])

    def event(self, sid, cid, kind, room, text):
        self.run("INSERT INTO events(student,class,kind,room,text,at) VALUES(?,?,?,?,?,?)", sid, cid, kind, room, text, time.time())

    def command(self, sid, cid, room, term, line):
        self.run("INSERT INTO commands(student,class,room,term,line,at) VALUES(?,?,?,?,?,?)", sid, cid, room, term, line[:300], time.time())

    def solved(self, sid, cid, room=None):
        if room:
            return self.all("SELECT room,q,points,at FROM solves WHERE student=? AND class=? AND room=?", sid, cid, room)
        return self.all("SELECT room,q,points,at FROM solves WHERE student=? AND class=?", sid, cid)

    def events_of(self, cid, limit=60):
        return self.all("SELECT e.kind,e.room,e.text,e.at,e.student,s.name FROM events e JOIN students s ON s.id=e.student "
                        "WHERE e.class=? ORDER BY e.id DESC LIMIT ?", cid, limit)

    def board(self, rooms, cid, sid=None):
        """One summary row per class member, scored against `rooms` (the class's room objects)."""
        extra, args = (" AND student=?", [sid]) if sid else ("", [])
        with self.lock:
            people = self.all("SELECT s.*, m.joined, m.seen, m.room FROM members m JOIN students s ON s.id=m.student "
                              "WHERE m.class=?" + (" AND s.id=?" if sid else "") + " ORDER BY s.roll", *([cid, sid] if sid else [cid]))
            solves = self.all("SELECT * FROM solves WHERE class=?" + extra, cid, *args)
            tries = self.all("SELECT * FROM tries WHERE class=?" + extra, cid, *args)
        rows = {p["id"]: {"id": p["id"], "email": p["email"], "name": p["name"], "roll": p["roll"], "stream": p["stream"],
                          "joined": p["joined"], "seen": p["seen"], "room": p["room"], "points": 0, "wrong": 0, "hints": 0,
                          "stuck": None, "rooms": {r: {"solved": [], "last": None, "done": None} for r in rooms}} for p in people}
        done = set()
        for s in solves:
            p = rows.get(s["student"])
            if p and s["room"] in p["rooms"]:
                r = p["rooms"][s["room"]]
                p["points"] += s["points"]; r["solved"].append(s["q"])
                r["last"] = max(r["last"] or 0, s["at"]); done.add((s["student"], s["room"], s["q"]))
        for p in rows.values():
            for rid, r in p["rooms"].items():
                if len(set(r["solved"]) & {q.id for q in rooms[rid].questions}) == len(rooms[rid].questions):
                    r["done"] = r["last"]
        now = time.time()
        for t in tries:
            p = rows.get(t["student"])
            if not p:
                continue
            p["wrong"] += t["wrong"]; p["hints"] += t["hint"]
            if t["wrong"] >= STUCK_TRIES and now - t["at"] < STUCK_WINDOW and (t["student"], t["room"], t["q"]) not in done:
                p["stuck"] = {"room": t["room"], "q": t["q"], "wrong": t["wrong"], "at": t["at"]}
        return list(rows.values())
