"""The web server: accounts, class codes, per-class practice machines, and the faculty dashboard."""
from __future__ import annotations

import asyncio
import base64
import csv
import hashlib
import hmac
import io
import json
import re
import secrets as _secrets
import threading
import time
from contextlib import asynccontextmanager
from pathlib import Path
from urllib.parse import urljoin, urlsplit

from fastapi import Depends, FastAPI, HTTPException, Request, Response
from fastapi.responses import FileResponse, JSONResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from . import config
from .rooms import ROOMS
from .sim.machine import Machine, Secrets
from .store import EMAIL_RE, Store, verify_pw

STATIC = Path(__file__).parent / "static"
store = Store(config.DATA_DIR)
# every running practice machine, keyed by (student id, class id, room id)
machines: dict[tuple[int, int, str], Machine] = {}
machines_lock = threading.Lock()

# make sure one class exists, seeded from the .env CLASS_CODE
if not store.classes():
    store.create_class(config.CLASS_CODE, "Practice (all rooms)", "*", True)

# once per installation, make a class for the test rooms. It is switched off until faculty turn it on.
_exam_mark = Path(config.DATA_DIR) / ".exam_class_made"
if not _exam_mark.exists():
    store.create_class("exam-" + _secrets.token_hex(3), "Exam (all test rooms)", [r.id for r in ROOMS.values() if r.exam], False)
    _exam_mark.touch()


def class_rooms(cls: dict) -> dict:
    """The room objects a class exposes, in the lab's order. '*' means all practice rooms, never the test rooms."""
    want = [r.id for r in ROOMS.values() if not r.exam] if cls["rooms"] == "*" else [r for r in cls["rooms"] if r in ROOMS]
    return {rid: ROOMS[rid] for rid in ROOMS if rid in want}


# ------------------------------------------------------------------------------------------------ live updates


class Live:
    def __init__(self):
        self.queues: set[asyncio.Queue] = set()
        self.loop: asyncio.AbstractEventLoop | None = None

    def send(self, kind: str, data: dict):
        if self.queues and self.loop:
            msg = f"event: {kind}\ndata: {json.dumps(data)}\n\n"
            self.loop.call_soon_threadsafe(self._put, msg)

    def _put(self, msg):
        for q in list(self.queues):
            if q.qsize() < 2000:
                q.put_nowait(msg)

    async def stream(self, request):
        q: asyncio.Queue = asyncio.Queue()
        self.queues.add(q)
        try:
            yield "retry: 2000\n\n"
            while not await request.is_disconnected():
                try:
                    yield await asyncio.wait_for(q.get(), 10)
                except TimeoutError:
                    yield ": still here\n\n"
        finally:
            self.queues.discard(q)


live = Live()


def tell(sid: int, cid: int, kind: str | None = None, room: str | None = None, text: str = ""):
    """Record an event (if any) and push the student's fresh row to any dashboard watching that class."""
    if kind:
        store.event(sid, cid, kind, room, text)
    if live.queues:
        cls = store.klass(cid)
        if cls:
            row = store.board(class_rooms(cls), cid, sid)
            if row:
                live.send("student", {"class": cid, "row": row[0],
                                      "event": {"kind": kind, "room": room, "text": text, "at": time.time()} if kind else None})


async def reaper():
    while True:
        await asyncio.sleep(20)
        now = time.time()
        with machines_lock:
            for k in [k for k, m in machines.items() if m.expires < now]:
                del machines[k]


@asynccontextmanager
async def lifespan(app):
    live.loop = asyncio.get_running_loop()
    task = asyncio.create_task(reaper())
    yield
    task.cancel()


app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None, lifespan=lifespan)

# ------------------------------------------------------------------------------------------------ safety

BRIDGE = (STATIC / "bridge.js").read_text()
BRIDGE_HASH = base64.b64encode(hashlib.sha256(BRIDGE.encode()).digest()).decode()
CSP = (f"default-src 'none'; script-src 'self' 'sha256-{BRIDGE_HASH}'; style-src 'self' 'unsafe-inline'; font-src 'self'; img-src 'self' data:; "
       "connect-src 'self'; frame-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'")
MAX_BODY = 32 * 1024


@app.middleware("http")
async def guard(request: Request, call_next):
    if request.method not in ("GET", "HEAD"):
        size = request.headers.get("content-length", "")
        if not size.isdigit():
            return JSONResponse({"detail": "Length required."}, 411)
        if int(size) > MAX_BODY:
            return JSONResponse({"detail": "That is too long."}, 413)
        origin = request.headers.get("origin")
        if origin and urlsplit(origin).netloc != request.headers.get("host"):
            return JSONResponse({"detail": "Cross-site request refused."}, 403)
    r: Response = await call_next(request)
    r.headers["Content-Security-Policy"] = CSP
    r.headers["X-Content-Type-Options"] = "nosniff"
    r.headers["X-Frame-Options"] = "DENY"
    r.headers["Referrer-Policy"] = "no-referrer"
    if config.HTTPS:
        r.headers["Strict-Transport-Security"] = "max-age=31536000"
    r.headers.setdefault("Cache-Control", "no-store" if request.url.path.startswith("/api") else "no-cache")
    return r


class Bucket:
    def __init__(self, rate, burst):
        self.rate, self.burst, self.d, self.lock = rate, burst, {}, threading.Lock()

    def take(self, key, cost=1.0, peek=False) -> bool:
        now = time.monotonic()
        with self.lock:
            if len(self.d) > 5000:
                self.d = {k: v for k, v in self.d.items() if now - v[1] < 600}
            left, at = self.d.get(key, (self.burst, now))
            left = min(self.burst, left + (now - at) * self.rate)
            if left < cost:
                self.d[key] = (left, now)
                return False
            self.d[key] = (left if peek else left - cost, now)
            return True


per_student = Bucket(8, 40)
bad_auth = Bucket(0.2, 20)       # per IP: wrong logins / registrations (a class can share a college IP)
bad_faculty = Bucket(0.1, 10)


def sign(text: str) -> str:
    return hmac.new(config.SECRET_KEY, text.encode(), hashlib.sha256).hexdigest()


def same(a: str, b: str) -> bool:
    return hmac.compare_digest(a.encode(), b.encode())


def cookie(r: Response, name, value, hours):
    r.set_cookie(name, value, max_age=hours * 3600, httponly=True, samesite="lax", secure=config.HTTPS, path="/")


def ip(request: Request) -> str:
    return request.client.host if request.client else "?"


def clean_name(s):
    return " ".join("".join(c for c in s if c.isprintable()).split())


def valid_fields(name, roll, stream):
    name = clean_name(name)
    roll = re.sub(r"\s+", "", roll).upper()
    if not 2 <= len(name) <= 60:
        raise HTTPException(422, "Enter your full name.")
    if not re.fullmatch(r"[A-Z0-9/_.-]{1,30}", roll):
        raise HTTPException(422, "A roll number can have letters, numbers and / - _ . only.")
    if stream not in config.STREAMS:
        raise HTTPException(422, "Choose your stream.")
    return name, roll, stream


# ------------------------------------------------------------------------------------------------ student auth


class Register(BaseModel):
    name: str = Field(max_length=200)
    roll: str = Field(max_length=100)
    stream: str = Field(default="", max_length=100)
    email: str = Field(max_length=256)
    password: str = Field(max_length=256)
    code: str = Field(max_length=100)


class LoginIn(BaseModel):
    email: str = Field(max_length=256)
    password: str = Field(max_length=256)
    code: str = Field(max_length=100)


class SwitchIn(BaseModel):
    code: str = Field(max_length=100)


class Answer(BaseModel):
    q: str = Field(max_length=40)
    value: str | dict[str, str] = ""


class Ask(BaseModel):
    q: str = Field(max_length=40)


class OpenTerm(BaseModel):
    login: int = 0


class Line(BaseModel):
    line: str = Field(max_length=4000)


class Browse(BaseModel):
    url: str = Field(max_length=4000)
    method: str = Field(default="GET", max_length=8)
    body: str = Field(default="", max_length=4000)


class Ping(BaseModel):
    room: str | None = Field(default=None, max_length=60)


def set_session(response, sid, cid):
    cookie(response, "student", f"{sid}.{cid}.{sign(f's:{sid}:{cid}')}", 24 * 30)


def me(request: Request):
    parts = request.cookies.get("student", "").split(".")
    ok = len(parts) == 3 and parts[0].isdigit() and parts[1].isdigit() and len(parts[0]) < 12 and len(parts[1]) < 12
    if not ok or not same(parts[2], sign(f"s:{parts[0]}:{parts[1]}")):
        raise HTTPException(401, "Please log in.")
    sid, cid = int(parts[0]), int(parts[1])
    acct, cls = store.account(sid), store.klass(cid)
    if not acct or not cls or not cls["active"] or not store.is_member(sid, cid):
        raise HTTPException(401, "Your session has ended. Please log in again.")
    if not per_student.take(sid):
        raise HTTPException(429, "Too fast. Wait a few seconds and try again.")
    return {"sid": sid, "cid": cid, "acct": acct, "cls": cls, "rooms": class_rooms(cls)}


def room_or_404(ctx, rid):
    if rid not in ctx["rooms"]:
        raise HTTPException(404, "That room is not part of this class.")
    return ctx["rooms"][rid]


def active_class_or_403(code, request):
    cls = store.class_by_code(code)
    if not cls or not cls["active"]:
        bad_auth.take(ip(request))
        raise HTTPException(403, "That class code is not valid right now. Check it with your faculty.")
    return cls


@app.get("/api/site")
def site():
    return {"name": config.SITE_NAME, "streams": config.STREAMS}


@app.post("/api/register")
def register(d: Register, request: Request, response: Response):
    if not bad_auth.take(ip(request), peek=True):
        raise HTTPException(429, "Too many attempts from this network. Wait a minute and try again.")
    cls = active_class_or_403(d.code, request)
    name, roll, stream = valid_fields(d.name, d.roll, d.stream)
    email = d.email.strip().casefold()
    if not EMAIL_RE.match(email):
        raise HTTPException(422, "Enter a valid email address.")
    if len(d.password) < 8:
        raise HTTPException(422, "Use a password of at least 8 characters.")
    acct = store.create_account(email, name, roll, stream, d.password)
    if not acct:
        raise HTTPException(409, "An account with this email already exists. Log in instead.")
    store.join_class(acct["id"], cls["id"])
    set_session(response, acct["id"], cls["id"])
    tell(acct["id"], cls["id"], "join", None, "registered and joined")
    return {"ok": True}


@app.post("/api/login")
def login(d: LoginIn, request: Request, response: Response):
    if not bad_auth.take(ip(request), peek=True):
        raise HTTPException(429, "Too many attempts from this network. Wait a minute and try again.")
    cls = active_class_or_403(d.code, request)
    acct = store.account_by_email(d.email)
    bad = lambda: HTTPException(403, "Email or password is not right.")
    if not acct:
        bad_auth.take(ip(request))
        raise bad()
    if acct["locked"] and acct["locked"] > time.time():
        raise HTTPException(429, "This account is locked for a few minutes after too many wrong passwords. Try again shortly, or ask your faculty to reset it.")
    if not verify_pw(d.password, acct["pw"]):
        store.note_fail(acct["id"]); bad_auth.take(ip(request))
        raise bad()
    store.clear_fail(acct["id"])
    store.join_class(acct["id"], cls["id"])
    set_session(response, acct["id"], cls["id"])
    tell(acct["id"], cls["id"], "back", None, "logged in")
    return {"ok": True}


@app.post("/api/switch")
def switch(d: SwitchIn, request: Request, response: Response, ctx=Depends(me)):
    cls = active_class_or_403(d.code, request)
    store.join_class(ctx["sid"], cls["id"])
    set_session(response, ctx["sid"], cls["id"])
    tell(ctx["sid"], cls["id"], "back", None, "entered the class")
    return {"ok": True}


@app.post("/api/leave")
def leave(response: Response):
    response.delete_cookie("student", path="/")
    return {"ok": True}


@app.get("/api/me")
def get_me(ctx=Depends(me)):
    sid, cid = ctx["sid"], ctx["cid"]
    solved = store.solved(sid, cid)
    rooms = ctx["rooms"]
    return {"name": ctx["acct"]["name"], "roll": ctx["acct"]["roll"], "stream": ctx["acct"]["stream"], "email": ctx["acct"]["email"],
            "class": {"name": ctx["cls"]["name"], "code": ctx["cls"]["code"]},
            "rooms": [{**r.brief(), "solved": [x["q"] for x in solved if x["room"] == r.id],
                       "running": machine_of(sid, cid, r.id, False) is not None} for r in rooms.values()],
            "score": sum(x["points"] for x in solved)}


@app.post("/api/ping")
def ping(d: Ping, ctx=Depends(me)):
    store.touch(ctx["sid"], ctx["cid"], d.room if d.room in ctx["rooms"] else None)
    tell(ctx["sid"], ctx["cid"])
    return {"ok": True}


def machine_of(sid, cid, rid, need=True):
    with machines_lock:
        m = machines.get((sid, cid, rid))
        if m and m.expires < time.time():
            del machines[(sid, cid, rid)]
            m = None
    if need and not m:
        raise HTTPException(409, "The machine is not running. Start it again.")
    return m


def machine_info(m):
    if not m:
        return None
    return {"ip": m.ip, "attack_ip": m.attack_ip, "left": int(m.expires - time.time()), "logins": [l["label"] for l in m.logins],
            "home": m.home_url, "boot": max(0, 4 - (time.time() - m.started))}


@app.get("/api/rooms/{rid}")
def get_room(rid: str, ctx=Depends(me)):
    r = room_or_404(ctx, rid)
    sid, cid = ctx["sid"], ctx["cid"]
    hints = {t["q"]: r.question(t["q"]).hint for t in store.all("SELECT q FROM tries WHERE student=? AND class=? AND room=? AND hint=1", sid, cid, rid) if r.question(t["q"])}
    store.touch(sid, cid, rid)
    tell(sid, cid)
    return {**r.public(), "you": ctx["acct"]["roll"], "solved": [x["q"] for x in store.solved(sid, cid, rid)], "hints": hints,
            "machine": machine_info(machine_of(sid, cid, rid, False))}


def secret_for(ctx, rid):
    return Secrets(config.SECRET_KEY, f"{ctx['sid']}:{ctx['cid']}", rid)


@app.post("/api/rooms/{rid}/start")
def start(rid: str, ctx=Depends(me)):
    r = room_or_404(ctx, rid)
    sid, cid = ctx["sid"], ctx["cid"]
    m = machine_of(sid, cid, rid, False)
    if not m:
        m = Machine(secret_for(ctx, rid), r.minutes, lambda kind, text: tell(sid, cid, kind, rid, text))
        r.build(m)
        with machines_lock:
            m = machines.setdefault((sid, cid, rid), m)
        tell(sid, cid, "start", rid, f"started {r.title}")
    return machine_info(m)


@app.post("/api/rooms/{rid}/stop")
def stop(rid: str, ctx=Depends(me)):
    with machines_lock:
        machines.pop((ctx["sid"], ctx["cid"], rid), None)
    return {"ok": True}


@app.post("/api/rooms/{rid}/extend")
def extend(rid: str, ctx=Depends(me)):
    m = machine_of(ctx["sid"], ctx["cid"], rid)
    m.expires = min(m.expires + 30 * 60, time.time() + 180 * 60)
    return machine_info(m)


@app.post("/api/rooms/{rid}/answer")
def answer(rid: str, d: Answer, ctx=Depends(me)):
    r = room_or_404(ctx, rid)
    sid, cid = ctx["sid"], ctx["cid"]
    q = r.question(d.q)
    if not q:
        raise HTTPException(404, "There is no such question.")
    if isinstance(d.value, str) and not d.value.strip() and q.kind in ("text", "choice", "patch", "code"):
        raise HTTPException(422, "Choose an answer first." if q.kind in ("choice", "patch") else "Type an answer first.")
    if isinstance(d.value, str) and len(d.value) > (6000 if q.kind == "code" else 300):
        raise HTTPException(422, "That answer is too long.")
    ok, msg = q.grade(d.value, secret_for(ctx, rid), machine_of(sid, cid, rid, False))
    if not ok:
        if not any(x["q"] == q.id for x in store.solved(sid, cid, rid)):
            store.wrong(sid, cid, rid, q.id)
            tell(sid, cid)
        return {"ok": False, "message": msg or "Not quite. Try again."}
    if store.solve(sid, cid, rid, q.id, q.points):
        n = next(i for i, t in enumerate(r.tasks, 1) if q in t.questions)
        tell(sid, cid, "solve", rid, f"solved a question in task {n}, {r.tasks[n - 1].title}")
        if {qq.id for qq in r.questions} <= {x["q"] for x in store.solved(sid, cid, rid)}:
            tell(sid, cid, "done", rid, f"finished {r.title}")
    return {"ok": True, "message": msg or "Correct.", "points": q.points}


@app.post("/api/rooms/{rid}/hint")
def hint(rid: str, d: Ask, ctx=Depends(me)):
    q = room_or_404(ctx, rid).question(d.q)
    if not q or not q.hint:
        raise HTTPException(404, "There is no hint for this question.")
    if store.hint(ctx["sid"], ctx["cid"], rid, q.id):
        tell(ctx["sid"], ctx["cid"])
    return {"hint": q.hint}


@app.post("/api/rooms/{rid}/term")
def open_term(rid: str, d: OpenTerm, ctx=Depends(me)):
    m = machine_of(ctx["sid"], ctx["cid"], rid)
    with m.lock:
        if not 0 <= d.login < len(m.logins):
            raise HTTPException(422, "There is no such login.")
        got = m.open_term(d.login)
        if not got:
            raise HTTPException(409, "You have six terminals open. Close one first.")
        return {"id": got[0], "label": got[1].label, **got[1].state([])}


@app.get("/api/rooms/{rid}/terms")
def list_terms(rid: str, ctx=Depends(me)):
    m = machine_of(ctx["sid"], ctx["cid"], rid)
    with m.lock:
        return [{"id": k, "label": t.label, **t.state([])} for k, t in m.terms.items()]


def term_of(m, tid):
    t = m.terms.get(tid)
    if not t:
        raise HTTPException(410, "That terminal is closed.")
    return t


@app.post("/api/rooms/{rid}/term/{tid}")
def term_line(rid: str, tid: str, d: Line, ctx=Depends(me)):
    m = machine_of(ctx["sid"], ctx["cid"], rid)
    with m.lock:
        t = term_of(m, tid)
        secret = t.asking is not None
        where = t.top.kind
        out = t.feed(d.line)
    if d.line.strip() and d.line[0] >= " " and not secret:
        store.command(ctx["sid"], ctx["cid"], rid, f"{t.label}, {where}", d.line)
    return out


@app.post("/api/rooms/{rid}/term/{tid}/complete")
def term_complete(rid: str, tid: str, d: Line, ctx=Depends(me)):
    m = machine_of(ctx["sid"], ctx["cid"], rid)
    with m.lock:
        t = term_of(m, tid)
        return {"options": [] if t.asking else t.top.complete(d.line)[:60]}


@app.delete("/api/rooms/{rid}/term/{tid}")
def close_term(rid: str, tid: str, ctx=Depends(me)):
    m = machine_of(ctx["sid"], ctx["cid"], rid)
    with m.lock:
        m.terms.pop(tid, None)
    return {"ok": True}


@app.post("/api/rooms/{rid}/browse")
def browse(rid: str, d: Browse, ctx=Depends(me)):
    m = machine_of(ctx["sid"], ctx["cid"], rid)
    url = d.url.strip()
    url = url if "://" in url else "http://" + url
    method, body, log = d.method.upper() if d.method.upper() in ("GET", "POST") else "GET", d.body, []
    with m.lock:
        for _ in range(5):
            try:
                u = urlsplit(url)
            except ValueError:
                u = None
            siteobj = m.web(u.netloc) if u and u.scheme == "http" else None
            if not siteobj:
                return {"url": url, "status": 0, "html": "", "error": f"Cannot reach this address. The lab browser only opens the site at {m.ip}.", "log": log}
            r = siteobj.handle(method, u.path or "/", u.query, body if method == "POST" else "", m.jar, {})
            req = f"{method} {u.path or '/'}{'?' + u.query if u.query else ''} HTTP/1.1\nHost: {u.netloc}\n"
            if m.jar:
                req += "Cookie: " + "; ".join(f"{k}={v}" for k, v in m.jar.items()) + "\n"
            if method == "POST":
                req += f"Content-Type: application/x-www-form-urlencoded\nContent-Length: {len(body.encode())}\n\n{body}"
            log.append({"request": req, "response": f"HTTP/1.1 {r.status_line}\n" + "".join(f"{k}: {v}\n" for k, v in r.headers) + "\n" + r.body})
            go = None
            for k, v in r.headers:
                if k == "Set-Cookie":
                    nm, _, rest = v.partition("=")
                    val = rest.split(";")[0]
                    if val: m.jar[nm] = val
                    else: m.jar.pop(nm, None)
                if k == "Location":
                    go = v
            if (d.method.upper() == "POST" or u.query) and len(log) == 1:
                store.command(ctx["sid"], ctx["cid"], rid, "Browser", f"{method} {u.path}{'?' + u.query if u.query else ''} {body if method == 'POST' else ''}")
            if not go:
                break
            url, method, body = urljoin(url, go), "GET", ""
    return {"url": url, "status": r.status, "html": r.body.replace("</head>", f"<script>{BRIDGE}</script></head>", 1), "log": log}


# ------------------------------------------------------------------------------------------------ faculty


class Login(BaseModel):
    password: str = Field(max_length=300)


class ClassIn(BaseModel):
    code: str = Field(default="", max_length=60)
    name: str = Field(default="", max_length=120)
    rooms: list[str] | str | None = None
    active: bool | None = None


class AccountEdit(BaseModel):
    name: str | None = Field(default=None, max_length=200)
    roll: str | None = Field(default=None, max_length=100)
    stream: str | None = Field(default=None, max_length=100)


def faculty_sig(exp):
    return sign(f"faculty:{exp}:{hashlib.sha256(config.FACULTY_PASSWORD.encode()).hexdigest()}")


def faculty(request: Request):
    exp, _, sig = request.cookies.get("faculty", "").partition(".")
    if not (exp.isascii() and exp.isdigit() and len(exp) < 12 and same(sig, faculty_sig(exp)) and int(exp) > time.time()):
        raise HTTPException(401, "Log in as faculty first.")


@app.post("/api/faculty/login")
def faculty_login(d: Login, request: Request, response: Response):
    if not bad_faculty.take(ip(request), peek=True):
        raise HTTPException(429, "Too many wrong passwords. Wait a minute and try again.")
    if not same(d.password.strip(), config.FACULTY_PASSWORD):
        bad_faculty.take(ip(request))
        raise HTTPException(403, "That password is not right.")
    exp = str(int(time.time()) + 12 * 3600)
    cookie(response, "faculty", f"{exp}.{faculty_sig(exp)}", 12)
    return {"ok": True}


@app.post("/api/faculty/logout")
def faculty_logout(response: Response):
    response.delete_cookie("faculty", path="/")
    return {"ok": True}


def class_summary(c):
    rooms = class_rooms(c)
    return {"id": c["id"], "code": c["code"], "name": c["name"], "active": bool(c["active"]),
            "rooms": c["rooms"], "room_count": len(rooms), "members": store.one("SELECT COUNT(*) n FROM members WHERE class=?", c["id"])["n"]}


@app.get("/api/faculty/overview", dependencies=[Depends(faculty)])
def overview():
    return {"name": config.SITE_NAME, "all_rooms": [{"id": r.id, "title": r.title, "day": r.day, "exam": r.exam, "questions": len(r.questions)} for r in ROOMS.values()],
            "classes": [class_summary(c) for c in store.classes()]}


@app.get("/api/faculty/board", dependencies=[Depends(faculty)])
def board(klass: int):
    cls = store.klass(klass)
    if not cls:
        raise HTTPException(404, "That class was removed.")
    rooms = class_rooms(cls)
    return {"now": time.time(), "class": class_summary(cls),
            "rooms": [r.brief() for r in rooms.values()],
            "students": store.board(rooms, klass),
            "events": store.events_of(klass)}


@app.get("/api/faculty/stream", dependencies=[Depends(faculty)])
async def stream(request: Request):
    return StreamingResponse(live.stream(request), media_type="text/event-stream", headers={"X-Accel-Buffering": "no", "Cache-Control": "no-store"})


@app.get("/api/faculty/student/{klass}/{sid}", dependencies=[Depends(faculty)])
def one_student(klass: int, sid: int):
    cls = store.klass(klass)
    if not cls:
        raise HTTPException(404, "That class was removed.")
    rooms = class_rooms(cls)
    board_rows = store.board(rooms, klass, sid)
    if not board_rows:
        raise HTTPException(404, "That student is not in this class.")
    acct = store.account(sid)
    solved = {(x["room"], x["q"]): x["at"] for x in store.solved(sid, klass)}
    tries = {(t["room"], t["q"]): t for t in store.all("SELECT * FROM tries WHERE student=? AND class=?", sid, klass)}
    return {"row": board_rows[0], "email": acct["email"],
            "rooms": [{"id": r.id, "title": r.title, "tasks": [{"title": t.title, "questions": [
                {"prompt": q.prompt, "at": solved.get((r.id, q.id)), "wrong": tries.get((r.id, q.id), {}).get("wrong", 0), "hint": tries.get((r.id, q.id), {}).get("hint", 0)}
                for q in t.questions]} for t in r.tasks]} for r in rooms.values()],
            "commands": store.all("SELECT room, term, line, at FROM commands WHERE student=? AND class=? ORDER BY id DESC LIMIT 200", sid, klass)}


# -- class management -----------------------------------------------------------------------------------
def valid_room_list(rooms):
    if rooms == "*" or rooms is None:
        return "*"
    if isinstance(rooms, list):
        picked = [r for r in rooms if r in ROOMS]
        if not picked:
            raise HTTPException(422, "Pick at least one room for the class.")
        return picked
    raise HTTPException(422, "Rooms must be a list, or * for all.")


def valid_code(code):
    code = code.strip()
    if not re.fullmatch(r"[A-Za-z0-9_-]{4,40}", code):
        raise HTTPException(422, "A class code is 4 to 40 letters, numbers, - or _.")
    return code


@app.get("/api/faculty/classes", dependencies=[Depends(faculty)])
def list_classes():
    return {"classes": [class_summary(c) for c in store.classes()],
            "all_rooms": [{"id": r.id, "title": r.title, "day": r.day, "exam": r.exam} for r in ROOMS.values()]}


@app.post("/api/faculty/classes", dependencies=[Depends(faculty)])
def make_class(d: ClassIn):
    code = valid_code(d.code)
    name = d.name.strip() or code
    rooms = valid_room_list(d.rooms if d.rooms is not None else "*")
    c = store.create_class(code, name, rooms, True if d.active is None else d.active)
    if not c:
        raise HTTPException(409, "A class with that code already exists.")
    return class_summary(c)


@app.patch("/api/faculty/classes/{cid}", dependencies=[Depends(faculty)])
def edit_class(cid: int, d: ClassIn):
    if not store.klass(cid):
        raise HTTPException(404, "That class was removed.")
    code = valid_code(d.code) if d.code else None
    rooms = valid_room_list(d.rooms) if d.rooms is not None else None
    res = store.update_class(cid, name=d.name.strip() or None, rooms=rooms, active=d.active, code=code)
    if res == "dup":
        raise HTTPException(409, "Another class already uses that code.")
    return class_summary(store.klass(cid))


@app.delete("/api/faculty/classes/{cid}", dependencies=[Depends(faculty)])
def drop_class(cid: int):
    if len(store.classes()) <= 1:
        raise HTTPException(409, "You cannot delete the only class. Make another first.")
    with machines_lock:
        for k in [k for k in machines if k[1] == cid]:
            del machines[k]
    store.delete_class(cid)
    return {"ok": True}


# -- account management ---------------------------------------------------------------------------------
@app.get("/api/faculty/accounts", dependencies=[Depends(faculty)])
def list_accounts(query: str = ""):
    classes = {c["id"]: c for c in store.classes()}
    out = []
    for a in store.accounts(query[:80]):
        mem = store.all("SELECT class, seen FROM members WHERE student=?", a["id"])
        out.append({"id": a["id"], "email": a["email"], "name": a["name"], "roll": a["roll"], "stream": a["stream"],
                    "created": a["created"], "locked": bool(a["locked"] and a["locked"] > time.time()),
                    "classes": [classes[m["class"]]["name"] for m in mem if m["class"] in classes],
                    "seen": max([m["seen"] for m in mem], default=a["created"])})
    return {"accounts": out, "total": len(out)}


def forget_student(sid):
    with machines_lock:
        for k in [k for k in machines if k[0] == sid]:
            del machines[k]


@app.post("/api/faculty/accounts/{sid}/password", dependencies=[Depends(faculty)])
def reset_password(sid: int):
    if not store.account(sid):
        raise HTTPException(404, "No such account.")
    temp = "depot-" + _secrets.token_hex(3)
    store.set_password(sid, temp)
    return {"ok": True, "password": temp}


@app.patch("/api/faculty/accounts/{sid}", dependencies=[Depends(faculty)])
def edit_account(sid: int, d: AccountEdit):
    if not store.account(sid):
        raise HTTPException(404, "No such account.")
    name = clean_name(d.name) if d.name is not None else None
    roll = re.sub(r"\s+", "", d.roll).upper() if d.roll is not None else None
    if roll is not None and not re.fullmatch(r"[A-Z0-9/_.-]{1,30}", roll):
        raise HTTPException(422, "That roll number is not valid.")
    if d.stream is not None and d.stream not in config.STREAMS:
        raise HTTPException(422, "That stream is not valid.")
    store.edit_account(sid, name=name, roll=roll, stream=d.stream)
    return {"ok": True}


@app.post("/api/faculty/accounts/{klass}/{sid}/reset", dependencies=[Depends(faculty)])
def reset_progress(klass: int, sid: int):
    """Clear one student's progress in one class (a fresh attempt), keeping the account."""
    forget_student(sid)
    for t in ("solves", "tries", "events", "commands"):
        store.run(f"DELETE FROM {t} WHERE student=? AND class=?", sid, klass)
    tell(sid, klass)
    return {"ok": True}


@app.delete("/api/faculty/accounts/{sid}", dependencies=[Depends(faculty)])
def delete_account(sid: int):
    forget_student(sid)
    store.delete_account(sid)
    live.send("removed", {"id": sid})
    return {"ok": True}


@app.get("/api/faculty/progress.csv", dependencies=[Depends(faculty)])
def export(klass: int):
    cls = store.klass(klass)
    if not cls:
        raise HTTPException(404, "That class was removed.")
    rooms = class_rooms(cls)
    out = io.StringIO()
    w = csv.writer(out)
    safe = lambda v: "'" + v if str(v)[:1] in "=+-@\t" else v
    when = lambda t: time.strftime("%Y-%m-%d %H:%M", time.localtime(t)) if t else ""
    total = sum(r.points for r in rooms.values()) or 1
    head = ["Email", "Roll number", "Name", "Stream", "Points", f"Percent of {total}", "Wrong answers", "Hints used"]
    for r in rooms.values():
        head += [f"{r.title}: solved of {len(r.questions)}", f"{r.title}: finished at"]
    w.writerow(head + ["Joined", "Last seen"])
    for p in store.board(rooms, klass):
        row = [safe(p["email"]), safe(p["roll"]), safe(p["name"]), p["stream"], p["points"], round(100 * p["points"] / total, 1), p["wrong"], p["hints"]]
        for rid in rooms:
            row += [len(p["rooms"][rid]["solved"]), when(p["rooms"][rid]["done"])]
        w.writerow(row + [when(p["joined"]), when(p["seen"])])
    fname = re.sub(r"[^A-Za-z0-9_-]+", "-", cls["name"])[:40]
    return Response("﻿" + out.getvalue(), media_type="text/csv; charset=utf-8",
                    headers={"Content-Disposition": f'attachment; filename="{fname}-{time.strftime("%Y-%m-%d")}.csv"'})


# ------------------------------------------------------------------------------------------------ pages


@app.get("/healthz")
def health():
    return {"ok": True}


@app.get("/faculty")
def faculty_page():
    return FileResponse(STATIC / "faculty.html")


@app.get("/")
@app.get("/room/{rid}")
def student_page(rid: str = ""):
    return FileResponse(STATIC / "index.html")


app.mount("/static", StaticFiles(directory=STATIC), name="static")
