"""Test room for DepotCart."""
from ...sim.exam_sites import FestPass
from ..burp import parse_request
from .kit import Q, Task, add_attackbox, exam


def build(m):
    add_attackbox(m)
    m.sites[m.ip] = FestPass(m.s)
    m.targets[m.ip] = {"name": "festpass", "ping": True, "ttl": 63, "vulns": set(), "os": "Linux 5.4 - 6.8", "ports": [{"port": 80, "service": "http", "version": "nginx"}]}
    m.home_url = f"http://{m.ip}/"


def forward(needle):
    def check(m, raw):
        path, body = parse_request(raw)
        if not path:
            return False, "Paste the whole request, starting with its POST line."
        r = m.sites[m.ip].handle("POST", path.split("?")[0], "", body, {}, {})
        if m.s.flag(needle) in r.body:
            return True, "The server accepted it."
        return False, "The server answered, but you did not get what the task asks for."
    return check


PRICE = ["Hide the discount field with CSS so that visitors cannot see it", "Check in JavaScript that the discount is 0 before the form is sent",
         "Work out the discount on the server and ignore any value sent by the browser", "Send the discount in a cookie instead of a form field"]
ROLE = ["Encode the tier with Base64", "Read the tier from the account stored on the server and ignore the one in the request", "Rename the field to something hard to guess", "Accept the tier only when the request is a POST"]


def fix(kind, right, still):
    def check(m, value):
        if value != right:
            return False, "The attack still works."
        s = m.sites[m.ip]
        s.patch.add(kind)
        return (False, "The attack still works.") if getattr(s, still)() else (True, "The attack no longer works.")
    return check


ROOM = exam(
    id="x-festpass", title="FestPass", day="Test, Day 4", minutes=40, build=build,
    summary="A festival sells tickets online and trusts its visitors too much. Read what the browser sends, change it, and then repair the site.",
    learn=["Reading HTTP requests", "Tampering with hidden fields", "Server-side validation"],
    tasks=[
        Task("Look at the traffic", "<p>Use the site in the <b>Browser</b> tab and study what it sends in the <b>Requests</b> view.</p>", [
            Q("field", "Which hidden field in the booking request affects how much you pay?", answer="discount", shape="Field name", points=10),
            Q("path", "To which path is the profile form sent?", answer=["/profile/save", "profile/save"], shape="/*******/****", points=10)]),
        Task("Change the requests", "<p>Paste a complete, edited request into each box. It is sent to the site exactly as you write it.</p>", [
            Q("book", "Book a concert seat for half price or less.", kind="code", check=forward("front_row"), points=25, shape="POST /... HTTP/1.1", button="Send request"),
            Q("tier", "Give your profile the highest tier on the site.", kind="code", check=forward("backstage"), points=25, shape="POST /... HTTP/1.1", button="Send request")]),
        Task("Repair the site", "<p>Choose one repair for each weakness. The room then attacks the site again.</p>", [
            Q("fixprice", "Which change stops the cheap booking?", kind="patch", check=fix("price", PRICE[2], "cheap"), options=PRICE, button="Apply and test", points=10),
            Q("fixrole", "Which change stops visitors choosing their own tier?", kind="patch", check=fix("role", ROLE[1], "promoted"), options=ROLE, button="Apply and test", points=10),
            Q("tool", "Name the Burp Suite tool that lets you edit one captured request and send it again and again.", answer=["repeater", "burp repeater"], shape="********", points=10)]),
    ])
