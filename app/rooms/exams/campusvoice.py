"""Test room for ShelfTalk. The site deletes <script> tags, so another kind of payload is needed."""
import re

from ...sim.exam_sites import CampusVoice
from ...sim.web import Collector
from .kit import Q, Task, add_attackbox, exam, flag, verdict


def build(m):
    add_attackbox(m)
    log = Collector()
    m.sites[m.attack_ip] = log
    m.sites[m.ip] = CampusVoice(m.s, log, m.attack_ip)
    m.targets[m.ip] = {"name": "campusvoice", "ping": True, "ttl": 63, "vulns": set(), "os": "Linux 5.4 - 6.8", "ports": [{"port": 80, "service": "http", "version": "nginx"}]}
    m.home_url = f"http://{m.ip}/"


@verdict
def reflected(m, v):
    return m.sites[m.ip].runs(v) and bool(re.search(r"alert\s*[(`]", v))


@verdict
def forged(m, v):
    return m.sites[m.ip].warden_opens(v, m.ip)


XSS = ["Delete more tag names, such as img and svg, from every message", "Turn characters such as < and > into HTML entities whenever visitor text is written into a page",
       "Limit messages to 200 characters", "Let only logged-in students post messages"]
CSRF = ["Put a secret, unpredictable token in the form and check it on the server", "Send the phone number in the address instead of the form body", "Ask for the phone number twice in the form", "Rename the field from phone to something harder to guess"]


def fix(kind, right):
    def check(m, value):
        if value != right:
            return False, "The attack still works."
        s = m.sites[m.ip]
        s.patch.add(kind)
        return True, "The attack no longer works."
    return check


ROOM = exam(
    id="x-campusvoice", title="CampusVoice", day="Test, Days 6 and 7", minutes=60, build=build,
    summary="Students post complaints that the hostel warden reads. The site filters some input, but not well enough. Show what can go wrong, then repair it.",
    learn=["Cross-site scripting", "Getting past a weak filter", "Cross-site request forgery", "Repairing both"],
    tasks=[
        Task("The filter", "<p>The site is in the <b>Browser</b> tab. It changes some of what visitors type. Find out what it changes, and what it misses. The <b>Find</b> page repeats the topic you search for.</p>", [
            Q("removed", "Which HTML tag does the site remove from your text?", answer=["script", "<script>", "script tag", "<script> tag", "the script tag"], shape="******", points=10),
            Q("reflected", "Give a topic for the Find page that runs `alert(1)` in the visitor's browser, with no click needed.", kind="code", check=reflected, points=20, shape="Your payload", button="Test it")]),
        Task("The warden", "<p>The warden is logged in and reads every new post on the board. You have a request logger at <code>http://{ATTACK}/</code>, which writes down anything sent to an address under it, such as <code>http://{ATTACK}/log?c=...</code>. You can open it in the lab browser.</p>", [
            Q("cookie", "Steal the warden's session cookie. What is its value?", answer=flag("warden_pass"), shape="FLAG{...}", points=25)]),
        Task("The recovery phone", "<p>Log in with <code>student</code> and <code>student123</code> and study the settings page. The warden has the same page.</p>", [
            Q("csrf", "Write an HTML page that changes the recovery phone of whoever opens it, with no click needed. It is opened by the logged-in warden.", kind="code", check=forged, points=25, shape="Your page", button="Send it to the warden"),
            Q("samesite", "Which cookie attribute tells the browser not to attach a cookie to requests that come from other sites?", answer=["samesite", "same-site", "samesite=strict", "samesite=lax"], shape="********", points=5)]),
        Task("The repair", "<p>Choose one repair for each weakness.</p>", [
            Q("fixxss", "Which change stops the script attacks?", kind="patch", check=fix("encode", XSS[1]), options=XSS, button="Apply and test", points=10),
            Q("fixcsrf", "Which change stops the forged request?", kind="patch", check=fix("csrf", CSRF[0]), options=CSRF, button="Apply and test", points=5)]),
    ])
