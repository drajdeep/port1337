import re
from urllib.parse import parse_qsl

from ..sim.web import DepotCart
from .base import Q, Room, Task
from .common import add_attackbox


def build(m):
    add_attackbox(m)
    m.sites[m.ip] = DepotCart(m.s)
    m.targets[m.ip] = {"name": "depotcart", "ping": True, "ttl": 63, "vulns": set(), "os": "Linux 5.4 - 6.8",
                       "ports": [{"port": 80, "service": "http", "version": "nginx"}]}
    m.home_url = f"http://{m.ip}/"


def site(m):
    return m.sites[m.ip]


def parse_request(raw):
    """Pull the path and the form body out of a pasted, possibly edited, HTTP request."""
    lines = raw.replace("\r", "").split("\n")
    path = None
    if lines:
        first = lines[0].split()
        if len(first) >= 2 and first[0].upper() in ("GET", "POST"):
            path = first[1]
    if "" in lines:
        i = lines.index("")
        body = "&".join(x.strip() for x in lines[i + 1:] if x.strip())
    else:
        body = next((x.strip() for x in reversed(lines) if "=" in x and ":" not in x.split("=", 1)[0]), "")
    return path, body


def check_price(m, raw):
    s = site(m)
    path, body = parse_request(raw)
    params = dict(parse_qsl(body))
    if "item" not in params or "price" not in params:
        return False, "Keep the item and price fields in the body, for example item=drone&price=1&qty=1"
    r = s.handle("POST", path or "/checkout", "", body, {}, {})
    flag = re.search(r"FLAG\{[^}]+\}", r.body)
    if flag:
        return True, f"The server trusted the price you sent and charged you less. Receipt: {flag.group(0)}"
    return False, "The order went through, but at the real price. Lower the price field below what the item costs."


def check_role(m, raw):
    s = site(m)
    path, body = parse_request(raw)
    params = dict(parse_qsl(body))
    if "role" not in params:
        return False, "Keep the hidden role field in the request and change its value."
    r = s.handle("POST", path or "/account/update", "", body, {}, {})
    flag = re.search(r"FLAG\{[^}]+\}", r.body)
    if flag:
        return True, f"The server believed the role in your request. Admin code: {flag.group(0)}"
    return False, "Saved, but still as a standard user. Change the role field to admin."


FIX_P = {"server": "Look up the price on the server from the item name, and ignore the price the browser sends",
         "client": "Hide the price field with JavaScript so it cannot be seen",
         "readonly": "Mark the price field read-only in the form"}
FIX_A = {"server": "Decide the role on the server from the logged-in account, never from a form field",
         "rename": "Rename the role field to something hard to guess",
         "encrypt": "Base64-encode the role field in the form"}


def fix_price(m, value):
    s = site(m)
    if value != FIX_P["server"]:
        return False, "The browser can change anything it sends, including a read-only or hidden field."
    s.patch.add("server_price")
    if s.underpay_ok():
        return False, "A tampered price still got through."
    if not s.works():
        return False, "The shop stopped working."
    return True, "The price in the request is now ignored. Try tampering with it again, it will not help."


def fix_authz(m, value):
    s = site(m)
    if value != FIX_A["server"]:
        return False, "The browser can change anything it sends, however it is named or encoded."
    s.patch.add("server_authz")
    if s.promote_ok():
        return False, "The role field still made someone an admin."
    if not s.works():
        return False, "The shop stopped working."
    return True, "The role field is ignored now, and the server decides who is an admin."


ROOM = Room(
    id="depotcart", title="DepotCart", day="Day 4", level="Easy", minutes=60,
    summary="A shop sends the price and your account role inside the request, and trusts them. Catch a request, change it like Burp Suite would, and buy a drone for one rupee.",
    learn=["Intercepting requests", "Tampering hidden fields", "Why the client is never trusted", "Server-side validation"], build=build,
    tasks=[
        Task("See what the browser sends", """
<p>Open the <b>Browser</b> tab. DepotCart sells camera gear. Every request your browser sends is also written down for you: open the <b>Requests</b> view beside the page.</p>
<p>A tool like Burp Suite sits between your browser and the server. It catches each request so you can read it and change it before it goes on. We have the same thing here: the Requests view shows exactly what was sent, and the box in the task below lets you send a changed copy.</p>
<p>Buy a drone. Then look at the request. It is a POST to <code>/checkout</code>, and the body looks like:</p>
<pre class=cmd>item=drone&amp;price=4999&amp;qty=1</pre>
<p>The price is not decided by the server. It is sent by your browser, from a hidden field in the page. That is the mistake.</p>""", [
            Q("field", "Which field in the request body carries the amount you will be charged?", answer="price", shape="*****", hint="item, price or qty?"),
            Q("where", "Where did that price value come from?", kind="choice", answer="A hidden field inside the page, which the browser sent back",
              options=["The server decided it after the request", "A hidden field inside the page, which the browser sent back", "It is encrypted and cannot be changed"], hint="View the Buy form. The price is in it before you click."),
        ]),
        Task("Buy a drone for one rupee", """
<p>Because the server trusts the price in the request, you can change it. This is exactly what Burp's Repeater does: take a real request, edit a value, and send it again.</p>
<p>Below is the checkout request. Change the <code>price</code> to <code>1</code> and forward it. Keep the other fields.</p>
<pre class=cmd>POST /checkout HTTP/1.1
Host: depotcart
Content-Type: application/x-www-form-urlencoded

item=drone&amp;price=4999&amp;qty=1</pre>
<p>Edit the request in the box and send it. The server will charge whatever price you put.</p>""", [
            Q("tamper", "Edit and forward the checkout request so you pay less than the real price.", kind="code", check=check_price, points=25,
              shape="POST /checkout HTTP/1.1\n...\n\nitem=drone&price=1&qty=1", button="Forward request",
              hint="Paste the request and change price=4999 to price=1. You can even paste only the last line, item=drone&price=1&qty=1"),
            Q("receipt", "What receipt code did the underpaid order return?", answer=lambda s: s.flag("short_changed"), shape="FLAG{...}", points=10),
        ]),
        Task("Promote yourself to admin", """
<p>The same mistake hides in the account page. Open <b>Account</b> and save your profile. The request carries a hidden field, <code>role=standard</code>, that the browser sends back and the server believes.</p>
<pre class=cmd>POST /account/update HTTP/1.1
Host: depotcart
Content-Type: application/x-www-form-urlencoded

role=standard&amp;name=Reader</pre>
<p>Change the role and forward it.</p>""", [
            Q("promote", "Edit and forward the profile request to make yourself an administrator.", kind="code", check=check_role, points=25,
              shape="role=admin&name=Reader", button="Forward request", hint="Change role=standard to role=admin."),
            Q("admincode", "What admin code did the server return?", answer=lambda s: s.flag("self_promoted"), shape="FLAG{...}", points=10),
        ]),
        Task("Stop trusting the browser", """
<p>Both attacks share one root cause: the server believed a value that the browser controlled. The browser is in the attacker's hands, so anything it sends can be a lie. Choose the real fix for each.</p>""", [
            Q("fixp", "How should the server decide the price?", kind="patch", check=fix_price, options=list(FIX_P.values()), button="Apply and attack", points=15,
              hint="Hidden and read-only only stop an honest user. The attacker edits the raw request."),
            Q("fixa", "How should the server decide the role?", kind="patch", check=fix_authz, options=list(FIX_A.values()), button="Apply and attack", points=15,
              hint="Renaming or encoding a field does not stop someone who can read and edit the request."),
            Q("rule", "Complete the rule every web developer learns here: never trust the ___.", answer=["client", "user", "browser", "input", "user input", "client input"], shape="******", hint="It is the thing the attacker fully controls."),
        ]),
    ])
