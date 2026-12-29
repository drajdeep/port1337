"""Test room for Ice Station. A different service, on a port the exploit does not expect."""
from ...sim.windows import WinHost
from .kit import Q, Task, add_attackbox, exam, flag

port = lambda s: s.pick("port", [8081, 8088, 8090, 8181, 8888])
person = lambda s: s.pick("who", ["rohan", "sneha", "kabita", "arnab"])
ini = lambda s: f"Kiosk{s.num('ini', 1000, 9999)}"


def build(m):
    add_attackbox(m)
    s, p = m.s, person(m.s)
    win = WinHost("COPY-KIOSK", m.ip, {"Administrator": (500, "", True), "Guest": (501, "", False), p: (1003, "kiosk", False)}, {
        "C:\\HFS\\hfs.exe": "(binary data)\n", "C:\\HFS\\hfs.ini": f"version=2.3\nport={port(s)}\naccount=webadmin\npassword={ini(s)}\n",
        f"C:\\Users\\{p}\\Desktop\\prices.txt": "A4 black: Rs 2\nA4 colour: Rs 10\n",
        f"C:\\Users\\{p}\\Documents\\Receipts\\march.txt": f"Total: Rs 4120\n{s.flag('paid_in_full')}\n",
        "C:\\Users\\Administrator\\Desktop\\root.txt": s.flag("kiosk_owner") + "\n", "C:\\Windows\\win.ini": "; windows\n"})
    win.procs = [(a, b, "hfs.exe" if c == "notepad.exe" else c, d, u.replace("\\meera", "\\" + p)) for a, b, c, d, u in win.procs]
    ports = [(135, "msrpc", "Microsoft Windows RPC"), (3389, "ms-wbt-server", "Microsoft Terminal Services"), (port(s), "http", "HttpFileServer httpd 2.3")]
    m.targets[m.ip] = {"name": "COPY-KIOSK", "ping": False, "ttl": 127, "win": win, "vulns": {"hfs"}, "vport": str(port(s)), "os": "Microsoft Windows 7 / Server 2008",
                       "ports": [{"port": a, "service": b, "version": c} for a, b, c in ports], "info": "Service Info: Host: COPY-KIOSK; OS: Windows"}


ROOM = exam(
    id="x-file-kiosk", title="The File Kiosk", day="Test, Day 8", minutes=45, build=build,
    summary="A copy shop shares files from an old Windows computer. Find the weak service, get in and collect the evidence.",
    learn=["Scanning a silent host", "Matching an exploit to a service", "Setting module options", "Searching a Windows computer"],
    tasks=[
        Task("Scan", "<p>The kiosk is at <code>{IP}</code>. It may not answer a ping.</p>", [
            Q("port", "Which port runs the file-sharing web server?", answer=lambda s: str(port(s)), shape="Number", points=10),
            Q("version", "What is the version number of that server?", answer=["2.3", "httpfileserver 2.3", "httpfileserver httpd 2.3", "hfs 2.3"], shape="*.*", points=10)]),
        Task("Get in", "<p>Use Metasploit. Read the module's options carefully before you run it.</p>", [
            Q("module", "What is the full path of the exploit module that fits this service?", answer=["exploit/windows/http/rejetto_hfs_exec", "windows/http/rejetto_hfs_exec"], shape="exploit/...", points=15),
            Q("option", "Besides RHOSTS and LHOST, which option did you have to change from its default?", answer="RPORT", shape="*****", points=10),
            Q("root", "What flag is on the administrator's desktop?", answer=flag("kiosk_owner"), shape="FLAG{...}", points=20)]),
        Task("Search the computer", "<p>Look through the rest of the disk.</p>", [
            Q("receipt", "The kiosk operator keeps receipts. What flag is in one of them?", answer=flag("paid_in_full"), shape="FLAG{...}", points=15),
            Q("ini", "What web administrator password is stored in the file server's own settings file?", answer=ini, shape="Password", points=10),
            Q("fix", "The shop still needs this service. In one word, what should be done to the old server software?", answer=["update", "update it", "upgrade", "upgrade it", "patch", "patch it", "updated", "upgraded", "patched", "updating", "patching"], shape="One word", points=10)]),
    ])
