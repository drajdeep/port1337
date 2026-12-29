"""Simulated attack-box tools: ping, nmap, john, hashcat and curl."""
from __future__ import annotations

import re
import shlex
import time
from urllib.parse import urlsplit

from .hashes import md5, ntlm
from .shell import Res, Shell, Usage
from .vfs import FSError

IP = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")


class AttackShell(Shell):
    """The student's attack box: an ordinary shell plus hacking tools."""

    def target(self, ip):
        return self.m.targets.get(ip)

    def c_ping(self, a, i):
        pos = [x for x in a if not x.startswith("-") and not x.isdigit()]
        if not pos:
            raise Usage("usage error: Destination address required")
        ip, t = pos[0], self.target(pos[0])
        head = f"PING {ip} ({ip}) 56(84) bytes of data.\n"
        if t and t["ping"]:
            rows = [(f"64 bytes from {ip}: icmp_seq={k} ttl={t['ttl']} time={12 + k}.{k} ms\n", 500) for k in range(1, 5)]
            return Res(chunks=[(head, 0)] + rows + [(f"\n--- {ip} ping statistics ---\n4 packets transmitted, 4 received, 0% packet loss\n", 100)])
        return Res(chunks=[(head, 0), (f"\n--- {ip} ping statistics ---\n4 packets transmitted, 0 received, 100% packet loss\n", 2200)], code=1)

    # -- nmap ----------------------------------------------------------------------------------------
    def c_nmap(self, a, i):
        if not a:
            return Res("Usage: nmap [options] target\nTry:  nmap -h\n")
        if a[0] in ("-h", "--help"):
            return Res("nmap options supported here:\n  -Pn  -sV  -sC  -A  -O  -sS  -sT  -v  -T0..-T5  -F  -p PORTS  -p-\n"
                       "  --script vuln   --script smb-vuln-ms17-010   -oN FILE\n")
        o = {"pn": False, "sv": False, "sc": False, "os": False, "scripts": "", "ports": None, "save": None}
        pos, k = [], 0
        while k < len(a):
            x = a[k]
            nxt = a[k + 1] if k + 1 < len(a) else ""
            if x in ("-Pn", "-P0"): o["pn"] = True
            elif x == "-sV": o["sv"] = True
            elif x == "-sC": o["sc"] = True
            elif x == "-A": o["sv"] = o["sc"] = o["os"] = True
            elif x in ("-O", "-sS"):
                if self.user != "root":
                    return Res(err=f"{'TCP/IP fingerprinting (for OS scan)' if x == '-O' else 'You requested a scan type which'} requires root privileges.\nQUITTING!\nTry it with sudo.\n", code=1)
                o["os"] = o["os"] or x == "-O"
            elif x in ("-sT", "-v", "-vv", "-n", "--open", "--reason", "-F") or re.match(r"^-T[0-5]$", x) or x.startswith("--min-rate="): pass
            elif x == "--min-rate": k += 1
            elif x == "-p-": o["ports"] = [(1, 65535)]
            elif x.startswith("-p"):
                spec = x[2:]
                if not spec:
                    spec, k = nxt, k + 1
                try:
                    o["ports"] = [(int(p.split("-")[0] or 1), int(p.split("-")[-1] or 65535)) for p in spec.split(",")]
                except ValueError:
                    return Res(err="Error #485: Your port specifications are illegal.\nQUITTING!\n", code=1)
            elif x.startswith("--script"):
                if "=" in x: o["scripts"] = x.split("=", 1)[1]
                else: o["scripts"], k = nxt, k + 1
            elif x in ("-oN", "-oA"): o["save"], k = nxt, k + 1
            elif x.startswith("-"):
                return Res(err=f"nmap: unrecognized option '{x}'\nSee the output of nmap -h for a summary of options.\n", code=1)
            else: pos.append(x)
            k += 1
        chunks = [(f"Starting Nmap 7.95 ( https://nmap.org ) at {time.strftime('%Y-%m-%d %H:%M %Z')}\n", 200)]
        if not pos:
            return Res(chunks=chunks + [("WARNING: No targets were specified, so 0 hosts scanned.\nNmap done: 0 IP addresses (0 hosts up) scanned in 0.04 seconds\n", 100)], code=1)
        ip = pos[0]
        if not IP.match(ip):
            return Res(chunks=chunks + [(f'Failed to resolve "{ip}".\nNmap done: 0 IP addresses (0 hosts up) scanned in 0.10 seconds\n', 300)], code=1)
        t = self.target(ip)
        if not t or not (t["ping"] or o["pn"]):
            if o["pn"]:
                txt = f"Nmap scan report for {ip}\nHost is up.\nAll scanned ports on {ip} are in ignored states.\n\nNmap done: 1 IP address (1 host up) scanned in 201.33 seconds\n"
            else:
                txt = ("Note: Host seems down. If it is really up, but blocking our ping probes, try -Pn\n"
                       "Nmap done: 1 IP address (0 hosts up) scanned in 3.11 seconds\n")
            return Res(chunks=chunks + [(txt, 2200)], code=0)
        rng = o["ports"]
        ports = [p for p in t["ports"] if (any(lo <= p["port"] <= hi for lo, hi in rng) if rng else p.get("common", True))]
        scanned = sum(hi - lo + 1 for lo, hi in rng) if rng else 1000
        body = f"Nmap scan report for {ip}\nHost is up (0.14s latency).\n"
        if scanned > len(ports):
            body += f"Not shown: {scanned - len(ports)} closed tcp ports (conn-refused)\n"
        if ports:
            body += f"\n{'PORT':<10}{'STATE':<6}{'SERVICE':<15}{'VERSION' if o['sv'] else ''}".rstrip() + "\n"
            for p in ports:
                body += f"{str(p['port']) + '/tcp':<10}{'open':<6}{p['service']:<15}{p['version'] if o['sv'] else ''}".rstrip() + "\n"
        if o["sv"] and t.get("info"):
            body += t["info"] + "\n"
        if o["os"]:
            body += f"OS details: {t['os']}\n"
        wait = 1800 + (1500 if o["sv"] else 0)
        sc = (t.get("safe_scripts", "") if o["sc"] else "")
        names = [s.strip() for s in o["scripts"].split(",") if s.strip()]
        seen = {p["port"] for p in ports}
        for name, port, text in t.get("vuln_scripts", []):
            if port in seen and any(n in ("vuln", "all", name, "smb-vuln*", "smb-vuln-*") for n in names):
                sc += text; wait += 1200
        if sc:
            body += "\nHost script results:\n" + sc
        tail = f"\nNmap done: 1 IP address (1 host up) scanned in {wait / 130:.2f} seconds\n"
        if o["save"]:
            try:
                self.save(o["save"], body + tail, False)
            except FSError as e:
                return Res(err=f"Failed to open normal output file {o['save']} for writing: {e}\n", code=1)
        return Res(chunks=chunks + [(body, wait), (tail, 200)])

    # -- password cracking ------------------------------------------------------------------------------
    @staticmethod
    def parse_hashes(text):
        got = []
        for l in text.splitlines():
            p = l.strip().split(":")
            if len(p) >= 4 and re.fullmatch(r"[0-9a-fA-F]{32}", p[3]):
                got.append((p[0], p[3].lower(), l.strip()))
            elif len(p) == 2 and re.fullmatch(r"[0-9a-fA-F]{32}", p[1]):
                got.append((p[0], p[1].lower(), l.strip()))
            elif re.fullmatch(r"[0-9a-fA-F]{32}", p[0]):
                got.append(("?", p[0].lower(), l.strip()))
        return got[:50]

    def crack(self, hashes, fn, words):
        table = {fn(w[:64]): w for w in words.splitlines()[:2000] if w}
        new = []
        for user, h, _ in hashes:
            if h in table and (fn.__name__, h) not in self.m.cracked:
                self.m.cracked[(fn.__name__, h)] = table[h]
                new.append((user, table[h]))
        return new

    def c_john(self, a, i):
        fmt = wl = None
        show, pos = False, []
        for x in a:
            if x.lower().startswith(("--format=", "-format=")): fmt = x.split("=", 1)[1].lower()
            elif x.startswith(("--wordlist=", "-w=", "--w=")): wl = self.tilde(x.split("=", 1)[1])
            elif x in ("--show", "-show"): show = True
            elif x.startswith("-"): return Res(err=f'Unknown option: "{x}"\n', code=1)
            else: pos.append(x)
        if not pos:
            return Res("John the Ripper (practice edition)\nUsage: john [--format=NT|raw-md5] [--wordlist=FILE] [--show] HASHFILE\n")
        try:
            hashes = self.parse_hashes(self.host.fs.read(pos[0], self.cwd, self.cred))
        except FSError as e:
            return Res(err=f"{e}: {pos[0]}\n".replace("No such", "fopen: No such"), code=1)
        if not hashes:
            return Res(err="No password hashes loaded (see FAQ)\n", code=1)
        fn = {"nt": ntlm, "raw-md5": md5, "nt-old": ntlm}.get(fmt or "")
        if fmt and not fn:
            return Res(err=f"Unknown ciphertext format name requested: {fmt}\nFormats here: NT, raw-md5\n", code=1)
        if show:
            rows = [f"{u}:{self.m.cracked[(f.__name__, h)]}" for u, h, _ in hashes for f in ([fn] if fn else [ntlm, md5])
                    if (f.__name__, h) in self.m.cracked]
            return Res("".join(r + "\n" for r in rows) + f"\n{len(rows)} password hash{'es' * (len(rows) != 1)} cracked, {len(hashes) - len(rows)} left\n")
        if not fn:
            return Res('Warning: detected hash type "LM", but the string is also recognized as "NT"\n'
                       'Use the "--format=NT" option to force loading these as that type instead\n'
                       'Warning: the string is also recognized as "Raw-MD5"\n'
                       'Use the "--format=raw-md5" option to force loading these as that type instead\n'
                       "0 password hashes cracked\n")
        if not wl:
            return Res(err="No wordlist given. A full brute force would take days here.\nTry: --wordlist=/usr/share/wordlists/rockyou.txt\n", code=1)
        try:
            words = self.host.fs.read(wl, self.cwd, self.cred)
        except FSError as e:
            return Res(err=f"fopen: {wl}: {e}\n", code=1)
        uniq = {h for _, h, _ in hashes}
        left = [h for h in hashes if (fn.__name__, h[1]) not in self.m.cracked]
        if not left:
            return Res(f"Loaded {len(uniq)} password hash{'es' * (len(uniq) != 1)} with no different salts ({fmt.upper()})\n"
                       "No password hashes left to crack (see FAQ)\nUse --show to see cracked passwords\n")
        new = self.crack(hashes, fn, words)
        chunks = [(f"Using default input encoding: UTF-8\nLoaded {len(uniq)} password hash{'es' * (len(uniq) != 1)} with no different salts ({fmt.upper()})\nPress Ctrl-C to abort\n", 300)]
        chunks += [(f"\x1b[33m{w:<16}\x1b[0m ({u})\n", 900) for u, w in new]
        chunks.append((f"{len(new)}g 0:00:00:0{1 + len(new)} DONE ({time.strftime('%Y-%m-%d %H:%M')})\n"
                       f'Use the "--show --format={fmt}" options to display all of the cracked passwords reliably\nSession completed.\n', 600))
        return Res(chunks=chunks)

    def c_hashcat(self, a, i):
        mode, pos, show, k = None, [], False, 0
        while k < len(a):
            if a[k] == "-m": mode, k = (a[k + 1] if k + 1 < len(a) else None), k + 1
            elif a[k] == "-a": k += 1
            elif a[k] == "--show": show = True
            elif a[k].startswith("-"): pass
            else: pos.append(a[k])
            k += 1
        if not pos:
            return Res("Usage: hashcat -m MODE -a 0 HASHFILE WORDLIST\n  -m 0     MD5\n  -m 1000  NTLM\n")
        fn = {"0": md5, "1000": ntlm}.get(mode or "0")
        if not fn:
            return Res(err=f"Hash-mode {mode} is not available here. Use 0 (MD5) or 1000 (NTLM).\n", code=1)
        if re.fullmatch(r"[0-9a-fA-F]{32}", pos[0]):
            hashes = [("?", pos[0].lower(), pos[0])]
        else:
            hashes = self.parse_hashes(self.host.fs.read(pos[0], self.cwd, self.cred))
        if not hashes:
            return Res(err="No hashes loaded.\n", code=1)
        if not show:
            if len(pos) < 2:
                return Res(err="Add a wordlist, for example /usr/share/wordlists/rockyou.txt\n", code=1)
            self.crack(hashes, fn, self.host.fs.read(pos[1], self.cwd, self.cred))
        done = sorted({f"{h}:{self.m.cracked[(fn.__name__, h)]}" for _, h, _ in hashes if (fn.__name__, h) in self.m.cracked})
        if show:
            return Res("".join(d + "\n" for d in done))
        return Res(chunks=[("hashcat (v6.2.6) starting\n\nDictionary cache built\n", 400)] + [(d + "\n", 800) for d in done] +
                   [(f"\nStatus...........: {'Cracked' if done else 'Exhausted'}\nRecovered........: {len(done)}/{len({h for _, h, _ in hashes})}\n", 500)])

    # -- web -----------------------------------------------------------------------------------------------
    def c_curl(self, a, i):
        hdr, body, cookies, show, pos, k, get = {}, None, "", False, [], 0, False
        method = None
        while k < len(a):
            x, nxt = a[k], a[k + 1] if k + 1 < len(a) else ""
            if x in ("-i", "--include"): show = True
            elif x in ("-s", "-L", "-k", "-v", "-sS"): pass
            elif x in ("-G", "--get"): get = True
            elif x in ("-d", "--data", "--data-raw"): body, k = (body + "&" if body else "") + nxt, k + 1
            elif x == "--data-urlencode":
                from urllib.parse import quote_plus
                key, _, v = nxt.partition("=")
                body, k = (body + "&" if body else "") + f"{key}={quote_plus(v)}", k + 1
            elif x in ("-b", "--cookie"): cookies, k = nxt, k + 1
            elif x == "-X": method, k = nxt, k + 1
            elif x == "-H":
                n, _, v = nxt.partition(":")
                hdr[n.strip()] = v.strip(); k += 1
            elif x.startswith("-"): return Res(err=f"curl: option {x}: is not available here\n", code=2)
            else: pos.append(x)
            k += 1
        if not pos:
            return Res(err="curl: try 'man curl' for examples\n", code=2)
        url = pos[0] if "://" in pos[0] else "http://" + pos[0]
        if " " in url:
            return Res(err="curl: (3) URL rejected: Malformed input to a URL function\nSpaces must be written as %20 or + in a URL.\n", code=3)
        if get and body:
            url, body = url + ("&" if "?" in url else "?") + body, None
        try:
            u = urlsplit(url)
        except ValueError:
            return Res(err="curl: (3) URL rejected: Bad hostname\n", code=3)
        app = self.m.web(u.netloc)
        if not app:
            return Res(err=f"curl: (7) Failed to connect to {u.hostname} port {u.netloc.partition(':')[2] or 80}: Connection refused\n", code=7)
        jar = {p.split("=", 1)[0].strip(): p.split("=", 1)[1] for p in cookies.split(";") if "=" in p}
        r = app.handle(method or ("POST" if body is not None else "GET"), u.path or "/", u.query, body or "", jar, hdr)
        head = f"HTTP/1.1 {r.status_line}\n" + "".join(f"{n}: {v}\n" for n, v in r.headers) + "\n" if show else ""
        return Res(head + r.body + ("" if r.body.endswith("\n") else "\n"))

    # -- openssl (simulated) ------------------------------------------------------------------------------
    def c_openssl(self, a, i):
        if not a:
            return Res(err="usage: openssl command [ options ]\nHere: version, dgst, enc, rand\n", code=1)
        cmd, rest = a[0], a[1:]
        if cmd == "version":
            return Res("OpenSSL 3.0.13 (practice edition)\n")
        if cmd == "rand":
            import base64 as _b64, os as _os
            n = next((int(x) for x in rest if x.isdigit()), 16)
            raw = _os.urandom(max(1, min(64, n)))
            return Res((_b64.b64encode(raw).decode() if "-base64" in rest else raw.hex()) + "\n")
        if cmd == "dgst":
            return self._ossl_dgst(rest)
        if cmd == "enc":
            return self._ossl_enc(rest)
        return Res(err=f"openssl: '{cmd}' is not supported in this practice terminal. Try: version, dgst, enc.\n", code=1)

    def _read(self, path):
        return self.host.fs.read(path, self.cwd, self.cred)

    @staticmethod
    def _pick(rest, *names):
        for nm in names:
            if nm in rest:
                k = rest.index(nm)
                if k + 1 < len(rest):
                    return rest[k + 1]
        return None

    def _password(self, rest):
        k = self._pick(rest, "-k", "-pass")
        if k is None:
            return None
        return k.split("pass:", 1)[1] if k.startswith("pass:") else k

    def _ossl_dgst(self, rest):
        import hashlib as _h
        algo = next((x[1:] for x in rest if x.lstrip("-") in ("sha256", "sha1", "md5", "sha512")), "sha256")
        files = [x for x in rest if not x.startswith("-") and x not in (algo,)]
        # signature verification: openssl dgst -sha256 -verify pub.pem -signature sig file
        if "-verify" in rest:
            pub = self._pick(rest, "-verify")
            sig = self._pick(rest, "-signature")
            target = [f for f in files if f not in (pub, sig)]
            if not (pub and sig and target):
                return Res(err="openssl: need -verify PUB -signature SIG FILE\n", code=1)
            try:
                self._read(pub)
                sigraw = self._read(sig)
                data = self._read(target[0])
            except FSError as e:
                return Res(err=f"openssl: {e}\n", code=1)
            import base64
            try:
                vouched = base64.b64decode(sigraw).decode("utf-8", "replace")
            except Exception:
                vouched = ""
            import hashlib as _h2
            good = vouched.startswith("LABSIG:") and vouched[7:] == _h2.sha256(data.encode()).hexdigest()
            return Res("Verified OK\n") if good else Res(err="Verification Failure\n", code=1)
        out = ""
        for f in files:
            try:
                data = self._read(f)
            except FSError as e:
                return Res(err=f"{f}: {e}\n", code=1)
            try:
                digest = _h.new(algo, data.encode(), usedforsecurity=False).hexdigest()
            except ValueError:
                return Res(err=f"openssl: unknown digest {algo}\n", code=1)
            out += f"{algo.upper().replace('SHA', 'SHA2-') if algo.startswith('sha') and algo != 'sha1' else algo.upper()}({f})= {digest}\n"
        return Res(out or "openssl: no input file\n", code=0 if files else 1)

    def _ossl_enc(self, rest):
        import os as _os
        decrypt = "-d" in rest
        inf = self._pick(rest, "-in")
        outf = self._pick(rest, "-out")
        pw = self._password(rest)
        if not inf:
            return Res(err="openssl enc: give -in FILE\n", code=1)
        if pw is None:
            return Res(err="openssl enc: give a password with -k PASSWORD or -pass pass:PASSWORD\n", code=1)
        try:
            data = self._read(inf)
        except FSError as e:
            return Res(err=f"openssl: {e}\n", code=1)
        if decrypt:
            if not data.startswith("Salted__"):
                return Res(err="bad magic number\n", code=1)
            token = data[8:].strip().split("\n")[0]
            rec = self.m.enc.get(token)
            if not rec or rec[0] != pw:
                return Res(err="bad decrypt\n140000000000000:error:1C800064:Provider routines:ossl_cipher_unpadblock:bad decrypt\n", code=1)
            plain = rec[1]
            if outf:
                self.host.fs.write(outf, plain, self.cwd, self.cred, self.umask)
                return Res()
            return Res(plain if plain.endswith("\n") else plain + "\n")
        token = _os.urandom(8).hex()
        self.m.enc[token] = (pw, data)
        blob = f"Salted__{token}\n"
        if outf:
            self.host.fs.write(outf, blob, self.cwd, self.cred, self.umask)
            return Res()
        return Res(blob)

    def c_msfconsole(self, a, i):
        from .msf import Console
        from .shell import Push
        quiet = "-q" in a
        con = Console(self.m, self)
        chunks = [] if quiet else [(
            "Metasploit practice console (simulated)\n\n"
            "       =[ metasploit v6.4 practice edition            ]\n"
            f"+ -- --=[ {len(con.mods)} modules loaded, all aimed at lab machines  ]\n\n"
            "Type help to see the commands.\n\n", 1500)]
        raise Push(con, chunks)


def split_args(line):
    try:
        return shlex.split(line, posix=True)
    except ValueError:
        return line.split()
