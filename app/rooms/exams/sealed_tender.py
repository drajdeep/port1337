"""Test room for The Strongroom."""
import base64
import hashlib

from ...sim.hashes import md5
from .kit import Q, Task, add_attackbox, exam, flag, verdict

D = "/home/student/tender/"
FIRMS = ["north", "south", "east", "west"]
sha = lambda t: hashlib.sha256(t.encode()).hexdigest()
altered = lambda s: s.pick("altered", FIRMS)
genuine = lambda s: s.num("genuine", 1, 3)
word = lambda s: s.pick("clerk", ["butterfly", "coffee", "elephant", "rainbow", "matrix", "thunder", "summer", "tiger"])
amount = lambda s, k: s.num("lakh", 20, 60) + k * 7
notice = lambda s: f"TENDER NOTICE {s.num('ref', 10000, 99999)}\nBids close at 17:00. Late bids are refused.\n"
letter = lambda s, k: f"AWARD LETTER\nThe harbour repair contract is awarded for Rs {amount(s, k)} lakh.\nSigned: Tender Board\n"


def build(m):
    add_attackbox(m)
    s, fs = m.s, m.hosts["attackbox"].fs
    put = lambda n, t: fs.put(D + n, t, "student")
    fs.put(D, owner="student")
    put("notice.txt", notice(s))
    sums = ""
    for i, f in enumerate(FIRMS):
        text = f"BID FROM {f.upper()} WORKS\nPrice: Rs {40 + 3 * i} lakh\nTime: {8 + i} months\n"
        sums += f"{sha(text)}  bid-{f}.txt\n"
        put(f"bid-{f}.txt", text.replace("Price: Rs ", "Price: Rs 1") if f == altered(s) else text)
    put("SHA256SUMS", sums)
    put("clerk.hash", f"clerk:{md5(word(s))}\n")
    tok = sha("offer" + s.flag("reserve_price"))[:16]
    m.enc[tok] = (word(s), f"RESERVE PRICE FILE\nReference: {s.flag('reserve_price')}\n")
    put("offer.enc", f"Salted__{tok}\n")
    put("offer-note.txt", "Encrypted with AES-256-CBC. The clerk used the same password as for the office login (see clerk.hash).\n")
    for k in (1, 2, 3):
        put(f"award-{k}.txt", letter(s, k))
    put("award.sig", base64.b64encode(("LABSIG:" + sha(letter(s, genuine(s)))).encode()).decode())
    put("board-pub.pem", "-----BEGIN PUBLIC KEY-----\nMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE\n-----END PUBLIC KEY-----\n")
    put("reply.txt", "We accept the award.\n")


@verdict
def replied(m):
    n = m.hosts["attackbox"].fs.peek(D + "reply.enc")
    got = m.enc.get(n.content[8:].strip()) if n and n.kind == "f" and n.content.startswith("Salted__") else None
    return bool(got) and got[0] == "harbour2026" and got[1].strip() == "We accept the award."


ROOM = exam(
    id="x-sealed-tender", title="The Sealed Tender", day="Test, Day 2", minutes=45, build=build,
    summary="A tender office suspects that a bid was altered and an award letter was forged. Examine its files and find the proof.",
    learn=["File integrity", "Password hashes", "Symmetric encryption", "Digital signatures"],
    tasks=[
        Task("Integrity", "<p>Open the <b>Attack box</b> terminal. All the files are in the folder <code>tender</code>. The office published the hashes of the original bids in <code>SHA256SUMS</code>.</p>", [
            Q("notice", "What is the SHA-256 hash of notice.txt?", answer=lambda s: sha(notice(s)), shape="64 hex characters", points=10),
            Q("altered", "One bid was changed after the hashes were published. Which file?", answer=lambda s: [f"bid-{altered(s)}.txt", f"bid-{altered(s)}"], shape="bid-*****.txt", points=15)]),
        Task("The encrypted file", "<p>The file <code>offer.enc</code> holds the reserve price. The office left a note about it, and a password hash.</p>", [
            Q("algo", "Which hash algorithm was used in clerk.hash?", answer=["md5", "raw-md5"], shape="***", points=10),
            Q("word", "What is the clerk's password?", answer=word, shape="Password", points=15),
            Q("offer", "What is the reference inside offer.enc?", answer=flag("reserve_price"), shape="FLAG{...}", points=15),
            Q("reply", "Encrypt reply.txt with AES-256-CBC and the password `harbour2026`. Save the result as reply.enc in the same folder.", kind="check", check=replied, points=10)]),
        Task("The award letter", "<p>Three award letters are in circulation, and only one was signed by the board. The signature is <code>award.sig</code> and the board's public key is <code>board-pub.pem</code>. The signature was made with SHA-256.</p>", [
            Q("genuine", "Which letter is genuine?", answer=lambda s: [f"award-{genuine(s)}.txt", f"award-{genuine(s)}"], shape="award-*.txt", points=15),
            Q("key", "Which of the board's keys was used to create the signature?", answer=["private", "private key", "the private key", "its private key"], shape="******* key", points=10)]),
    ])
