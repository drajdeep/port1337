import base64
import hashlib

from ..sim.hashes import WORDLIST, md5
from .base import Q, Room, Task
from .common import add_attackbox

# Fixed content, so the integrity hashes are the same for everyone (a hash is not a secret).
FIRMWARE = ("DEPOT ROUTER FIRMWARE\nversion: 2.4.1\nbuild: release\n"
            "checksum-note: verify this file before flashing it to the router.\n")
FIRMWARE_TAMPERED = FIRMWARE.replace("build: release", "build: release\nbackdoor: 10.0.0.9:4444")
FW_HASH = hashlib.sha256(FIRMWARE.encode()).hexdigest()

CONTRACT = ("SUPPLY AGREEMENT\nParty A agrees to deliver 200 crates per month to Party B.\n"
            "Signed on behalf of the depot.\n")
CONTRACT_HASH = hashlib.sha256(CONTRACT.encode()).hexdigest()
CONTRACT_FORGED = CONTRACT.replace("200 crates", "2000 crates")
SIGNATURE = base64.b64encode(("LABSIG:" + CONTRACT_HASH).encode()).decode()


def vault_pw(s):
    return s.pick("vault", ["tiderunner", "saltspray", "harbourlight", "deepcurrent", "northstar"])


def leaked_word(s):
    return s.pick("leak", ["sunshine", "iloveyou", "cricket", "monsoon", "princess", "chocolate"])


def build(m):
    add_attackbox(m)
    s = m.s
    fs = m.hosts["attackbox"].fs
    d = "/home/student/strongroom/"
    fs.put(d, owner="student")
    # 1. integrity: a genuine firmware, a tampered mirror, and the published checksum
    fs.put(d + "firmware.bin", FIRMWARE, "student")
    fs.put(d + "firmware-mirror.bin", FIRMWARE_TAMPERED, "student")
    fs.put(d + "SHA256SUMS", f"{FW_HASH}  firmware.bin\n", "student")
    # 2. AES: an encrypted vault, with the password in a readme
    token = hashlib.sha256(f"vault{s.flag('in_the_vault')}".encode()).hexdigest()[:16]
    m.enc[token] = (vault_pw(s), f"Vault contents:\nThe safe combination is {s.flag('in_the_vault')}\n")
    fs.put(d + "vault.enc", f"Salted__{token}\n", "student")
    fs.put(d + "vault-readme.txt", f"Reminder: the vault file is AES encrypted.\nPassword: {vault_pw(s)}\n"
           "Decrypt it with:  openssl enc -aes-256-cbc -d -in vault.enc -k PASSWORD\n", "student")
    # 3. a leaked MD5 password hash, to crack
    fs.put(d + "leaked.hash", f"victim:{md5(leaked_word(s))}\n", "student")
    # 4. signatures: a genuine contract, a forged one, a signature and a public key
    fs.put(d + "contract.txt", CONTRACT, "student")
    fs.put(d + "contract-forged.txt", CONTRACT_FORGED, "student")
    fs.put(d + "contract.sig", SIGNATURE, "student")
    fs.put(d + "depot-pub.pem", "-----BEGIN PUBLIC KEY-----\nMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE\n-----END PUBLIC KEY-----\n", "student")


ROOM = Room(
    id="strongroom", title="The Strongroom", day="Day 2", level="Easy", minutes=75,
    summary="Everything in cryptography does one of three jobs: hide a secret, prove a file is unchanged, or prove who sent it. Use OpenSSL to do all three, and see why a fast hash is a bad place to keep a password.",
    learn=["Hashing and file integrity", "AES encryption with OpenSSL", "Why fast hashes are weak", "Digital signatures"], build=build,
    tasks=[
        Task("Has this file been tampered with?", """
<p>Open the <b>Attack box</b> terminal and go to the files:</p>
<pre class=cmd>cd strongroom</pre>
<pre class=cmd>ls</pre>
<p>A <b>hash</b> is a fingerprint of a file. The same file always gives the same hash, and changing a single byte changes the hash completely. You cannot turn a hash back into the file, which is why it is called one-way.</p>
<p>You downloaded <code>firmware.bin</code>. The vendor published its hash in <code>SHA256SUMS</code>. Compute the file's hash and compare:</p>
<pre class=cmd>sha256sum firmware.bin</pre>
<pre class=cmd>cat SHA256SUMS</pre>
<p>They should match. Now do the same for <code>firmware-mirror.bin</code>, a copy from another download site.</p>""", [
            Q("hash", "What is the SHA-256 hash of firmware.bin?", answer=FW_HASH, shape="64 hex characters", points=10, hint="Run sha256sum firmware.bin, or openssl dgst -sha256 firmware.bin."),
            Q("match", "Does the mirror copy, firmware-mirror.bin, have the same hash as the published one?", kind="choice", answer="No, so the mirror has been changed and should not be trusted",
              options=["Yes, both are fine", "No, so the mirror has been changed and should not be trusted"], hint="Hash the mirror and compare it to SHA256SUMS. One changed byte changes everything."),
            Q("oneway", "Why can an attacker not turn a hash back into the original file?", kind="choice", answer="Hashing is one-way; it throws information away",
              options=["The hash is encrypted", "Hashing is one-way; it throws information away", "The hash is password protected"]),
        ]),
        Task("Open the vault", """
<p>Hashing proves a file is unchanged, but it does not hide anything. To hide a secret you <b>encrypt</b> it. <b>AES</b> is the standard symmetric cipher: the same password both locks and unlocks the file.</p>
<p>There is an encrypted file <code>vault.enc</code>. Look at it first, it is not readable:</p>
<pre class=cmd>cat vault.enc</pre>
<p>The password is noted in <code>vault-readme.txt</code>. Decrypt the vault:</p>
<pre class=cmd>openssl enc -aes-256-cbc -d -in vault.enc -k PASSWORD</pre>
<p>Replace PASSWORD with the one from the readme. The safe combination inside is your flag.</p>""", [
            Q("vaultpw", "What is the vault password?", answer=vault_pw, shape="Password", hint="cat vault-readme.txt"),
            Q("vaultflag", "What is the safe combination inside the vault?", answer=lambda s: s.flag("in_the_vault"), shape="FLAG{...}", points=20, hint="openssl enc -aes-256-cbc -d -in vault.enc -k <password>"),
            Q("wrongpw", "What does OpenSSL print if you use the wrong password?", kind="choice", answer="bad decrypt",
              options=["the file contents anyway", "bad decrypt", "nothing at all"], hint="Try decrypting with a made-up password and read the error."),
        ]),
        Task("Why not just hash the passwords?", """
<p>Sites must store passwords somehow. Storing the plain password is reckless, so many hash it. But a plain, fast hash like MD5 is barely better: an attacker who steals the hashes can guess billions per second.</p>
<p>You stole one line from a database, in <code>leaked.hash</code>. It is <code>username:md5</code>. Crack it with a wordlist:</p>
<pre class=cmd>john --format=raw-md5 --wordlist=/usr/share/wordlists/rockyou.txt leaked.hash</pre>""", [
            Q("cracked", "What was the victim's password?", answer=leaked_word, shape="Password", points=20, hint="Run the john command above; the password appears next to the username."),
            Q("slow", "What should a site use instead of MD5 to store passwords?", answer=["bcrypt", "argon2", "scrypt", "pbkdf2", "a slow salted hash"], shape="******", hint="A deliberately slow, salted algorithm. Name any one."),
        ]),
        Task("Who really signed this?", """
<p>Encryption hides a message and hashing proves it is unchanged, but neither proves <i>who</i> sent it. A <b>digital signature</b> does. The sender signs with their private key; anyone can check it with their public key. If the file was changed by even one byte, the check fails.</p>
<p>You have a contract, its signature <code>contract.sig</code> and the depot's public key. Verify it:</p>
<pre class=cmd>openssl dgst -sha256 -verify depot-pub.pem -signature contract.sig contract.txt</pre>
<p>Now someone sends you <code>contract-forged.txt</code>, claiming the depot signed it too. Verify that one against the same signature.</p>""", [
            Q("genuine", "Which file passes the signature check?", answer=["contract.txt", "contract"], shape="********.txt", hint="Run verify on each. One prints Verified OK."),
            Q("forged", "What does OpenSSL print for the forged contract?", answer=["verification failure", "verification failed", "failure"], shape="************ *******", points=15, hint="Verify contract-forged.txt against contract.sig."),
            Q("proves", "A valid signature proves two things at once. Which?", kind="choice", answer="The file is unchanged, and it came from the holder of the private key",
              options=["The file is encrypted and compressed", "The file is unchanged, and it came from the holder of the private key", "The file is new and was sent today"], points=10),
        ]),
    ])
