"""NTLM needs MD4, which modern OpenSSL builds leave out, so here is a small pure-Python one."""
import hashlib
import struct


def md4(data: bytes) -> bytes:
    def rol(x, n):
        x &= 0xFFFFFFFF
        return ((x << n) | (x >> (32 - n))) & 0xFFFFFFFF

    h = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476]
    n = len(data)
    data += b"\x80" + b"\x00" * ((55 - n) % 64) + struct.pack("<Q", n * 8)
    for off in range(0, len(data), 64):
        x = struct.unpack("<16I", data[off:off + 64])
        a, b, c, d = h
        for i in range(16):
            a, b, c, d = d, rol(a + ((b & c) | (~b & d)) + x[i], (3, 7, 11, 19)[i % 4]), b, c
        for i in range(16):
            k = (i % 4) * 4 + i // 4
            a, b, c, d = d, rol(a + ((b & c) | (b & d) | (c & d)) + x[k] + 0x5A827999, (3, 5, 9, 13)[i % 4]), b, c
        order = (0, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15)
        for i in range(16):
            a, b, c, d = d, rol(a + (b ^ c ^ d) + x[order[i]] + 0x6ED9EBA1, (3, 9, 11, 15)[i % 4]), b, c
        h = [(v + w) & 0xFFFFFFFF for v, w in zip(h, (a, b, c, d))]
    return struct.pack("<4I", *h)


def ntlm(password: str) -> str:
    return md4(password.encode("utf-16-le")).hex()


def md5(password: str) -> str:
    return hashlib.md5(password.encode(), usedforsecurity=False).hexdigest()


EMPTY_LM = "aad3b435b51404eeaad3b435b51404ee"

# A short practice wordlist. The real rockyou.txt has about 14 million lines.
WORDLIST = """123456 password 12345678 qwerty 123456789 12345 1234 111111 1234567 dragon 123123 baseball
abc123 football monkey letmein shadow master 666666 qwertyuiop 123321 mustang 1234567890 michael 654321
superman 1qaz2wsx 7777777 121212 000000 qazwsx 123qwe killer trustno1 jordan jennifer zxcvbnm asdfgh hunter
buster soccer harley batman andrew tigger sunshine iloveyou 2000 charlie robert thomas hockey ranger daniel
starwars klaster 112233 george computer michelle jessica pepper 1111 zxcvbn 555555 11111111 131313 freedom
777777 pass maggie 159753 aaaaaa ginger princess joshua cheese amanda summer love ashley nicole chelsea
biteme matthew access yankees 987654321 dallas austin thunder taylor matrix mobilemail mom monitor india
india123 sachin cricket cricket123 krishna ganesh kolkata mumbai delhi bangalore welcome welcome1 admin
admin123 root toor test guest changeme secret secret123 hello hello123 lovely flower rainbow butterfly
chocolate coffee mango mango123 tiger elephant peacock lotus monsoon monsoon99 anchor anchor77 lighthouse
harbour sailor oceanblue seabreeze pirate captain compass bookworm bookshelf moonlight moonlight7 library
novel poetry reader paperback ink inkpot teapot starlight midnight sunshine1 password1 password123 qwerty123
iloveyou2 samsung nokia android linux ubuntu windows windows7 microsoft google facebook instagram""".split()
