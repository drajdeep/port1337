"""The rooms, in the order students see them."""
from .access import ROOM as access
from .blue import ROOM as blue
from .burp import ROOM as burp
from .crypto import ROOM as crypto
from .exams import EXAMS
from .ice import ROOM as ice
from .incident import ROOM as incident
from .kioptrix import ROOM as kioptrix
from .privesc import ROOM as privesc
from .sqli import ROOM as sqli
from .xss import ROOM as xss

ROOMS = {r.id: r for r in (crypto, access, burp, privesc, sqli, xss, ice, blue, kioptrix, incident, *EXAMS)}
