"""Settings come from environment variables (the .env file made by install.sh)."""
import os
import sys


def need(name: str, least: int) -> str:
    v = os.environ.get(name, "").strip()
    if len(v) < least:
        sys.exit(f"{name} is missing or shorter than {least} characters. Run ./install.sh, or set it in the .env file.")
    return v


SECRET_KEY = need("SECRET_KEY", 32).encode()
CLASS_CODE = need("CLASS_CODE", 4)
FACULTY_PASSWORD = need("FACULTY_PASSWORD", 8)
SITE_NAME = os.environ.get("SITE_NAME", "").strip() or "Port 1337"
STREAMS = [s.strip() for s in (os.environ.get("STREAMS") or "CSE (AIML),CSBS").split(",") if s.strip()]
DATA_DIR = os.environ.get("DATA_DIR", "/data")
HTTPS = os.environ.get("HTTPS", "0") == "1"
