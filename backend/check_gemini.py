"""Local check: does the Gemini key work, and which models respond? (never prints the key)"""
import json
import os
import time
import urllib.error
import urllib.request
from pathlib import Path

BASE = "https://generativelanguage.googleapis.com/v1beta"


def load_env_file():
    path = Path(__file__).parent / ".env"
    if path.exists():
        for line in path.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if line and not line.startswith("#") and "=" in line:
                k, v = line.split("=", 1)
                os.environ.setdefault(k.strip(), v.strip().strip('"').strip("'"))


def call(method, path, key, body=None, timeout=20):
    req = urllib.request.Request(
        f"{BASE}/{path}",
        data=None if body is None else json.dumps(body).encode(),
        method=method,
        headers={"x-goog-api-key": key, "Content-Type": "application/json"},
    )
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read())


load_env_file()
key = os.getenv("GEMINI_API_KEY", "")
preferred = os.getenv("GEMINI_MODEL", "gemini-3.8-flash")
if not key or key.startswith("paste_"):
    raise SystemExit("GEMINI_API_KEY is missing in backend/.env")

# 1) Which text models can this key use?
flash = []
try:
    data = call("GET", "models?pageSize=200", key)
    names = [m["name"].split("/", 1)[1] for m in data.get("models", [])
             if "generateContent" in m.get("supportedGenerationMethods", [])]
    flash = [n for n in names if "flash" in n]
    print(f"{len(names)} text models available to this key. Flash models:")
    for n in flash[:25]:
        print("  ", n)
except urllib.error.HTTPError as e:
    print("Could not list models: HTTP", e.code, e.read().decode()[:300])
except Exception as e:
    print("Could not list models:", type(e).__name__, e)

# 2) Try the preferred model and up to 3 other stable flash models
skip = ("image", "tts", "live", "audio", "preview", "exp")
others = [n for n in flash if n != preferred and not any(s in n for s in skip)][:3]
print("\nTesting:", [preferred] + others)

for model in [preferred] + others:
    for attempt in (1, 2, 3):
        try:
            data = call("POST", f"models/{model}:generateContent", key,
                        {"contents": [{"parts": [{"text": "Reply with the single word OK."}]}]})
            parts = data["candidates"][0]["content"]["parts"]
            text = "".join(p.get("text", "") for p in parts).strip()[:40]
            print(f"  {model}: OK (attempt {attempt}) reply={text!r}")
            break
        except urllib.error.HTTPError as e:
            print(f"  {model}: HTTP {e.code} (attempt {attempt})")
            if e.code not in (429, 500, 503) or attempt == 3:
                print("     ", e.read().decode()[:200].replace("\n", " "))
                break
            time.sleep(3)
        except Exception as e:
            print(f"  {model}: {type(e).__name__} (attempt {attempt})")
            if attempt == 3:
                break
            time.sleep(3)