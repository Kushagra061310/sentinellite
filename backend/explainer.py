"""Explains a flagged flow: Gemini first, a fixed template if Gemini fails or misbehaves."""
import json
import os
import re
import urllib.request
from pathlib import Path

import detector

MODELS = ["gemini-3.5-flash-lite", "gemini-flash-lite-latest"]
TIMEOUT = 8  # seconds per model
CAVEAT = ("This shows why the flow looks unusual compared with Monday's benign traffic. "
          "It is not proof of an attack.")
NO_FEATURE_CAVEAT = ("Single-feature comparisons do not show why this flow looks unusual. "
                     "It is not proof of an attack.")
BANNED = re.compile(r"\b(confirm\w*|attack\w*|malicious|compromis\w*|intrusion|intruder|"
                    r"d?dos|brute|scan\w*|exfiltrat\w*|malware|botnet|block\w*|"
                    r"because|due to|trigger\w*|caus\w*)\b", re.I)


def load_env():
    """Read backend/.env for local runs. Real environment variables win."""
    path = Path(__file__).parent / ".env"
    if not path.exists():
        return
    for line in path.read_text(encoding="utf-8-sig").splitlines():
        if "=" in line and not line.strip().startswith("#"):
            key, value = line.split("=", 1)
            os.environ.setdefault(key.strip(), value.strip().strip("\"'"))


def readable(name, x):
    """CICFlowMeter times are in microseconds; show them as seconds."""
    if any(w in name for w in ("Duration", "IAT", "Active", "Idle")):
        return f"{round(x / 1e6, 3)} s"
    return f"{round(x, 2):g}" if abs(x) < 1e6 else f"{x:.0f}"


def build_packet(vec, level):
    """Only what the LLM may talk about: no label, no IP, no score, no exceedance."""
    ev = detector.evidence(vec, k=8)
    items, seen = [], set()
    for f in ev["top"]:
        key = (f["value"], f["monday_p01"], f["monday_p99"])
        if key in seen:  # e.g. two columns that carry the same number
            continue
        seen.add(key)
        name = f["feature"]
        edge = f["monday_p99"] if f["side"] == "above" else f["monday_p01"]
        pct = "99th" if f["side"] == "above" else "1st"
        items.append({
            "feature": name,
            "value": readable(name, f["value"]),
            "comparison": f"{f['side']} the {pct} percentile of Monday benign traffic "
                          f"({readable(name, edge)})",
        })
    return {"rarity_level": level, "features_out_of_range": ev["n_out_of_range"],
            "features_total": ev["n_features"], "evidence": items[:5]}


def caveat(packet):
    return CAVEAT if packet["evidence"] else NO_FEATURE_CAVEAT


def template(packet):
    if not packet["evidence"]:
        body = ("No single feature is outside Monday's 1st-99th percentile range; "
                "the model flagged this flow for an unusual combination of values.")
    else:
        parts = [f"{e['feature']} = {e['value']}, {e['comparison']}" for e in packet["evidence"][:3]]
        body = (f"{packet['features_out_of_range']} of {packet['features_total']} features are "
                "outside Monday's usual range. Examples: " + "; ".join(parts) + ".")
    return f"Rarity level: {packet['rarity_level']}. {body} {caveat(packet)}"


def numbers(text):
    return {float(n) for n in re.findall(r"\d+(?:\.\d+)?", text.replace(",", ""))}


def validate(reply, packet):
    """Return the finished text, or raise ValueError with the reason."""
    summary, cited, checks = reply["summary"], reply["cited_features"], reply["next_checks"]
    if not (isinstance(summary, str) and isinstance(cited, list) and isinstance(checks, list)):
        raise ValueError("wrong JSON types")
    allowed = {e["feature"] for e in packet["evidence"]}
    if not set(cited) <= allowed or (allowed and not cited):
        raise ValueError("cited features do not match the evidence")
    text = " ".join([summary] + [str(c) for c in checks])
    bad = BANNED.search(text)
    if bad:
        raise ValueError(f"banned word: {bad.group(0)}")
    if re.search(r"features_out_of_range|features_total|rarity_level", text):
        raise ValueError("internal field name in text")
    invented = numbers(text) - numbers(json.dumps(packet)) - {1.0, 99.0}
    if invented:
        raise ValueError(f"numbers not in the evidence: {sorted(invented)}")
    steps = " ".join(f"({i}) {c}" for i, c in enumerate(checks[:3], 1))
    return f"{summary.strip()} Suggested checks: {steps} {caveat(packet)}"


def ask_gemini(model, key, packet):
    prompt = (
        "You help a network analyst read an anomaly alert. Use ONLY the JSON evidence below. "
        "Do not guess what caused it or name any threat type. Never use these words: confirmed, "
        "attack, malicious, compromise, intrusion, scan, block, because, triggered, caused. "
        "The alert comes from a model score, not from these comparisons, so do not say why "
        "it was raised. Suggest only checks that use this flow's own fields. Copy numbers exactly. "
        "Destination Port is a label, not a quantity: never call a port high or low. "
        "If evidence is empty, say the flow was flagged for an unusual combination of values. "
        'Reply as JSON: {"summary": "2-3 plain sentences", "cited_features": ["exact names"], '
        '"next_checks": ["up to 3 short checks, without numbering"]}\n\n' + json.dumps(packet)
    )
    body = {"contents": [{"parts": [{"text": prompt}]}],
            "generationConfig": {"temperature": 0.2, "responseMimeType": "application/json"}}
    req = urllib.request.Request(
        f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent",
        data=json.dumps(body).encode(),
        headers={"Content-Type": "application/json", "x-goog-api-key": key})
    with urllib.request.urlopen(req, timeout=TIMEOUT) as r:
        data = json.loads(r.read())
    return json.loads(data["candidates"][0]["content"]["parts"][0]["text"])


def explain(vec, level):
    load_env()
    packet = build_packet(vec, level)
    failures = []
    key = os.getenv("GEMINI_API_KEY")
    if not key:
        failures.append("GEMINI_API_KEY not set")
    else:
        first = os.getenv("GEMINI_MODEL")
        for model in dict.fromkeys(([first] if first else []) + MODELS):
            try:
                text = validate(ask_gemini(model, key, packet), packet)
                return {"text": text, "source": "llm", "model": model, "failures": failures}
            except Exception as e:
                failures.append(f"{model}: {type(e).__name__}: {e}")
    return {"text": template(packet), "source": "template", "model": None, "failures": failures}