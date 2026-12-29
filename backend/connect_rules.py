"""One-time edit of main.py. Changes nothing unless every target line is found."""
from pathlib import Path

path = Path(__file__).parent / "main.py"
text = path.read_text(encoding="utf-8")
if "rule_api" in text:
    raise SystemExit("main.py is already connected; nothing changed.")

edits = {
    '"score": round(a.score, 4),': '"score": None if a.source == "rule" else round(a.score, 4),',
    '"score": round(alert.score, 4),':
        '"score": None if alert.source == "rule" else round(alert.score, 4),',
    'if a.explanation_source != "llm":':
        'if a.source != "rule" and a.explanation_source != "llm":',
}
for old, new in edits.items():
    if text.count(old) != 1:
        raise SystemExit(f"Expected exactly one of: {old} (found {text.count(old)}). Nothing changed.")
    text = text.replace(old, new)

text = text.rstrip() + "\n\n\nimport rule_api  # noqa: E402\n\nrule_api.register(app, get_session)\n"
path.write_text(text, encoding="utf-8")
print("main.py connected to the login rules.")