"""Try the explainer on three flagged flows. Labels are used only to pick test rows."""
import csv
from pathlib import Path

import detector
import explainer

with open(Path(__file__).parent / "sample" / "replay_sample.csv", newline="") as f:
    rows = list(csv.DictReader(f))

picked = {}
for row in rows:
    vec = detector.vectorise(row)
    level = detector.level_of(detector.score(vec)[0])
    if level == "none":
        continue
    n = detector.evidence(vec)["n_out_of_range"]
    if level == "critical":
        picked.setdefault("critical", (row["Label"], vec, level))
    if n == 0:
        picked.setdefault("no out-of-range feature", (row["Label"], vec, level))
    if row["Label"] == "BENIGN" and n > 0:
        picked.setdefault("benign false alarm", (row["Label"], vec, level))
    if len(picked) == 3:
        break

for case, (label, vec, level) in picked.items():
    result = explainer.explain(vec, level)
    print(f"\n=== {case} (true label: {label}) ===")
    print("source:", result["source"], "| model:", result["model"])
    for fail in result["failures"]:
        print("failed:", fail)
    print(result["text"])