"""Local check: what evidence would an alert carry?"""
import csv
from pathlib import Path

import numpy as np

import detector

sample = Path(__file__).parent / "sample" / "replay_sample.csv"
with open(sample, newline="") as f:
    rows = list(csv.DictReader(f))
X = np.vstack([detector.vectorise(r) for r in rows])
scores = detector.score(X)

best = {}                       # highest-scoring row of each label
for i, r in enumerate(rows):
    lab = r["Label"]
    if lab not in best or scores[i] > scores[best[lab]]:
        best[lab] = i

for lab, i in sorted(best.items(), key=lambda kv: -scores[kv[1]]):
    ev = detector.evidence(X[i])
    print(f"\n{lab}: level={detector.level_of(scores[i])}  score={scores[i]:.4f}  "
          f"features outside Monday range: {ev['n_out_of_range']} of {ev['n_features']}")
    for fe in ev["top"][:3]:
        print(f"   {fe['feature']:30s} {fe['side']:5s} value={fe['value']:,.1f}  "
              f"Monday range {fe['monday_p01']:,.1f} .. {fe['monday_p99']:,.1f}  (x{fe['exceedance']})")