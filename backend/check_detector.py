"""Local check: does the exported model reproduce the notebook's behaviour?"""
import csv
from collections import defaultdict
from pathlib import Path

import numpy as np

import detector

sample = Path(__file__).parent / "sample" / "replay_sample.csv"

labels, vectors = [], []
with open(sample, newline="") as f:
    for row in csv.DictReader(f):
        labels.append(row["Label"])
        vectors.append(detector.vectorise(row))

scores = detector.score(np.vstack(vectors))
flags = detector.is_anomaly(scores)

stats = defaultdict(lambda: [0, 0])
for lab, fl in zip(labels, flags):
    stats[lab][0] += 1
    stats[lab][1] += int(fl)

print(f"features: {len(detector.feature_names())}   threshold: {detector.threshold():.4f}   rows: {len(labels)}")
print(f"{'label':28s}{'rows':>6s}{'flagged':>9s}{'share':>8s}")
for lab, (n, k) in sorted(stats.items(), key=lambda kv: -kv[1][1] / kv[1][0]):
    print(f"{lab:28s}{n:>6d}{k:>9d}{k / n:>8.3f}")