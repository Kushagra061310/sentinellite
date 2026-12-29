"""Loads the trained Isolation Forest and scores network-flow rows."""
import json
import warnings
from pathlib import Path

import joblib
import numpy as np

MODEL_DIR = Path(__file__).parent / "model"

# The model was fitted on a pandas DataFrame, but here we pass plain numpy arrays
# in the same column order (verified in load()), so this warning is harmless noise.
warnings.filterwarnings("ignore", message="X does not have valid feature names")

_state = {}


def load():
    """Load the model and its settings once, then reuse them."""
    if not _state:
        meta = json.loads((MODEL_DIR / "model_meta.json").read_text())
        model = joblib.load(MODEL_DIR / "iforest_log.joblib")
        if list(model.feature_names_in_) != meta["feature_cols"]:
            raise RuntimeError("Model feature order does not match model_meta.json")
        _state["meta"] = meta
        _state["model"] = model
    return _state["meta"], _state["model"]


def feature_names():
    return list(load()[0]["feature_cols"])


def threshold():
    """Score above which a flow is flagged (99th percentile of held-out Monday traffic)."""
    return float(load()[0]["threshold_p99_monday_validation"])


def signed_log(x):
    x = np.asarray(x, dtype=np.float32)
    return np.sign(x) * np.log1p(np.abs(x))


def vectorise(row):
    """Turn one flow (a dict of feature name -> value) into a feature vector."""
    names = feature_names()
    try:
        vec = np.array([float(row[n]) for n in names], dtype=np.float32)
    except KeyError as e:
        raise ValueError(f"missing feature: {e}") from e
    if not np.isfinite(vec).all():
        raise ValueError("row contains NaN or infinite values")
    return vec


def score(X):
    """Anomaly score(s): higher means more unusual. Accepts one row or many rows."""
    _, model = load()
    X = np.atleast_2d(np.asarray(X, dtype=np.float32))
    return -model.decision_function(signed_log(X))


def is_anomaly(s):
    return np.asarray(s) > threshold()


def info():
    meta, _ = load()
    keys = ("model", "transform", "trained_on", "dataset", "sklearn_version",
            "threshold_p99_monday_validation", "monday_validation_score_percentiles")
    return {k: meta[k] for k in keys} | {"n_features": len(meta["feature_cols"])}

# ---- Severity: how rare a flow's anomaly score is among held-out normal traffic ----
LEVELS = ["none", "low", "medium", "high", "critical"]


def severity_edges():
    return load()[0]["severity_edges"]


def level_of(s):
    """Map one anomaly score to a rarity level ('none' means not flagged)."""
    e = severity_edges()
    s = float(s)
    if s > e["critical"]:
        return "critical"
    if s > e["high"]:
        return "high"
    if s > e["medium"]:
        return "medium"
    if s > e["low"]:
        return "low"
    return "none"



# ---- Evidence: which features lie outside Monday's normal range -----------------------
def evidence(vec, k=5):
    """List the features that fall outside the 1st-99th percentile range of Monday's
    benign training traffic, largest exceedance first.

    'exceedance' = how far beyond the range edge the value is, in units of the width of
    that range on the signed-log scale (width is never taken as less than 1).
    This points an analyst at where a flow looks unusual. It is NOT an explanation of the
    Isolation Forest's internal decision: a flow can be flagged with no feature outside range.
    """
    meta, _ = load()
    base = meta["feature_baseline"]
    names = meta["feature_cols"]
    vec = np.asarray(vec, dtype=np.float64)
    found = []
    for i, name in enumerate(names):
        b = base[name]
        x = float(vec[i])
        if x > b["p99"]:
            side, edge = "above", b["p99"]
        elif x < b["p01"]:
            side, edge = "below", b["p01"]
        else:
            continue
        width = max(float(signed_log(b["p99"])) - float(signed_log(b["p01"])), 1.0)
        exceed = abs(float(signed_log(x)) - float(signed_log(edge))) / width
        found.append({
            "feature": name, "value": x, "side": side,
            "monday_median": b["median"], "monday_p01": b["p01"], "monday_p99": b["p99"],
            "exceedance": round(exceed, 2),
        })
    found.sort(key=lambda f: -f["exceedance"])
    return {"n_out_of_range": len(found), "n_features": len(names), "top": found[:k]}