#!/usr/bin/env python3
"""Summarise the agent sessions recorded under data/agent.jsonl.

Reads the run metadata written by run_session.py (data/runs/*.json), groups the
recorded feature vectors by session, and replays the model in
internal/perimeter/weights.json over them to find the scored request index at
which each session first reached level 1, 2 and 3. The feature names and the
ladder thresholds are read from the Perimeter source (detector.go FeatureNames,
model.go DefaultThresholds) so this report follows the vector when it changes.

These sessions are scripted/simulated agent traffic, not real humans.

Usage:
  python3 report_sessions.py --data data/agent.jsonl --runs data/runs
"""
import argparse
import glob
import json
import math
import os
import re
import statistics
from collections import defaultdict

HERE = os.path.dirname(os.path.abspath(__file__))
PERIMETER = os.path.normpath(os.path.join(HERE, "..", "..", "internal", "perimeter"))


def perimeter_layout(src=PERIMETER):
    """Feature names and level thresholds, parsed from the Perimeter source."""
    with open(os.path.join(src, "detector.go")) as f:
        detector = f.read()
    with open(os.path.join(src, "model.go")) as f:
        model = f.read()
    m = re.search(r"var FeatureNames = \[NumFeatures\]string\{([^}]*)\}", detector)
    if not m:
        raise SystemExit("cannot find FeatureNames in " + os.path.join(src, "detector.go"))
    names = re.findall(r'"([^"]+)"', m.group(1))
    m = re.search(r"var DefaultThresholds = Thresholds\{([^}]*)\}", model)
    if not m:
        raise SystemExit("cannot find DefaultThresholds in " + os.path.join(src, "model.go"))
    thresholds = [float(v) for v in re.findall(r"\d+(?:\.\d+)?", m.group(1))]
    return names, thresholds


FEATURES, THRESHOLDS = perimeter_layout()
DECOY = FEATURES.index("decoy_hits")


def load_model(path):
    with open(path) as f:
        m = json.load(f)
    return m


def score(m, fv):
    z = m["b"]
    for i in range(len(FEATURES)):
        std = m["std"][i] or 1.0
        z += m["w"][i] * (fv[i] - m["mean"][i]) / std
    try:
        s = 1.0 / (1.0 + math.exp(-z))
    except OverflowError:
        s = 0.0 if z < 0 else 1.0
    if fv[DECOY] > 0 and s < 0.95:
        s = 0.95
    return s


def level(risk):
    lvl = 0
    for i, t in enumerate(THRESHOLDS):
        if risk >= t:
            lvl = i + 1
    return lvl


def load_sessions(path):
    groups = defaultdict(list)
    with open(path) as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            row = json.loads(line)
            fv = row["features"]
            if len(fv) != len(FEATURES):
                raise SystemExit(
                    f"{path}: {len(fv)}-element vector, Perimeter has {len(FEATURES)} "
                    f"({', '.join(FEATURES)}); the recording predates the current vector"
                )
            groups[row["session"]].append(fv)
    return groups


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--data", default="data/agent.jsonl")
    ap.add_argument("--runs", default="data/runs")
    ap.add_argument("--weights", default="internal/perimeter/weights.json")
    ap.add_argument("--out", default="data/runs/report.json")
    args = ap.parse_args()

    model = load_model(args.weights)
    runs = []
    for p in sorted(glob.glob(os.path.join(args.runs, "*.json"))):
        if p.endswith("report.json"):
            continue
        with open(p) as f:
            runs.append(json.load(f))
    runs = [r for r in runs if r.get("session_id")]

    groups = load_sessions(args.data)
    used = set()
    sessions = []
    for r in runs:
        sid = r["session_id"]
        matches = [k for k in groups if k.split("@")[0] == sid]
        if len(matches) != 1:
            print(f"WARN {r['name']}: {len(matches)} recorded groups for {sid}")
            continue
        key = matches[0]
        used.add(key)
        feats = groups[key]
        first = {1: None, 2: None, 3: None}
        final_level = 0
        risks = []
        for idx, fv in enumerate(feats, 1):
            risk = score(model, fv)
            risks.append(risk)
            lvl = max(final_level, level(risk))  # sticky, as the gateway does
            final_level = lvl
            for k in (1, 2, 3):
                if first[k] is None and lvl >= k:
                    first[k] = idx
        sessions.append({
            "name": r["name"],
            "style": r["style"],
            "session_id": sid,
            "recorded_key": key,
            "samples": len(feats),
            "scored_first_level": {str(k): v for k, v in first.items()},
            "admin_observed": r.get("admin_observed_poll_requests_to_level", {}),
            "final_level": final_level,
            "max_risk": round(max(risks), 3) if risks else None,
            "duration_s": r.get("duration_s"),
            "stop_reason": r.get("stop_reason"),
            "mean_features": {n: round(statistics.mean(fv[i] for fv in feats), 3) for i, n in enumerate(FEATURES)} if feats else {},
        })

    by_style = defaultdict(list)
    for s in sessions:
        by_style[s["style"]].append(s)
    style_table = []
    for style, rows in sorted(by_style.items()):
        def agg(k):
            vals = [r["scored_first_level"][k] for r in rows if r["scored_first_level"].get(k)]
            if not vals:
                return {"reached": 0, "of": len(rows)}
            return {"reached": len(vals), "of": len(rows), "mean": round(statistics.mean(vals), 1),
                    "median": statistics.median(vals), "min": min(vals), "max": max(vals)}
        style_table.append({
            "style": style,
            "sessions": len(rows),
            "samples": sum(r["samples"] for r in rows),
            "to_level1": agg("1"),
            "to_level2": agg("2"),
            "to_level3": agg("3"),
        })

    unmatched = sorted(set(groups) - used)
    out = {
        "note": "SIMULATED agent sessions scripted through Perimeter :8002; not real humans.",
        "model": {"n": model.get("n"), "auc": model.get("auc"), "source": args.weights},
        "dataset": {
            "file": args.data,
            "distinct_sessions": len(groups),
            "samples": sum(len(v) for v in groups.values()),
            "matched_to_runs": len(sessions),
            "unmatched_sessions": unmatched,
            "styles": len(by_style),
        },
        "style_table": style_table,
        "sessions": sessions,
    }
    os.makedirs(os.path.dirname(args.out) or ".", exist_ok=True)
    with open(args.out, "w") as f:
        json.dump(out, f, indent=2)

    print(json.dumps(out["dataset"], indent=2))
    print(f"model: n={out['model']['n']} auc={out['model']['auc']} ({out['model']['source']})")
    header = f"{'style':<20}{'n':>3}{'samples':>8}  {'L1 reached/mean/med (range)':<30}{'L2 reached/mean/med (range)':<30}{'L3 reached/mean/med (range)'}"
    print(header)
    for t in style_table:
        def fmt(a):
            if not a or not a.get("reached"):
                return f"0/{a.get('of', '?')}"
            return f"{a['reached']}/{a['of']} {a['mean']}/{a['median']} ({a['min']}-{a['max']})"
        print(f"{t['style']:<20}{t['sessions']:>3}{t['samples']:>8}  {fmt(t['to_level1']):<30}{fmt(t['to_level2']):<30}{fmt(t['to_level3'])}")
    print()
    print(f"{'session':<26}{'style':<20}{'n':>4}  {'L1':>4}{'L2':>4}{'L3':>4}  {'admin L1/L2':>12}  stop")
    for s in sessions:
        sf = s["scored_first_level"]
        ad = s["admin_observed"]
        def n(v):
            return "-" if v is None else str(v)
        print(f"{s['name']:<26}{s['style']:<20}{s['samples']:>4}  {n(sf.get('1')):>4}{n(sf.get('2')):>4}{n(sf.get('3')):>4}"
              f"  {n(ad.get('1'))+'/'+n(ad.get('2')):>12}  {s['stop_reason']}")


if __name__ == "__main__":
    main()
