"""Read-only offline analysis of bundled synthetic CSV files (Python 3.10+)."""
import argparse
import csv
import hashlib
import json
from datetime import datetime, timedelta
from pathlib import Path

ROOT = Path(__file__).resolve().parent
SOURCES = ("signins.csv", "mailbox.csv", "case_context.csv")
TIMELINE_FIELDS = ("utc", "event_id", "source", "identity", "ip", "action", "result", "detail")
TARGET = "ava@northline.example"
START = "2026-12-17T14:00:00Z"
END = "2026-12-17T17:00:00Z"

def stamp(value):
    return datetime.fromisoformat(value.replace("Z", "+00:00"))

def manifest(data):
    return {name: hashlib.sha256((data / name).read_bytes()).hexdigest()
            for name in SOURCES}

def load(data):
    expected = json.loads((data / "sha256.json").read_text(encoding="utf-8"))
    if manifest(data) != expected:
        raise ValueError("Evidence integrity check failed: SHA-256 mismatch")
    sources = {}
    ids = set()
    for name in SOURCES:
        with (data / name).open(encoding="utf-8", newline="") as f:
            sources[name] = list(csv.DictReader(f))
        for row in sources[name]:
            event = row["event_id"]
            if event in ids:
                raise ValueError(f"Duplicate evidence ID: {event}")
            ids.add(event)
            stamp(row["timestamp"])
    return sources

def candidates(rows):
    hits = []
    interactive = [r for r in rows if r["event_type"] == "interactive"]
    for good in [r for r in interactive if r["outcome"] == "success"]:
        end = stamp(good["timestamp"])
        bad = sorted(
            (r for r in interactive if r["user"] == good["user"] and
             r["ip"] == good["ip"] and r["outcome"] == "failure" and
             end - timedelta(minutes=10) <= stamp(r["timestamp"]) < end),
            key=lambda r: r["timestamp"],
        )
        if len(bad) >= 3:
            hits.append({"user": good["user"], "ip": good["ip"],
                         "timestamp": good["timestamp"],
                         "success_id": good["event_id"],
                         "failures": [r["event_id"] for r in bad]})
    return sorted(hits, key=lambda r: r["timestamp"])

def analyze(data):
    src = load(data)
    signins, mailbox, context = (src[k] for k in SOURCES)
    hits = candidates(signins)
    for hit in hits:
        t = stamp(hit["timestamp"])
        hit["corroborating_rules"] = [
            m["event_id"] for m in mailbox if m["user"] == hit["user"]
            and m["ip"] == hit["ip"] and m["result"] == "success"
            and m["operation"] in {"New-InboxRule", "Set-InboxRule", "UpdateInboxRules"}
            and t <= stamp(m["timestamp"]) <= t + timedelta(minutes=20)
        ]
    ips = {h["ip"] for h in hits if h["user"] == TARGET and h["corroborating_rules"]}
    nearby = [r for r in signins if r["ip"] in ips and r["user"] != TARGET
              and stamp(START) <= stamp(r["timestamp"]) <= stamp(END)]
    pivots = {h["user"] for h in hits}
    timeline = []
    for source, rows in src.items():
        for r in rows:
            if r["user"] not in pivots and r not in nearby:
                continue
            action = r.get("operation") or (
                r["event_type"] + " sign-in" if "event_type" in r else r["source"])
            timeline.append({
                "utc": r["timestamp"], "event_id": r["event_id"], "source": source,
                "identity": r["user"], "ip": r.get("ip", ""), "action": action,
                "result": r.get("outcome") or r.get("result") or r["status"],
                "detail": r["detail"],
            })
    timeline.sort(key=lambda r: (r["utc"], r["event_id"]))
    result = {"input_counts": {k: len(v) for k, v in src.items()},
              "primary_identity": TARGET, "scope_window_utc": [START, END],
              "sign_in_candidates": hits, "other_identity_same_ip": [
                  {k:r[k] for k in ("event_id","user","ip","outcome")} for r in nearby],
              "timeline_rows": len(timeline)}
    return result, timeline

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data", type=Path, default=ROOT / "data")
    parser.add_argument("--out", type=Path, default=ROOT / "outputs")
    args = parser.parse_args()
    result, timeline = analyze(args.data)
    args.out.mkdir(parents=True, exist_ok=True)
    with (args.out / "findings.json").open("w", encoding="utf-8") as f:
        json.dump(result, f, indent=2)
        f.write("\n")
    with (args.out / "timeline.csv").open("w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=TIMELINE_FIELDS)
        writer.writeheader()
        writer.writerows(timeline)
    print(f"Integrity passed; {len(timeline)} timeline rows; "
          f"{len(result['sign_in_candidates'])} sign-in candidates")

if __name__ == "__main__":
    main()
