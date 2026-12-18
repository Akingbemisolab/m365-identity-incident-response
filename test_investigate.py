import csv
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from investigate import ROOT, analyze, candidates, load

class InvestigationTests(unittest.TestCase):
    def test_primary_and_false_positive(self):
        summary, _ = analyze(ROOT / "data")
        by_event = {h["success_id"]: h for h in summary["sign_in_candidates"]}
        self.assertEqual(set(by_event), {"S06", "S13"})
        self.assertEqual(by_event["S06"]["failures"], ["S03", "S04", "S05"])
        self.assertEqual(by_event["S06"]["corroborating_rules"], ["M02"])
        self.assertEqual(by_event["S13"]["corroborating_rules"], [])

    def test_scope_pivot_does_not_promote_failure_to_compromise(self):
        summary, _ = analyze(ROOT / "data")
        self.assertEqual(summary["other_identity_same_ip"][0]["event_id"], "S14")
        self.assertEqual(summary["other_identity_same_ip"][0]["outcome"], "failure")
        self.assertEqual(len(summary["other_identity_same_ip"]), 1)

    def test_ten_minute_boundary_and_identity_isolation(self):
        def row(i, minute, outcome, user="a", ip="ip", event_type="interactive"):
            return {"event_id": str(i), "timestamp": f"2026-12-17T14:{minute:02}:00Z",
                    "user": user, "ip": ip, "outcome": outcome, "event_type": event_type}
        rows = [row(1, 1, "failure"), row(2, 2, "failure"), row(3, 5, "failure"),
                row(4, 6, "failure", user="b"), row(5, 7, "failure", ip="else"),
                row(6, 8, "failure", event_type="noninteractive"),
                row(7, 10, "failure"), row(8, 12, "success"), row(9, 12, "failure")]
        self.assertEqual(candidates(rows)[0]["failures"], ["2", "3", "7"])

    def test_integrity_rejects_modified_evidence(self):
        with tempfile.TemporaryDirectory() as path:
            data = Path(path) / "data"
            shutil.copytree(ROOT / "data", data)
            with (data / "mailbox.csv").open("a", encoding="utf-8") as f:
                f.write("\n")
            with self.assertRaisesRegex(ValueError, "SHA-256 mismatch"):
                load(data)

    def test_cli_reproduces_reviewed_outputs(self):
        with tempfile.TemporaryDirectory() as path:
            subprocess.run([sys.executable, str(ROOT / "investigate.py"), "--out", path],
                           check=True, capture_output=True, text=True)
            for name in ("timeline.csv", "findings.json"):
                self.assertEqual((Path(path)/name).read_bytes(), (ROOT/"outputs"/name).read_bytes())
            with (Path(path)/"timeline.csv").open(newline="", encoding="utf-8") as f:
                rows = list(csv.DictReader(f))
            self.assertEqual(len(rows), 32)
            self.assertEqual(rows, sorted(rows, key=lambda row: (row["utc"],row["event_id"])))
            self.assertEqual(json.loads((Path(path)/"findings.json").read_text())["timeline_rows"], 32)

if __name__ == "__main__":
    unittest.main()
