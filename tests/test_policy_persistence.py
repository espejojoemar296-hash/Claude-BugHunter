import json
import tempfile
import unittest
from pathlib import Path

from cbh import automation


class PolicyPersistenceTests(unittest.TestCase):
    def test_policy_screening_fields_survive_sqlite_roundtrip(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "state.sqlite3"
            automation.record_opportunities([{
                "platform": "hackerone",
                "handle": "sample",
                "name": "Sample",
                "url": "https://hackerone.com/sample",
                "reward": "Bounty offered",
                "availability": "open",
                "score": 80,
                "policy_status": "fetched_for_review",
                "policy_checked_at": "2026-12-03T00:00:00+00:00",
                "policy_url": "https://hackerone.com/sample",
                "policy_sha256": "a" * 64,
                "policy_flags": [{"category": "testing_restrictions", "matches": ["denial of service"]}],
                "policy_summary": "Fetched; human review required.",
            }], path=db)
            row = automation.list_opportunities(path=db)[0]
            self.assertEqual(row["policy_status"], "fetched_for_review")
            self.assertEqual(row["policy_sha256"], "a" * 64)
            flags = json.loads(row["policy_flags"])
            self.assertEqual(flags[0]["category"], "testing_restrictions")

    def test_existing_opportunities_database_gets_additive_policy_columns(self):
        import sqlite3
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "old.sqlite3"
            with sqlite3.connect(db) as con:
                con.execute("""CREATE TABLE opportunities (
                    platform TEXT NOT NULL, handle TEXT NOT NULL, name TEXT NOT NULL,
                    url TEXT, reward TEXT, availability TEXT, score INTEGER NOT NULL DEFAULT 0,
                    first_seen TEXT NOT NULL, last_seen TEXT NOT NULL,
                    PRIMARY KEY(platform, handle))""")
            with automation.connect(db) as con:
                columns = {row[1] for row in con.execute("PRAGMA table_info(opportunities)")}
            self.assertIn("policy_status", columns)
            self.assertIn("policy_flags", columns)


if __name__ == "__main__":
    unittest.main()
