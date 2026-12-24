from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from investigator.__main__ import analyze
from investigator.correlate import investigate
from investigator.ingest import read_events
from investigator.report import html

DEMO = Path(__file__).resolve().parents[1] / "demo"


class CaseTest(unittest.TestCase):
    def setUp(self):
        self.data = read_events(DEMO)
        self.by_id = {e.id: e for e in self.data}

    def change(self, eid, **updates):
        return investigate([replace(e, **updates) if e.id == eid else e for e in self.data])

    def test_reproducible_offline(self):
        with patch("investigator.__main__.advise", side_effect=AssertionError("model called")):
            report = analyze(DEMO)
        self.assertEqual(len(report["events"]), 14)
        self.assertEqual(len(report["findings"]), 1)
        case = report["findings"][0]
        self.assertEqual(case["primary"], ["E010", "E012", "E013"])
        self.assertEqual(case["context"], ["E006", "E007"])
        self.assertEqual(self.by_id["E007"].ref, "sensor/conn.json#L2")
        self.assertTrue(self.by_id["E013"].ref.endswith("#Event[5]"))
        self.assertTrue(self.by_id["E012"].parent)
        self.assertIn("Desktop.placeholder", self.by_id["E012"].parent_image)
        self.assertEqual({l["level"] for l in case["links"]}, {"observed", "context", "corroborated"})

    def test_llm_review_receives_full_scenario_catalog_with_noise(self):
        seen_counts = []

        def fake_advise(cards):
            seen_counts.append(len(cards))
            return {
                "status": "agreed",
                "tool_used": "run_sql",
                "read_ids": ["E010", "E013"],
                "models": {"investigator": "m1", "reviewer": "m2"},
                "investigator": {"links": [{"link": "shared_target", "ids": ["E010", "E013"]}]},
                "reviewer": {"links": [{"link": "shared_target", "ids": ["E010", "E013"]}]},
            }

        with patch("investigator.__main__.advise", side_effect=fake_advise):
            report = analyze(DEMO, llm=True)
        self.assertEqual(seen_counts, [14])
        doc = html(report)
        self.assertIn("tool=run_sql", doc)
        self.assertIn("models=m1/m2", doc)
        self.assertIn("父进程实例", doc)

    def test_not_same_file(self):
        for updates in [{"host": "other.example"}, {"path": r"C:\another\blueglass.dll"}]:
            self.assertFalse(self.change("E010", **updates)["findings"])

    def test_case_insensitive_windows_path(self):
        result = self.change("E013", path=self.by_id["E013"].path.upper())
        self.assertEqual(len(result["findings"]), 1)

    def test_missing_or_same_process(self):
        for pid in ("", self.by_id["E010"].process):
            self.assertFalse(self.change("E013", process=pid)["findings"])

    def test_latest_write_supersedes_older(self):
        change = replace(self.by_id["E010"], id="E015", ts=self.by_id["E013"].ts - 1,
                         process=self.by_id["E013"].process)
        self.assertFalse(investigate(self.data + [change])["findings"])

    def test_ambiguous_writer_or_time(self):
        duplicate = replace(self.by_id["E010"], id="E015")
        self.assertFalse(investigate(self.data + [duplicate])["findings"])
        for seconds in (0, 301, -1):
            result = self.change("E010", ts=self.by_id["E013"].ts - seconds)
            self.assertFalse(result["findings"])

    def test_ambiguous_or_mismatched_network(self):
        duplicate = replace(self.by_id["E007"], id="E015")
        for report in (investigate(self.data + [duplicate]),
                       self.change("E007", flow=self.by_id["E007"].flow.replace("51120", "51121")),
                       self.change("E007", ts=self.by_id["E007"].ts + 30),
                       self.change("E002", source="192.0.2.64")):
            self.assertFalse(report["findings"][0]["context"])
            self.assertEqual(len(report["findings"][0]["primary"]), 3)

    def test_reused_address_not_attributed(self):
        other = replace(self.by_id["E002"], id="E015", host="other.example")
        self.assertFalse(investigate(self.data + [other])["findings"][0]["context"])

    def test_image_without_matching_guid(self):
        report = self.change("E012", process=self.by_id["E004"].process)
        self.assertEqual(report["findings"][0]["primary"], ["E010", "E013"])

    def test_provider_failure_preserves_local_evidence(self):
        with patch("investigator.__main__.advise", side_effect=RuntimeError("Unavailable")), \
                patch("sys.stderr"):
            result = analyze(DEMO, llm=True)
        self.assertEqual(result["findings"][0].pop("advisory"), {"status": "unavailable"})
        self.assertEqual(result, analyze(DEMO))

    def test_hostile_html_is_escaped(self):
        doc = html(self.change("E001", image="<script>test</script>"))
        self.assertNotIn("<script>", doc)
        self.assertIn("&lt;script&gt;", doc)

    def test_bad_input_and_case_insensitive_protocol(self):
        with TemporaryDirectory() as d:
            folder = Path(d)
            f = folder / "x.xml"
            f.write_text("<!doctype foo><Events/>", encoding="utf8")
            with self.assertRaises(ValueError):
                read_events(folder)
            f.write_text("<Events/>", encoding="utf8")
            (folder / "conn.json").write_text('{"ts":42}', encoding="utf8")
            with self.assertRaisesRegex(ValueError, "conn.json#L1"):
                read_events(folder)
            (folder / "conn.json").write_text(
                '{"ts":1768467605.0,"proto":"TCP","id.orig_h":"192.0.2.10","id.orig_p":51120,'
                '"id.resp_h":"192.0.2.26","id.resp_p":445}\n',
                encoding="utf8",
            )
            events = read_events(folder)
            self.assertEqual(len(events), 1)
            self.assertTrue(events[0].flow.startswith("tcp "))

    def test_reject_duplicate_evidence_id(self):
        with self.assertRaises(ValueError):
            investigate(self.data + [self.data[0]])
