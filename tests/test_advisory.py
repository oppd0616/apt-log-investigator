"""No network calls. Exercise the model boundary, read-only SQL tool and cross-role verification."""
from copy import deepcopy
import io
import json
import os
import unittest
from unittest.mock import patch

from investigator.advisory import DEFAULT_MAX_TOKENS, MAX_RESPONSE, advise


def card(number, kind, target="", process="", host="private-host"):
    return {"id": f"E{number:03}", "kind": kind, "host": host, "process": process,
            "target": target, "time": f"2026-01-15T09:00:00.{number:03}Z"}


CARDS = [card(1, "write", r"C:\Lab\PrivateName\sample.dll", "writer-guid"),
         card(2, "load", r"C:\Lab\PrivateName\sample.dll", "loader-guid"),
         card(3, "connect", "private-ip", "loader-guid")]
READ = {"tool": "read_events", "ids": ["E001", "E002"]}
MATCH = {"links": [{"link": "shared_target", "ids": ["E002", "E001"]}]}
LEGACY_MATCH = {"link": "shared_target", "ids": ["E002", "E001"]}
UNSURE = {"links": [], "insufficient_ids": ["E002"]}
CONFIG = {"APT_LLM_URL": "https://example.invalid/v1/chat/completions",
          "APT_LLM_KEY": "private-key", "APT_LLM_MODEL": "investigator-model",
          "APT_LLM_REVIEWER_MODEL": "reviewer-model"}


def fake_chat(*replies):
    responses = iter(replies)
    return lambda role, payload: next(responses)


class AdvisoryTests(unittest.TestCase):
    def test_private_catalog_tool_and_independent_opinions(self):
        cards = deepcopy(CARDS)
        cards[0].update(command="sensitive-command", user="my-user", raw="full-log")
        original = deepcopy(cards)
        calls = []

        def chat(role, payload):
            calls.append((role, deepcopy(payload)))
            if payload["stage"] == "select":
                return READ
            if role == "investigator":
                payload["events"][1]["target"] = "tampered"
                return MATCH
            return {"links": [{"link": "shared_target", "ids": ["E001", "E002"]}]}

        result = advise(cards, chat)
        self.assertEqual(cards, original)
        self.assertEqual(result["status"], "agreed")
        self.assertEqual(result["tool_used"], "read_events")
        self.assertEqual(result["read_ids"], READ["ids"])
        self.assertEqual([(role, p["stage"]) for role, p in calls],
                         [("investigator", "select"), ("investigator", "assess"), ("reviewer", "verify")])
        self.assertEqual(set(calls[0][1]["catalog"][0]), {"id", "kind", "t_ms"})
        self.assertEqual([x["t_ms"] for x in calls[0][1]["catalog"]], [0, 1, 2])
        self.assertEqual(calls[1][1]["events"], calls[2][1]["events"])
        self.assertEqual(set(calls[2][1]), {"stage", "events"})
        self.assertNotIn("E003", json.dumps(calls[1:]))
        for secret in ("my-user", "sensitive-command", "full-log", "PrivateName", "sample.dll",
                       "private-host", "writer-guid", "loader-guid", "private-ip", "2026-01-15"):
            self.assertNotIn(secret, json.dumps([calls, result]))

    def test_readonly_sql_tool_selects_and_agrees_on_multi_links(self):
        cards = [
            card(1, "write", r"C:\Lab\Demo\mod.dll", "writer-guid"),
            card(2, "start", "", "loader-guid"),
            card(3, "load", r"C:\LAB\DEMO\MOD.DLL", "loader-guid"),
            card(4, "connect", "noise-flow", "noise-guid"),
        ]
        sql_req = {
            "tool": "run_sql",
            "sql": "SELECT id FROM events WHERE kind IN ('write','start','load') ORDER BY t_ms",
        }
        inv_links = {
            "links": [
                {"link": "shared_process", "ids": ["E003", "E002"]},
                {"link": "shared_target", "ids": ["E003", "E001"]},
            ]
        }
        rev_links = {
            "links": [
                {"link": "shared_target", "ids": ["E001", "E003"]},
                {"link": "shared_process", "ids": ["E002", "E003"]},
            ]
        }
        result = advise(cards, fake_chat(sql_req, inv_links, rev_links))
        self.assertEqual(result["status"], "agreed")
        self.assertEqual(result["tool_used"], "run_sql")
        self.assertEqual(result["read_ids"], ["E001", "E002", "E003"])
        self.assertEqual(len(result["investigator"]["links"]), 2)

    def test_sql_injection_and_write_queries_rejected(self):
        bad_sqls = [
            "DELETE FROM events",
            "DROP TABLE events",
            "PRAGMA query_only = OFF",
            "SELECT id FROM events; DROP TABLE events",
            "UPDATE events SET host='H9'",
            "SELECT id FROM events WHERE kind='nonexistent'",
            "",
        ]
        for sql in bad_sqls:
            with self.subTest(sql=sql), self.assertRaises(ValueError):
                advise(CARDS, fake_chat({"tool": "run_sql", "sql": sql}))

    def test_windows_path_case_normalization_in_advisory(self):
        cards = [
            card(1, "write", r"C:\Lab\PrivateName\sample.dll", "writer-guid"),
            card(2, "load", r"c:\lab\privatename\SAMPLE.DLL", "loader-guid"),
        ]
        result = advise(cards, fake_chat(READ, MATCH, LEGACY_MATCH))
        self.assertEqual(result["status"], "agreed")

    def test_write_must_precede_load_for_shared_target(self):
        reversed_cards = [
            card(1, "load", r"C:\Lab\sample.dll", "loader-guid"),
            card(2, "write", r"C:\Lab\sample.dll", "writer-guid"),
        ]
        with self.assertRaises(ValueError):
            advise(reversed_cards, fake_chat(READ, MATCH))

    def test_disagreement_and_two_uncertain_opinions_require_review(self):
        for first in (MATCH, UNSURE):
            with self.subTest(first=first):
                result = advise(CARDS, fake_chat(READ, first, UNSURE))
                self.assertEqual(result["status"], "needs_review")

    def test_process_and_network_links(self):
        cards = [card(1, "start", process="g"), card(2, "connect", "tuple", "g")]
        process = {"links": [{"link": "shared_process", "ids": READ["ids"]}]}
        self.assertEqual(advise(cards, fake_chat(READ, process, process))["status"], "agreed")
        cards = [card(1, "connect", "tuple"), card(2, "zeek", "tuple", host="")]
        self.assertEqual(advise(cards, fake_chat(READ, MATCH, MATCH))["status"], "agreed")
        cards[1]["target"] = "other-tuple"
        with self.assertRaises(ValueError):
            advise(cards, fake_chat(READ, MATCH))

    def test_invalid_tool_request(self):
        for req in ({"tool": "exec_shell", "ids": READ["ids"]}, dict(READ, ids=[]),
                    dict(READ, ids=["E999"]), dict(READ, ids=["E001"] * 2),
                    dict(READ, ids="E001"), dict(READ, path="/etc/other"),
                    {"tool": "run_sql", "ids": READ["ids"]}):
            with self.subTest(req=req), self.assertRaises(ValueError):
                advise(CARDS, fake_chat(req))

    def test_read_limit_applies_even_to_existing_ids(self):
        cards = [card(i, "write", "file") for i in range(1, 10)]
        with self.assertRaises(ValueError):
            advise(cards, fake_chat(dict(READ, ids=[c["id"] for c in cards])))

    def test_cannot_cite_catalog_only_or_invented_id(self):
        for reply in ({"links": [], "insufficient_ids": ["E003"]},
                      {"links": [], "insufficient_ids": ["E777"]},
                      {"links": [], "insufficient_ids": ["E002"], "note": "see E003"},
                      {"link": "trust_me", "ids": ["E002"]},
                      {"links": []},
                      {"links": [{"link": "shared_target", "ids": ["E001", "E002"]}],
                       "insufficient_ids": ["E002"]}):
            with self.subTest(reply=reply), self.assertRaises(ValueError):
                advise(CARDS, fake_chat(READ, MATCH, reply))

    def test_cannot_claim_unsupported_process_or_target(self):
        process = {"links": [{"link": "shared_process", "ids": READ["ids"]}]}
        cases = [(CARDS, process),
                 ([card(1, "load"), card(2, "write")], MATCH),
                 ([card(1, "write", "file"), card(2, "load", "file", host="other")], MATCH),
                 ([card(1, "start"), card(2, "start")], process)]
        for cards, reply in cases:
            with self.subTest(reply=reply), self.assertRaises(ValueError):
                advise(cards, fake_chat(READ, reply))

    def test_malformed_cards_rejected_before_transport(self):
        for cards in ([], CARDS * 12, [CARDS[0], CARDS[0]], [dict(CARDS[0], id="read E001")],
                      [dict(CARDS[0], kind="my-user")], [dict(CARDS[0], time="private")]):
            with self.subTest(length=len(cards)), self.assertRaises(ValueError):
                advise(cards, fake_chat())

    def test_failure_hides_provider_diagnostics(self):
        def fail(role, payload):
            payload["stage"] = "private-key"
            raise RuntimeError("private-key")

        with self.assertRaises(RuntimeError) as error:
            advise(CARDS, fail)
        self.assertNotIn("private-key", str(error.exception))
        self.assertIsNone(error.exception.__context__)

    @patch("investigator.advisory.HTTPSConnection")
    def test_requires_explicit_https_endpoint(self, connect):
        with patch.dict(os.environ, {}, clear=True), self.assertRaises(ValueError):
            advise(CARDS)
        for url in ("http://example.invalid/chat/completions", "https://example.invalid/v1",
                    "https://example.invalid/chat/completions?token=secret",
                    "https://user:secret@example.invalid/chat/completions", "https://[bad"):
            config = dict(CONFIG, APT_LLM_URL=url)
            with patch.dict(os.environ, config), self.assertRaises(ValueError):
                advise(CARDS)
        connect.assert_not_called()

    @patch.dict(os.environ, CONFIG)
    @patch("investigator.advisory.HTTPSConnection")
    def test_reject_redirect_oversized_or_damaged_response(self, connect):
        for status, body in ((307, b""), (200, b" " * (MAX_RESPONSE + 1)), (200, b"bad")):
            connect.reset_mock()
            response = connect.return_value.getresponse.return_value
            response.status = status
            response.read1.side_effect = io.BytesIO(body).read1
            with self.subTest(status=status), self.assertRaises(RuntimeError):
                advise(CARDS)
            connect.return_value.request.assert_called_once()
            connect.return_value.close.assert_called_once()
            if status == 307:
                response.read1.assert_not_called()

    @patch.dict(os.environ, CONFIG)
    @patch("investigator.advisory.HTTPSConnection")
    def test_openai_response_envelope_heterogeneous_models_and_fenced_json(self, connect):
        def envelope(reply, fenced=False):
            raw = json.dumps(reply)
            if fenced:
                raw = f"```json\n{raw}\n```"
            content = json.dumps({"choices": [{"message": {"content": raw}}]})
            response = io.BytesIO(content.encode())
            response.status = 200
            return response

        connect.return_value.getresponse.side_effect = [
            envelope(READ),
            envelope(MATCH, fenced=True),
            envelope(MATCH),
        ]
        result = advise(CARDS)
        self.assertEqual(result["status"], "agreed")
        self.assertEqual(result["models"], {
            "investigator": "investigator-model",
            "reviewer": "reviewer-model",
        })
        self.assertEqual(connect.call_count, 3)
        sent_models = []
        for call in connect.return_value.request.call_args_list:
            method, path, body, headers = call.args
            payload = json.loads(body)
            sent_models.append(payload["model"])
            self.assertEqual((method, path), ("POST", "/v1/chat/completions"))
            self.assertEqual(headers["Authorization"], "Bearer private-key")
            self.assertEqual(payload["temperature"], 0)
            self.assertEqual(payload["max_tokens"], DEFAULT_MAX_TOKENS)
            self.assertNotIn(b"private-key", body)
            self.assertNotIn(b"PrivateName", body)
        self.assertEqual(sent_models, ["investigator-model", "investigator-model", "reviewer-model"])
