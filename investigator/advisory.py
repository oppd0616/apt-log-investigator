"""Optional, read-only second opinion on a single finding. No log or file access."""
from __future__ import annotations

from datetime import datetime
from http.client import HTTPSConnection
import json
import os
import re
from time import monotonic
from urllib.parse import urlsplit


MAX_CARDS = 32
MAX_READ = 8
MAX_RESPONSE = 64 * 1024
TIMEOUT = 12
KINDS = {"start", "write", "load", "connect", "zeek"}

_SELECT = (
    'Choose up to 8 unique event IDs from the catalog for a read-only evidence check. '
    'Prefer complementary events such as write/load or connect/zeek. '
    'Return only JSON {"tool":"read_events","ids":["E001","E002"]}.'
)
_CHECK = (
    'Inspect only the supplied events. Empty values are unknown. t_ms is elapsed time. '
    'Identify one link using the smallest supporting set of distinct IDs. '
    'shared_process requires the same nonempty process and host aliases. '
    'shared_target requires the same nonempty target for a write/load pair on one host '
    'or for matching connect/zeek records (Zeek may lack a host). '
    'Otherwise use insufficient and cite at least one inspected ID. '
    'A link alone does not establish malicious intent. '
    'Choose exactly one link value: shared_target, shared_process or insufficient. '
    'Return only JSON, for example {"link":"shared_target","ids":["E001","E002"]}.'
)


def _client():
    """Use one explicitly configured HTTPS endpoint and reject redirects."""
    url = os.getenv("APT_LLM_URL", "")
    key = os.getenv("APT_LLM_KEY", "")
    model = os.getenv("APT_LLM_MODEL", "")
    if not (url and key.strip() and model.strip()):
        raise ValueError("Set APT_LLM_URL, APT_LLM_KEY and APT_LLM_MODEL for optional review")
    try:
        dest = urlsplit(url)
        port = dest.port
    except ValueError:
        dest = None
    if (not dest or dest.scheme != "https" or not dest.hostname or port == 0
            or not dest.path.endswith("/chat/completions") or dest.username is not None
            or re.search(r"[\s\\?#\x00-\x1f\x7f]", url)):
        raise ValueError("APT_LLM_URL must be a complete HTTPS chat/completions URL")

    def chat(role, payload):
        if payload["stage"] == "select":
            prompt = _SELECT
        elif role == "reviewer":
            prompt = "Independently verify the strongest defensible link. " + _CHECK
        else:
            prompt = "Propose the strongest defensible link. " + _CHECK
        body = json.dumps({
            "model": model, "response_format": {"type": "json_object"}, "max_tokens": 256,
            "messages": [{"role": "system", "content": prompt},
                         {"role": "user", "content": json.dumps(payload)}],
        }).encode()
        conn = HTTPSConnection(dest.hostname, port, timeout=TIMEOUT)
        deadline = monotonic() + TIMEOUT
        try:
            conn.request("POST", dest.path, body, {
                "Authorization": "Bearer " + key, "Content-Type": "application/json",
            })
            response = conn.getresponse()
            if response.status != 200:
                raise RuntimeError("Unexpected HTTP status")
            data = bytearray()
            while True:
                block = response.read1(MAX_RESPONSE + 1 - len(data))
                data.extend(block)
                if len(data) > MAX_RESPONSE or monotonic() > deadline:
                    raise RuntimeError("Model response exceeded limits")
                if not block:
                    break
            choice = json.loads(data)["choices"][0]
            if choice.get("finish_reason") not in (None, "stop"):
                raise RuntimeError("Incomplete model response")
            return json.loads(choice["message"]["content"])
        finally:
            conn.close()

    return chat


def _project(cards):
    """Rebuild the transport schema. Raw values are never interpolated into a prompt."""
    if not isinstance(cards, list) or not 1 <= len(cards) <= MAX_CARDS:
        raise ValueError("Review requires 1 to 32 evidence cards")
    aliases = {k: {} for k in ("host", "process", "target")}
    events = {}
    for card in cards:
        if not isinstance(card, dict) or not all(
            isinstance(card.get(k), str) for k in ("id", "kind", "time", *aliases)
        ):
            raise ValueError("Invalid evidence card fields")
        eid, kind, stamp = card["id"], card["kind"], card["time"]
        if not re.fullmatch(r"E[0-9]{1,9}", eid) or eid in events or kind not in KINDS:
            raise ValueError("Invalid or duplicate event ID or unsupported event kind")
        if not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,3})?Z", stamp):
            raise ValueError("Expected UTC event time with at most millisecond precision")
        when = datetime.fromisoformat(stamp)
        event = {"id": eid, "kind": kind, "t_ms": when}
        for field, mapping in aliases.items():
            value = card[field].strip()
            if value and value not in mapping:
                mapping[value] = f"{field[0].upper()}{len(mapping) + 1}"
            event[field] = mapping.get(value, "")
        events[eid] = event
    first = min(e["t_ms"] for e in events.values())
    for event in events.values():
        delta = event["t_ms"] - first
        event["t_ms"] = (delta.days * 86400 + delta.seconds) * 1000 + delta.microseconds // 1000
    return events


def _ids(reply, visible):
    ids = reply.get("ids")
    if (not isinstance(ids, list) or not 1 <= len(ids) <= MAX_READ
            or any(not isinstance(i, str) or i not in visible for i in ids)
            or len(set(ids)) != len(ids)):
        raise ValueError("Evidence IDs must be unique and visible in this stage")
    return sorted(ids)


def _check(reply, visible):
    if set(reply) != {"link", "ids"} or reply["link"] not in (
        "shared_target", "shared_process", "insufficient"
    ):
        raise ValueError("Invalid opinion format")
    ids = _ids(reply, visible)
    link = reply["link"]
    if link == "insufficient":
        return {"link": link, "ids": ids}
    events = [visible[i] for i in ids]
    field = "target" if link == "shared_target" else "process"
    values = {e[field] for e in events}
    hosts = {e["host"] for e in events}
    kinds = {e["kind"] for e in events}
    if field == "target" and kinds == {"connect", "zeek"}:
        if any(not e["host"] and e["kind"] != "zeek" for e in events):
            raise ValueError("Missing endpoint host")
        hosts.discard("")
    elif field == "target" and kinds != {"write", "load"}:
        raise ValueError("Unsupported target relation")
    if len(ids) < 2 or "" in hosts or len(hosts) != 1 or "" in values or len(values) != 1:
        raise ValueError("Claimed link does not match the inspected evidence")
    return {"link": link, "ids": ids}


def advise(cards: list[dict], chat=None) -> dict:
    """Read one subset, compare two independent assessments, never edit a finding.

    chat(role, payload) receives select, assess, verify in order. It returns a
    read_events request for select, then a link and IDs for each assessment.
    Without an injected callback the three APT_LLM_* settings are required.
    """
    events = _project(cards)
    if chat is None:
        chat = _client()

    def ask(role, payload):
        stage = payload["stage"]
        try:
            reply = chat(role, payload)
        except Exception:
            # Discard transport and provider diagnostics, which may include credentials.
            reply = None
        if not isinstance(reply, dict):
            raise RuntimeError("Optional evidence review failed at " + stage)
        return reply

    catalog = [{k: e[k] for k in ("id", "kind", "t_ms")} for e in events.values()]
    request = ask("investigator", {"stage": "select", "catalog": catalog})
    if set(request) != {"tool", "ids"} or request["tool"] != "read_events":
        raise ValueError("Only read_events by ID is supported")
    read_ids = _ids(request, events)
    visible = {i: events[i] for i in read_ids}

    def opinion(role, stage):
        # Neither role sees the other role's answer or can modify the visible set.
        payload = {"stage": stage, "events": [e.copy() for e in visible.values()]}
        return _check(ask(role, payload), visible)

    first = opinion("investigator", "assess")
    second = opinion("reviewer", "verify")
    agreed = first == second and first["link"] != "insufficient"
    return {"status": "agreed" if agreed else "needs_review", "read_ids": read_ids,
            "investigator": first, "reviewer": second}
