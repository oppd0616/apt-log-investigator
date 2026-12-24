"""Optional, read-only second opinion with SQL/ID retrieval and cross-role verification."""
from __future__ import annotations

from datetime import datetime
from http.client import HTTPSConnection
import json
import ntpath
import os
import re
from time import monotonic
from urllib.parse import urlsplit

from .correlate import query_sanitized_sql

MAX_CARDS = 32
MAX_READ = 8
MAX_RESPONSE = 64 * 1024
DEFAULT_MAX_TOKENS = 1024
TIMEOUT = 20
KINDS = {"start", "write", "load", "connect", "zeek"}
_FENCE_RE = re.compile(r"```(?:json)?\s*(\{.*?\})\s*```", re.DOTALL | re.IGNORECASE)

_SELECT = (
    'Choose up to 8 relevant event IDs for a read-only evidence check using one tool call. '
    'You may select IDs directly from catalog via {"tool":"read_events","ids":["E001","E002"]} '
    'OR query the read-only SQLite table events(id, kind, t_ms, host, process, target) via '
    '{"tool":"run_sql","sql":"SELECT id FROM events WHERE ... LIMIT 8"}. '
    'Prefer complementary pairs such as write/load, start/load or connect/zeek. Return only JSON.'
)
_CHECK = (
    'Inspect only the supplied aliased events. Empty values are unknown. t_ms is elapsed ms. '
    'List ALL defensible links supported by the smallest distinct ID sets: '
    'shared_process requires the same nonempty process and host aliases; '
    'shared_target requires the same nonempty target for a write/load pair on one host with write.t_ms < load.t_ms, '
    'or for matching connect/zeek records (Zeek may lack a host). '
    'If no defensible link exists, return {"links":[],"insufficient_ids":["E001"]} citing at least one visible ID. '
    'A link alone does not establish malicious intent. '
    'Return only JSON, e.g. {"links":[{"link":"shared_target","ids":["E001","E002"]}]}.'
)


def _extract_json_object(text: str) -> dict:
    raw = text.strip()
    try:
        obj = json.loads(raw)
        if isinstance(obj, dict):
            return obj
    except json.JSONDecodeError:
        pass
    match = _FENCE_RE.search(raw)
    if match:
        obj = json.loads(match.group(1))
        if isinstance(obj, dict):
            return obj
    raise ValueError("Model response did not contain a valid JSON object")


def _client():
    """Use one explicitly configured HTTPS endpoint, optional heterogeneous reviewer model, no redirects."""
    url = os.getenv("APT_LLM_URL", "")
    key = os.getenv("APT_LLM_KEY", "")
    inv_model = os.getenv("APT_LLM_MODEL", "").strip()
    rev_model = os.getenv("APT_LLM_REVIEWER_MODEL", "").strip() or inv_model
    raw_max_tokens = os.getenv("APT_LLM_MAX_TOKENS", "").strip()
    try:
        max_tokens = max(256, min(8192, int(raw_max_tokens))) if raw_max_tokens else DEFAULT_MAX_TOKENS
    except ValueError:
        max_tokens = DEFAULT_MAX_TOKENS

    if not (url and key.strip() and inv_model):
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
            prompt = "Independently verify all defensible links without adding unverified claims. " + _CHECK
        else:
            prompt = "Identify all defensible links from the inspected evidence. " + _CHECK
        model = rev_model if role == "reviewer" else inv_model
        body = json.dumps({
            "model": model,
            "temperature": 0,
            "response_format": {"type": "json_object"},
            "max_tokens": max_tokens,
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
            return _extract_json_object(choice["message"]["content"])
        finally:
            conn.close()

    chat.models = {"investigator": inv_model, "reviewer": rev_model}  # type: ignore[attr-defined]
    return chat


def _normalize_alias_value(kind: str, field: str, raw: str) -> str:
    value = raw.strip()
    if not value:
        return ""
    if field == "host":
        return value.casefold()
    if field == "target" and kind in ("write", "load"):
        return ntpath.normcase(ntpath.normpath(value))
    return value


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
            value = _normalize_alias_value(kind, field, card[field])
            if value and value not in mapping:
                mapping[value] = f"{field[0].upper()}{len(mapping) + 1}"
            event[field] = mapping.get(value, "")
        events[eid] = event
    first = min(e["t_ms"] for e in events.values())
    for event in events.values():
        delta = event["t_ms"] - first
        event["t_ms"] = (delta.days * 86400 + delta.seconds) * 1000 + delta.microseconds // 1000
    return events


def _ids(raw_ids, visible):
    if (not isinstance(raw_ids, list) or not 1 <= len(raw_ids) <= MAX_READ
            or any(not isinstance(i, str) or i not in visible for i in raw_ids)
            or len(set(raw_ids)) != len(raw_ids)):
        raise ValueError("Evidence IDs must be unique and visible in this stage")
    return sorted(raw_ids)


def _check_single_link(item, visible):
    if not isinstance(item, dict) or set(item) != {"link", "ids"}:
        raise ValueError("Invalid link entry format")
    link = item["link"]
    if link not in ("shared_target", "shared_process"):
        raise ValueError("Unsupported link type")
    ids = _ids(item["ids"], visible)
    events = [visible[i] for i in ids]
    field = "target" if link == "shared_target" else "process"
    values = {e[field] for e in events}
    hosts = {e["host"] for e in events}
    kinds = {e["kind"] for e in events}
    if field == "target" and kinds == {"connect", "zeek"}:
        if any(not e["host"] and e["kind"] != "zeek" for e in events):
            raise ValueError("Missing endpoint host")
        hosts.discard("")
    elif field == "target" and kinds == {"write", "load"}:
        writes = [e["t_ms"] for e in events if e["kind"] == "write"]
        loads = [e["t_ms"] for e in events if e["kind"] == "load"]
        if min(writes) >= max(loads):
            raise ValueError("Write must precede load for shared_target")
    elif field == "target":
        raise ValueError("Unsupported target relation")
    if len(ids) < 2 or "" in hosts or len(hosts) != 1 or "" in values or len(values) != 1:
        raise ValueError("Claimed link does not match the inspected evidence")
    return {"link": link, "ids": ids}


def _check(reply, visible):
    """Validate structured model opinion; supports both multi-link and legacy single-link responses."""
    keys = set(reply)
    if keys == {"link", "ids"}:
        if reply["link"] == "insufficient":
            return {"links": [], "insufficient_ids": _ids(reply["ids"], visible)}
        return {"links": [_check_single_link(reply, visible)]}

    if not (keys == {"links"} or keys == {"links", "insufficient_ids"}):
        raise ValueError("Invalid opinion format")
    raw_links = reply["links"]
    if not isinstance(raw_links, list) or len(raw_links) > MAX_READ:
        raise ValueError("links must be a bounded list")
    if not raw_links:
        if "insufficient_ids" not in reply:
            raise ValueError("Empty links must cite insufficient_ids")
        return {"links": [], "insufficient_ids": _ids(reply["insufficient_ids"], visible)}
    if "insufficient_ids" in reply:
        raise ValueError("Cannot mix defensible links with insufficient_ids")

    checked = []
    seen = set()
    for item in raw_links:
        norm = _check_single_link(item, visible)
        sig = (norm["link"], tuple(norm["ids"]))
        if sig in seen:
            raise ValueError("Duplicate link claim")
        seen.add(sig)
        checked.append(norm)
    checked.sort(key=lambda x: (x["link"], x["ids"]))
    return {"links": checked}


def _select_visible_ids(request: dict, events: dict[str, dict]) -> tuple[str, list[str]]:
    tool = request.get("tool")
    if tool == "read_events" and set(request) == {"tool", "ids"}:
        return "read_events", _ids(request["ids"], events)
    if tool == "run_sql" and set(request) == {"tool", "sql"}:
        rows = query_sanitized_sql(list(events.values()), request["sql"], max_rows=MAX_READ)
        ids = []
        for row in rows:
            eid = row.get("id")
            if isinstance(eid, str) and eid in events and eid not in ids:
                ids.append(eid)
        if not ids:
            raise ValueError("SQL query returned no valid event IDs")
        return "run_sql", sorted(ids[:MAX_READ])
    raise ValueError("Only read_events by ID or read-only run_sql is supported")


def advise(cards: list[dict], chat=None) -> dict:
    """Retrieve one bounded subset (via IDs or read-only SQL), compare two independent assessments."""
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
    tool_used, read_ids = _select_visible_ids(request, events)
    visible = {i: events[i] for i in read_ids}

    def opinion(role, stage):
        # Neither role sees the other role's answer or can modify the visible set.
        payload = {"stage": stage, "events": [e.copy() for e in visible.values()]}
        return _check(ask(role, payload), visible)

    first = opinion("investigator", "assess")
    second = opinion("reviewer", "verify")
    agreed = bool(first["links"]) and first["links"] == second["links"]
    result = {
        "status": "agreed" if agreed else "needs_review",
        "tool_used": tool_used,
        "read_ids": read_ids,
        "investigator": first,
        "reviewer": second,
    }
    models = getattr(chat, "models", None)
    if isinstance(models, dict):
        result["models"] = dict(models)
    return result
