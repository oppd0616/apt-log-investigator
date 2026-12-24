"""Read a narrowly defined Sysmon XML / Zeek JSON Lines exchange format."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from ipaddress import ip_address
import json
import math
import ntpath
from pathlib import Path
import re
import uuid
from xml.etree import ElementTree as ET

EVENTS = {1: "start", 3: "connect", 7: "load", 11: "write"}
MAX_BYTES = 16 * 1024 * 1024
_XML_UNSAFE_RE = re.compile(r"<!(?:DOCTYPE|ENTITY)", re.IGNORECASE)


@dataclass(frozen=True, slots=True)
class Event:
    id: str
    ref: str
    ts: float
    kind: str
    host: str = ""
    process: str = ""
    image: str = ""
    parent: str = ""
    parent_image: str = ""
    path: str = ""
    flow: str = ""
    source: str = ""
    destination: str = ""
    port: int = 0

    def card(self):
        stamp = datetime.fromtimestamp(self.ts, timezone.utc).isoformat(timespec="milliseconds")
        return dict(id=self.id, kind=self.kind, time=stamp.replace("+00:00", "Z"),
                    host=self.host, process=self.process, target=self.path or self.flow)


def _flow(proto, src, sport, dest, dport):
    ports = [int(str(port)) for port in (sport, dport)]
    if not all(0 < p <= 65535 for p in ports):
        raise ValueError("port out of range")
    proto = str(proto).lower()
    if proto not in ("tcp", "udp"):
        return ""
    return f"{proto} [{ip_address(src)}]:{ports[0]} -> [{ip_address(dest)}]:{ports[1]}"


def _guid(value):
    if not value or value == "-":
        return ""
    parsed = uuid.UUID(value)
    return str(parsed) if parsed.int else ""


def _sysmon(raw, name):
    # This example deliberately rejects DTDs, entities and non-UTF-8 input.
    text = raw.decode("utf-8-sig")
    if _XML_UNSAFE_RE.search(text) or "\x00" in text:
        raise ValueError(f"unsupported XML in {name}")
    root = ET.fromstring(text)
    for tag in root.iter():
        tag.tag = tag.tag.rsplit("}", 1)[-1]
    for n, event in enumerate(root.iter("Event"), 1):
        ref = f"{name}#Event[{n}]"
        try:
            sys = event.find("System")
            kind = EVENTS.get(int(sys.findtext("EventID")))
            if not kind or sys.findtext("Channel") != "Microsoft-Windows-Sysmon/Operational":
                continue
            host = sys.findtext("Computer", "").strip().casefold()
            at = datetime.fromisoformat(sys.find("TimeCreated").attrib["SystemTime"])
            if not host or at.tzinfo is None:
                raise ValueError
            fields = {d.get("Name"): (d.text or "").strip() for d in event.findall("EventData/Data")}
            path = fields.get({"load": "ImageLoaded", "write": "TargetFilename"}.get(kind, ""), "")
            if kind in ("load", "write") and not (ntpath.isabs(path) and ntpath.splitdrive(path)[0]):
                raise ValueError
            net = {}
            if kind == "connect" and fields.get("Initiated", "").lower() == "true":
                net["flow"] = _flow(*(fields[k] for k in ("Protocol", "SourceIp", "SourcePort",
                                                          "DestinationIp", "DestinationPort")))
                net.update(source=str(ip_address(fields["SourceIp"])),
                           destination=str(ip_address(fields["DestinationIp"])),
                           port=int(fields["DestinationPort"]))
            parent = _guid(fields.get("ParentProcessGuid")) if kind == "start" else ""
            parent_image = fields.get("ParentImage", "") if kind == "start" else ""
            yield dict(ref=ref, ts=at.timestamp(), kind=kind, host=host,
                       process=_guid(fields.get("ProcessGuid")), image=fields.get("Image", ""),
                       parent=parent, parent_image=parent_image, path=path, **net)
        except (KeyError, AttributeError, ValueError, TypeError, OverflowError) as exc:
            raise ValueError(f"invalid Sysmon record at {ref}") from exc


def _zeek(raw, name):
    for n, line in enumerate(raw.decode("utf-8-sig").splitlines(), 1):
        if not line.strip():
            continue
        ref = f"{name}#L{n}"
        try:
            row = json.loads(line)
            proto = str(row["proto"]).lower()
            if proto not in ("tcp", "udp"):
                continue
            flow = _flow(proto, *(row[k] for k in ("id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p")))
            ts = float(row["ts"])
            if not math.isfinite(ts) or not 0 <= ts < 253402300799:
                raise ValueError
            yield dict(ref=ref, ts=ts, kind="zeek", flow=flow)
        except (ValueError, KeyError, TypeError, OverflowError) as exc:
            raise ValueError(f"invalid Zeek record at {ref}") from exc


def read_events(folder: Path) -> list[Event]:
    if not folder.is_dir():
        raise ValueError("input must be a folder")
    rows = []
    for p in sorted(folder.rglob("*")):
        parser = _sysmon if p.suffix.lower() == ".xml" else (
            _zeek if p.name in {"conn.json", "conn.jsonl"} else None)
        if not parser or not p.is_file():
            continue
        if not p.resolve().is_relative_to(folder.resolve()) or p.stat().st_size > MAX_BYTES:
            raise ValueError("files must be local and at most 16 MiB each")
        rows.extend(parser(p.read_bytes(), p.relative_to(folder).as_posix()))
    if not rows:
        raise ValueError("no supported events")
    rows.sort(key=lambda row: (row["ts"], row["ref"]))
    return [Event(id=f"E{i:03}", **row) for i, row in enumerate(rows, 1)]
