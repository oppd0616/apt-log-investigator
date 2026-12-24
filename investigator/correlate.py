"""Build evidence links without inferring file transfer or malicious intent from timing."""
from contextlib import closing
from dataclasses import asdict
import ntpath
import re
import sqlite3
from time import monotonic

from .ingest import Event

WRITE_SECONDS = 300
CONNECT_SECONDS = 10
SKEW_SECONDS = 2
ADDRESS_SECONDS = 300

_SQL_COMMENT_RE = re.compile(r"--[^\n]*|/\*.*?\*/", re.DOTALL)
_SQL_STRING_RE = re.compile(r"'(?:''|[^'])*'|\"(?:\"\"|[^\"])*\"")
_SQL_FORBIDDEN_RE = re.compile(
    r"\b(?:INSERT|UPDATE|DELETE|DROP|ALTER|CREATE|REPLACE|ATTACH|DETACH|PRAGMA|VACUUM|REINDEX|TRIGGER)\b",
    re.IGNORECASE,
)


def _validate_readonly_sql(sql: str) -> str:
    """Allow a single read-only SELECT/WITH query; strip comments/literals before keyword checks."""
    if not isinstance(sql, str) or not sql.strip() or len(sql) > 2000:
        raise ValueError("SQL query must be a non-empty string under 2000 chars")
    cleaned = _SQL_COMMENT_RE.sub(" ", sql).strip()
    if cleaned.endswith(";"):
        cleaned = cleaned[:-1].strip()
    scrubbed = _SQL_STRING_RE.sub("''", cleaned)
    if ";" in scrubbed:
        raise ValueError("Multiple SQL statements are not allowed")
    first = scrubbed.split(None, 1)[0].upper() if scrubbed else ""
    if first not in ("SELECT", "WITH"):
        raise ValueError("Only SELECT/WITH read-only queries are allowed")
    if _SQL_FORBIDDEN_RE.search(scrubbed):
        raise ValueError("Write or schema SQL keywords are forbidden")
    return cleaned


def query_sanitized_sql(events: list[dict], sql: str, *, max_rows: int = 8, timeout_sec: float = 1.0) -> list[dict]:
    """Execute one strictly read-only SQL query over projected, already-aliased events."""
    stmt = _validate_readonly_sql(sql)
    with closing(sqlite3.connect(":memory:")) as db:
        db.execute(
            "CREATE TABLE events (id TEXT PRIMARY KEY, kind TEXT, t_ms INTEGER, "
            "host TEXT, process TEXT, target TEXT)"
        )
        db.executemany(
            "INSERT INTO events VALUES (?,?,?,?,?,?)",
            ((e["id"], e["kind"], e["t_ms"], e["host"], e["process"], e["target"]) for e in events),
        )
        for col in ("kind", "host", "process", "target", "t_ms"):
            db.execute(f"CREATE INDEX idx_ev_{col} ON events ({col})")
        db.commit()
        db.execute("PRAGMA query_only=ON")

        deadline = monotonic() + max(0.1, float(timeout_sec))

        def _guard() -> int:
            return 1 if monotonic() > deadline else 0

        db.set_progress_handler(_guard, 2000)
        try:
            cur = db.execute(stmt)
            cols = [d[0] for d in (cur.description or ())]
            rows = cur.fetchmany(max_rows)
            return [dict(zip(cols, row)) for row in rows]
        except sqlite3.OperationalError as exc:
            raise ValueError(f"Read-only SQL execution failed: {exc}") from exc
        finally:
            db.set_progress_handler(None, 0)


def _index(db, events):
    db.execute("""CREATE TABLE log (
        id TEXT PRIMARY KEY, kind TEXT, t REAL, host TEXT, process TEXT, path TEXT,
        flow TEXT, src TEXT, dst TEXT, port INTEGER
    )""")
    db.executemany("INSERT INTO log VALUES (?,?,?,?,?,?,?,?,?,?)", (
        (e.id, e.kind, e.ts, e.host, e.process, ntpath.normcase(ntpath.normpath(e.path)) if e.path else "",
         e.flow, e.source, e.destination, e.port) for e in events))
    for cols in ("kind,host,path,t", "kind,host,process,t", "kind,flow,t",
                 "kind,src,t", "kind,host,t", "kind,dst,port,t"):
        db.execute(f"CREATE INDEX idx_{cols.replace(',', '_')} ON log ({cols})")
    db.commit()
    db.execute("PRAGMA query_only=ON")


def _lookup(db, events, clause, *params):
    cur = db.execute("SELECT id FROM log WHERE " + clause, params)
    return [events[r[0]] for r in cur]


def _connection(db, events, write):
    """A single recent local address and a unique, two-sided SMB observation."""
    hosts = _lookup(db, events, "kind='connect' AND host=? AND src!='' AND t BETWEEN ? AND ?",
                    write.host, write.ts - ADDRESS_SECONDS, write.ts)
    addresses = {e.source for e in hosts}
    if len(addresses) != 1:
        return None
    address = next(iter(addresses))
    aliases = _lookup(db, events, "kind='connect' AND src=? AND t BETWEEN ? AND ?",
                      address, write.ts - ADDRESS_SECONDS, write.ts)
    if {e.host for e in aliases} != {write.host}:
        return None
    possible = _lookup(db, events,
        "kind='connect' AND dst=? AND port=445 AND t>=? AND t<? AND host!=? AND flow LIKE 'tcp %'",
        address, write.ts - CONNECT_SECONDS, write.ts, write.host)
    if len(possible) != 1:
        return None
    conn = possible[0]
    twin = _lookup(db, events, "kind='zeek' AND flow=? AND t BETWEEN ? AND ?",
                   conn.flow, conn.ts - SKEW_SECONDS, conn.ts + SKEW_SECONDS)
    if len(twin) != 1:
        return None
    peer = twin[0]
    reverse = _lookup(db, events, "kind='connect' AND flow=? AND t BETWEEN ? AND ?",
                      peer.flow, peer.ts - SKEW_SECONDS, peer.ts + SKEW_SECONDS)
    if len(reverse) != 1:
        return None
    return conn, peer, max(hosts, key=lambda e: (e.ts, e.id))


def investigate(records: list[Event]) -> dict:
    """Only link observed records. Source ordinals live in the returned events."""
    events = {e.id: e for e in records}
    if len(events) != len(records):
        raise ValueError("duplicate event ID")
    findings = []
    rejected = []
    with closing(sqlite3.connect(":memory:")) as db:
        _index(db, records)
        for load in [e for e in records if e.kind == "load"]:
            writes = _lookup(db, events,
                "kind='write' AND host=? AND path=? AND t BETWEEN ? AND ? ORDER BY t DESC LIMIT 2",
                load.host, ntpath.normcase(ntpath.normpath(load.path)), load.ts - WRITE_SECONDS, load.ts)
            if not writes or not load.path:
                rejected.append(dict(id=load.id, reason="no_recent_write"))
                continue
            write = writes[0]
            if write.ts == load.ts or (len(writes) > 1 and write.ts == writes[1].ts):
                rejected.append(dict(id=load.id, reason="ambiguous_order"))
                continue
            if not load.process or not write.process or load.process == write.process:
                rejected.append(dict(id=load.id, reason="no_distinct_processes"))
                continue
            primary = [write.id, load.id]
            links = [dict(a=write.id, b=load.id, relation="same_path", level="observed")]
            context = []
            starts = _lookup(db, events,
                "kind='start' AND host=? AND process=? AND t<=? ORDER BY t DESC LIMIT 2",
                load.host, load.process, load.ts)
            if len(starts) == 1 and starts[0].image and (
                    ntpath.normcase(starts[0].image) == ntpath.normcase(load.image)):
                primary.insert(1, starts[0].id)
                links.append(dict(a=starts[0].id, b=load.id, relation="same_process", level="observed"))
            connection = _connection(db, events, write)
            if connection:
                conn, zeek, addr = connection
                context = [conn.id, zeek.id]
                links.extend([
                    dict(a=conn.id, b=zeek.id, relation="same_flow", level="corroborated"),
                    dict(a=addr.id, b=conn.id, relation="address_hint", level="context"),
                    dict(a=conn.id, b=write.id, relation="preceded_write", level="context"),
                ])
            findings.append(dict(primary=primary, context=context, links=links))
    return dict(events=[asdict(e) | e.card() for e in records],
                findings=findings, rejected=rejected)
