"""Database layer - PostgreSQL in the cloud (Neon), SQLite for local testing."""
import os
import threading
import time

from sqlalchemy import (BigInteger, Boolean, Column, Float, Integer, MetaData, String, Table,
                        Text, UniqueConstraint, create_engine, select, update)

from etender_core.crypto import GENESIS, audit_entry_hash

metadata = MetaData()

kv = Table("kv", metadata,
           Column("key", String(64), primary_key=True),
           Column("value", Text, nullable=False))

tenders = Table("tenders", metadata,
                Column("id", String(40), primary_key=True),
                Column("title", Text, nullable=False),
                Column("description", Text, default=""),
                Column("paillier_n", Text, nullable=False),
                Column("deadline", Float, nullable=False),
                Column("status", String(16), nullable=False),     # OPEN CLOSED EVALUATED AWARDED
                Column("close_code_hash", String(64), nullable=False),
                Column("created_at", Float, nullable=False),
                Column("tender_json", Text, nullable=False),       # signed tender as published
                Column("authority_sig", Text, nullable=False),
                Column("package_json", Text),                      # signed encrypted result
                Column("package_status", String(16)),              # NONE COMPUTING READY
                Column("package_progress", Float, default=0.0),
                Column("released_bidder", String(64)),
                Column("result_json", Text))

bidders = Table("bidders", metadata,
                Column("tender_id", String(40), primary_key=True),
                Column("bidder_id", String(64), primary_key=True),
                Column("name", Text, nullable=False),
                Column("company", Text, nullable=False),
                Column("label", String(16), nullable=False),
                Column("code_hash", String(64), nullable=False),
                Column("failed", Integer, default=0),
                Column("locked", Boolean, default=False))

bids = Table("bids", metadata,
             Column("id", Integer, primary_key=True, autoincrement=True),
             Column("tender_id", String(40), nullable=False),
             Column("bidder_id", String(64), nullable=False),
             Column("cipher", Text, nullable=False),
             Column("cipher_hash", String(64), nullable=False),
             Column("bid_hash", String(64), nullable=False, unique=True),
             Column("pk_commitment", String(64), nullable=False),
             Column("signature", Text, nullable=False),
             Column("received_at", Float, nullable=False),
             Column("receipt_json", Text, nullable=False),
             UniqueConstraint("tender_id", "bidder_id", name="one_bid_per_bidder"),
             UniqueConstraint("tender_id", "cipher_hash", name="no_copied_cipher"))

audit = Table("audit", metadata,
              Column("idx", Integer, primary_key=True, autoincrement=False),
              Column("time", BigInteger, nullable=False),          # milliseconds
              Column("actor", String(32), nullable=False),
              Column("event", Text, nullable=False),
              Column("details", Text, nullable=False),
              Column("prev_hash", String(64), nullable=False),
              Column("hash", String(64), nullable=False))


def make_engine(url=None):
    url = url or os.environ.get("DATABASE_URL") or "sqlite:///etender_local.db"
    # tolerate a pasted block such as  DATABASE_URL="postgresql://..."  (with quotes / comments)
    import re
    found = re.findall(r"postgres(?:ql)?://[^\s\"']+", url)
    if found:
        pooled = [u for u in found if "-pooler." in u]
        url = (pooled or found)[0]
    if url.startswith("postgres://"):
        url = "postgresql://" + url[len("postgres://"):]
    kwargs = {"pool_pre_ping": True}
    if url.startswith("sqlite"):
        kwargs["connect_args"] = {"check_same_thread": False}
    engine = create_engine(url, **kwargs)
    metadata.create_all(engine)
    return engine


_audit_lock = threading.Lock()


def kv_get(conn, key, default=None):
    row = conn.execute(select(kv.c.value).where(kv.c.key == key)).first()
    return row[0] if row else default


def kv_set(conn, key, value):
    if conn.execute(select(kv.c.key).where(kv.c.key == key)).first():
        conn.execute(update(kv).where(kv.c.key == key).values(value=str(value)))
    else:
        conn.execute(kv.insert().values(key=key, value=str(value)))


def audit_record(engine, actor, event, details=None):
    """Append one hash-chained entry (each entry stores SHA-256 of the previous)."""
    import json
    with _audit_lock, engine.begin() as conn:
        last = conn.execute(select(audit).order_by(audit.c.idx.desc()).limit(1)).first()
        idx = (last.idx + 1) if last else 0
        prev = last.hash if last else GENESIS
        entry = {"index": idx, "time": int(time.time() * 1000), "actor": actor,
                 "event": event, "details": details or {}, "prev_hash": prev}
        entry["hash"] = audit_entry_hash(entry)
        conn.execute(audit.insert().values(
            idx=idx, time=entry["time"], actor=actor, event=event,
            details=json.dumps(entry["details"], sort_keys=True), prev_hash=prev,
            hash=entry["hash"]))
        return entry


def audit_entries(conn, tender_id=None, limit=None):
    import json
    rows = conn.execute(select(audit).order_by(audit.c.idx)).fetchall()
    out = [{"index": r.idx, "time": r.time, "actor": r.actor, "event": r.event,
            "details": json.loads(r.details), "prev_hash": r.prev_hash, "hash": r.hash}
           for r in rows]
    return out
