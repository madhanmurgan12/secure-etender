"""
CLOUD  -  Secure and Privacy-Preserving E-Tender System
=======================================================
Role in the block diagram: "Cloud" (verify digital signatures, store encrypted
bids, cipher computation, cloud digital sign) + the public-key registry of the
Key Management Center.

The cloud NEVER holds the Paillier private key and never sees a bid amount.
"""
import hashlib
import json
import math
import os
import secrets
import sys
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from fastapi import Body, FastAPI, HTTPException                      # noqa: E402
from fastapi.responses import FileResponse, JSONResponse               # noqa: E402
from fastapi.staticfiles import StaticFiles                            # noqa: E402
from sqlalchemy import select, update, func                            # noqa: E402
from sqlalchemy.exc import IntegrityError                              # noqa: E402

from etender_core.crypto import (MerkleSigner, PaillierPublicKey,      # noqa: E402
                                 bid_hash, close_code_hash, lamport_verify,
                                 merkle_verify, message_digest, modinv,
                                 blinded_compare, sha256, sha256_hex,
                                 verify_audit_chain)
from server import db                                                  # noqa: E402

CLOUD_HEIGHT = 12            # 4096 one-time keys for receipts and result packages
AUTHORITY_HEIGHT = 10        # authority signer size (1024 signed requests)
MAX_BIDDERS = 100
TENDER_ID_CHARS = set("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_")

app = FastAPI(title="Secure E-Tender Cloud")
engine = db.make_engine()
_sign_lock = threading.Lock()
_cloud = {"signer": None}


# ---------------------------------------------------------------------------
#  Cloud signing identity (SHA-256 Merkle signature)
# ---------------------------------------------------------------------------
def cloud_signer() -> MerkleSigner:
    if _cloud["signer"] is not None:
        return _cloud["signer"]
    with _sign_lock:
        if _cloud["signer"] is not None:
            return _cloud["signer"]
        with engine.begin() as conn:
            secret = os.environ.get("CLOUD_SECRET") or db.kv_get(conn, "cloud_secret")
            if not secret:
                secret = secrets.token_hex(32)
                db.kv_set(conn, "cloud_secret", secret)
            master = sha256(("CLOUD|" + secret).encode())
            tag = sha256_hex(master)[:16]
            cached = db.kv_get(conn, f"cloud_leaves_{tag}")
        if cached:
            signer = MerkleSigner.from_cache(master, CLOUD_HEIGHT, cached)
        else:
            signer = MerkleSigner(master, CLOUD_HEIGHT)
            with engine.begin() as conn:
                db.kv_set(conn, f"cloud_leaves_{tag}", signer.leaves_hex())
        _cloud["signer"] = signer
        _cloud["tag"] = tag
        return signer


def cloud_sign(message) -> dict:
    signer = cloud_signer()
    with _sign_lock, engine.begin() as conn:
        key = f"cloud_next_{_cloud['tag']}"
        index = int(db.kv_get(conn, key, "0"))
        db.kv_set(conn, key, index + 1)
    return signer.sign(message, index)


# ---------------------------------------------------------------------------
#  Authority identity and signed requests
# ---------------------------------------------------------------------------
def authority_root(conn):
    return os.environ.get("AUTHORITY_ROOT") or db.kv_get(conn, "authority_root")


def verify_authority(message, sig):
    """Verify an authority-signed request; each one-time key may be used only once."""
    with engine.begin() as conn:
        root = authority_root(conn)
        if not root:
            raise HTTPException(403, "no authority registered")
        if not isinstance(sig, dict) or not merkle_verify(root, message, sig, AUTHORITY_HEIGHT):
            raise HTTPException(403, "authority signature INVALID")
        used_key = f"authority_used_{int(sig['i'])}"
        if db.kv_get(conn, used_key):
            raise HTTPException(403, "authority signature replayed (one-time key already used)")
        db.kv_set(conn, used_key, "1")


def now():
    return time.time()


def get_tender(conn, tender_id):
    t = conn.execute(select(db.tenders).where(db.tenders.c.id == tender_id)).first()
    if not t:
        raise HTTPException(404, "unknown tender")
    if t.status == "OPEN" and now() > t.deadline:
        conn.execute(update(db.tenders).where(db.tenders.c.id == tender_id).values(status="CLOSED"))
        t = conn.execute(select(db.tenders).where(db.tenders.c.id == tender_id)).first()
    return t


def bid_count(conn, tender_id):
    return conn.execute(select(func.count()).select_from(db.bids)
                        .where(db.bids.c.tender_id == tender_id)).scalar()


def tender_public(conn, t, full=False):
    out = {"id": t.id, "title": t.title, "description": t.description,
           "deadline": t.deadline, "status": t.status, "created_at": t.created_at,
           "key_bits": int(t.paillier_n, 16).bit_length(),
           "registered": conn.execute(select(func.count()).select_from(db.bidders)
                                      .where(db.bidders.c.tender_id == t.id)).scalar(),
           "bids": bid_count(conn, t.id),
           "result": json.loads(t.result_json) if t.result_json else None}
    if full:
        bidded = {r[0] for r in conn.execute(select(db.bids.c.bidder_id)
                                             .where(db.bids.c.tender_id == t.id))}
        rows = conn.execute(select(db.bidders).where(db.bidders.c.tender_id == t.id)
                            .order_by(db.bidders.c.label)).fetchall()
        out["paillier_n"] = t.paillier_n
        out["tender"] = json.loads(t.tender_json)
        out["authority_sig"] = json.loads(t.authority_sig)
        out["bidders"] = [{"bidder_id": r.bidder_id, "label": r.label, "name": r.name,
                           "company": r.company, "has_bid": r.bidder_id in bidded,
                           "locked": bool(r.locked)} for r in rows]
        out["package_status"] = t.package_status or "NONE"
        out["package_progress"] = t.package_progress or 0
    return out


# ---------------------------------------------------------------------------
#  Public information
# ---------------------------------------------------------------------------
@app.get("/api/info")
def info():
    signer = cloud_signer()
    with engine.begin() as conn:
        return {"system": "Secure and Privacy-Preserving E-Tender System",
                "cloud_root": signer.root_hex, "cloud_height": CLOUD_HEIGHT,
                "authority_root": authority_root(conn), "authority_height": AUTHORITY_HEIGHT,
                "server_time": now(),
                "algorithms": ["Paillier homomorphic encryption",
                               "SHA-256 hash-based digital signatures (Lamport + Merkle)",
                               "Randomly blinded pairwise comparison (L1)",
                               "SHA-256 hash-chained audit log"]}


@app.post("/api/authority/register")
def register_authority(body: dict = Body(...)):
    root = str(body.get("root", ""))
    if len(root) != 64:
        raise HTTPException(400, "bad root")
    with engine.begin() as conn:
        existing = authority_root(conn)
        if existing and existing != root:
            raise HTTPException(403, "an authority is already registered with this cloud")
        if not existing:
            db.kv_set(conn, "authority_root", root)
    if not existing:
        db.audit_record(engine, "KMC", "Authority public key registered", {"root": root[:16]})
    return {"ok": True, "root": root}


@app.get("/api/tenders")
def list_tenders():
    with engine.begin() as conn:
        rows = conn.execute(select(db.tenders).order_by(db.tenders.c.created_at.desc())).fetchall()
        return [tender_public(conn, get_tender(conn, r.id)) for r in rows]


@app.get("/api/tenders/{tender_id}")
def tender_detail(tender_id: str):
    with engine.begin() as conn:
        t = get_tender(conn, tender_id)
        out = tender_public(conn, t, full=True)
        out["server_time"] = now()
        return out


@app.get("/api/tenders/{tender_id}/bids")
def tender_bids(tender_id: str):
    with engine.begin() as conn:
        get_tender(conn, tender_id)
        rows = conn.execute(select(db.bids.c.bidder_id, db.bids.c.bid_hash, db.bids.c.received_at)
                            .where(db.bids.c.tender_id == tender_id)
                            .order_by(db.bids.c.received_at)).fetchall()
        labels = dict(conn.execute(select(db.bidders.c.bidder_id, db.bidders.c.label)
                                   .where(db.bidders.c.tender_id == tender_id)).fetchall())
        return [{"label": labels.get(r.bidder_id), "bidder_id": r.bidder_id,
                 "bid_hash": r.bid_hash, "received_at": r.received_at} for r in rows]


@app.get("/api/receipt/{bid_hash_hex}")
def get_receipt(bid_hash_hex: str):
    with engine.begin() as conn:
        r = conn.execute(select(db.bids.c.receipt_json)
                         .where(db.bids.c.bid_hash == bid_hash_hex.lower().strip())).first()
        if not r:
            raise HTTPException(404, "no bid with this hash")
        return json.loads(r[0])


@app.get("/api/audit")
def get_audit():
    with engine.begin() as conn:
        entries = db.audit_entries(conn)
    ok, bad = verify_audit_chain(entries)
    return {"chain_ok": ok, "broken_at": bad, "entries": entries}


# ---------------------------------------------------------------------------
#  Authority: publish tender (signed)
# ---------------------------------------------------------------------------
@app.post("/api/tenders")
def publish_tender(body: dict = Body(...)):
    tender, sig = body.get("tender"), body.get("sig")
    private, private_sig = body.get("private"), body.get("private_sig")
    if not isinstance(tender, dict) or not isinstance(private, dict):
        raise HTTPException(400, "missing tender")
    verify_authority({"action": "publish", "tender": tender}, sig)
    tid = str(tender.get("tender_id", ""))
    if private.get("action") != "codes" or private.get("tender_id") != tid:
        raise HTTPException(400, "bad private registration")
    verify_authority(private, private_sig)
    if not tid or len(tid) > 40 or set(tid) - TENDER_ID_CHARS:
        raise HTTPException(400, "bad tender id")
    blist = tender.get("bidders") or []
    if not (2 <= len(blist) <= MAX_BIDDERS):
        raise HTTPException(400, f"tender needs 2 to {MAX_BIDDERS} bidders")
    codes = private.get("code_hashes") or {}
    if set(codes) != {b["bidder_id"] for b in blist}:
        raise HTTPException(400, "secret-code hashes do not match the bidder list")
    n = int(tender["paillier_n"], 16)
    if n.bit_length() < 1024:
        raise HTTPException(400, "Paillier key too small")
    with engine.begin() as conn:
        if conn.execute(select(db.tenders.c.id).where(db.tenders.c.id == tid)).first():
            raise HTTPException(409, "tender id already exists")
        conn.execute(db.tenders.insert().values(
            id=tid, title=tender["title"], description=tender.get("description", ""),
            paillier_n=tender["paillier_n"], deadline=float(tender["deadline"]),
            status="OPEN", close_code_hash=private["close_code_hash"], created_at=now(),
            tender_json=json.dumps(tender), authority_sig=json.dumps(sig),
            package_status="NONE", package_progress=0))
        for b in blist:
            conn.execute(db.bidders.insert().values(
                tender_id=tid, bidder_id=b["bidder_id"], name=b["name"], company=b["company"],
                label=b["label"], code_hash=codes[b["bidder_id"]], failed=0, locked=False))
    db.audit_record(engine, "CLOUD", "Tender published (authority signature valid)",
                    {"tender_id": tid, "bidders": len(blist), "key_bits": n.bit_length(),
                     "deadline": tender["deadline"]})
    return {"ok": True}


# ---------------------------------------------------------------------------
#  Bidder: secret-code check with lock-out after three failures
# ---------------------------------------------------------------------------
def check_code(conn, tender_id, bidder_id, ch):
    b = conn.execute(select(db.bidders).where(db.bidders.c.tender_id == tender_id,
                                              db.bidders.c.bidder_id == bidder_id)).first()
    if not b:
        return False, "bidder not registered for this tender", None
    if b.locked:
        return False, "bidder LOCKED after 3 wrong secret codes", 0
    if secrets.compare_digest(str(ch), b.code_hash):
        if b.failed:
            conn.execute(update(db.bidders).where(db.bidders.c.tender_id == tender_id,
                                                  db.bidders.c.bidder_id == bidder_id).values(failed=0))
        return True, "ok", 3
    failed = b.failed + 1
    locked = failed >= 3
    conn.execute(update(db.bidders).where(db.bidders.c.tender_id == tender_id,
                                          db.bidders.c.bidder_id == bidder_id)
                 .values(failed=failed, locked=locked))
    return False, ("bidder LOCKED after 3 wrong secret codes" if locked else "wrong secret code"), 3 - failed


@app.post("/api/tenders/{tender_id}/auth")
def auth(tender_id: str, body: dict = Body(...)):
    with engine.begin() as conn:
        t = get_tender(conn, tender_id)
        if t.status != "OPEN":
            return {"ok": False, "reason": "tender is closed", "attempts_left": None}
        bid_id = str(body.get("bidder_id", ""))
        ok, reason, left = check_code(conn, tender_id, bid_id, body.get("code_hash", ""))
        already = conn.execute(select(db.bids.c.id).where(db.bids.c.tender_id == tender_id,
                                                          db.bids.c.bidder_id == bid_id)).first()
    if not ok and left is not None:
        db.audit_record(engine, "CLOUD", "Secret-code failure" if left else "Bidder LOCKED",
                        {"tender_id": tender_id, "bidder": bid_id[:16], "attempts_left": left})
    return {"ok": ok, "reason": reason, "attempts_left": left, "already_bid": bool(already)}


# ---------------------------------------------------------------------------
#  Bidder: submit encrypted + signed bid   ("verification of digital sign")
# ---------------------------------------------------------------------------
@app.post("/api/tenders/{tender_id}/bids")
def submit_bid(tender_id: str, body: dict = Body(...)):
    bid_id = str(body.get("bidder_id", ""))

    def reject(reason, status=400):
        db.audit_record(engine, "CLOUD", "Bid REJECTED",
                        {"tender_id": tender_id, "bidder": bid_id[:16], "reason": reason})
        raise HTTPException(status, reason)

    with engine.begin() as conn:
        t = get_tender(conn, tender_id)
        is_open = t.status == "OPEN" and now() <= t.deadline
        if is_open:
            ok, reason, _ = check_code(conn, tender_id, bid_id, body.get("code_hash", ""))
    if not is_open:
        reject("tender closed / deadline passed")
    if not ok:
        reject(reason, 403)

    pk = PaillierPublicKey(int(t.paillier_n, 16))
    try:
        cipher_hex = str(body["cipher"]).lower()
        c = int(cipher_hex, 16)
        commitment = str(body["pk_commitment"]).lower()
        sig = body["signature"]
    except (KeyError, ValueError, TypeError):
        reject("malformed bid")
    if not (0 < c < pk.nsquare) or math.gcd(c, pk.n) != 1:
        reject("invalid ciphertext")
    cipher_hex = format(c, "x")
    h = bid_hash(tender_id, bid_id, cipher_hex)
    if body.get("bid_hash") and body["bid_hash"] != h:
        reject("bid hash mismatch")
    if not lamport_verify(commitment, bytes.fromhex(h), sig):
        reject("SHA-256 signature on C is INVALID")

    received = now()
    receipt = {"tender_id": tender_id, "bidder_id": bid_id, "bid_hash": h,
               "pk_commitment": commitment, "received_at_ms": int(received * 1000)}
    receipt_sig = cloud_sign(receipt)
    signed_receipt = {"receipt": receipt, "cloud_signature": receipt_sig,
                      "cloud_root": cloud_signer().root_hex, "cloud_height": CLOUD_HEIGHT}
    try:
        with engine.begin() as conn:
            conn.execute(db.bids.insert().values(
                tender_id=tender_id, bidder_id=bid_id, cipher=cipher_hex,
                cipher_hash=sha256_hex(cipher_hex), bid_hash=h, pk_commitment=commitment,
                signature=json.dumps(sig), received_at=received,
                receipt_json=json.dumps(signed_receipt)))
    except IntegrityError:
        with engine.begin() as conn:
            dup = conn.execute(select(db.bids.c.id).where(db.bids.c.tender_id == tender_id,
                                                          db.bids.c.bidder_id == bid_id)).first()
        reject("duplicate submission (replay)" if dup else "ciphertext copied from another bid", 409)
    db.audit_record(engine, "CLOUD", "Bid ACCEPTED (SHA-256 signature valid)",
                    {"tender_id": tender_id, "bidder": bid_id[:16], "bid_hash": h[:16]})
    return signed_receipt


# ---------------------------------------------------------------------------
#  Authority: close tender (signed request + close code)
# ---------------------------------------------------------------------------
@app.post("/api/tenders/{tender_id}/close")
def close_tender(tender_id: str, body: dict = Body(...)):
    req, sig = body.get("request"), body.get("sig")
    if not isinstance(req, dict) or req.get("action") != "close" or req.get("tender_id") != tender_id:
        raise HTTPException(400, "bad close request")
    verify_authority(req, sig)
    with engine.begin() as conn:
        t = get_tender(conn, tender_id)
        if not secrets.compare_digest(close_code_hash(tender_id, str(body.get("close_code", ""))),
                                      t.close_code_hash):
            raise HTTPException(403, "wrong authority close code")
        if t.status == "OPEN":
            conn.execute(update(db.tenders).where(db.tenders.c.id == tender_id)
                         .values(status="CLOSED", deadline=min(t.deadline, now())))
        n = bid_count(conn, tender_id)
    db.audit_record(engine, "CLOUD", "Tender closed by authority", {"tender_id": tender_id, "bids": n})
    return {"ok": True, "bids": n}


# ---------------------------------------------------------------------------
#  Cloud: cipher computation (encrypted sum + blinded pairwise comparisons)
# ---------------------------------------------------------------------------
def _compute_package(tender_id):
    try:
        with engine.begin() as conn:
            t = conn.execute(select(db.tenders).where(db.tenders.c.id == tender_id)).first()
            rows = conn.execute(select(db.bids.c.bidder_id, db.bids.c.cipher)
                                .where(db.bids.c.tender_id == tender_id)).fetchall()
        pk = PaillierPublicKey(int(t.paillier_n, 16))
        bidders_sorted = sorted(r.bidder_id for r in rows)
        C = {r.bidder_id: int(r.cipher, 16) for r in rows}
        inv = {b: modinv(C[b], pk.nsquare) for b in bidders_sorted}
        encrypted_sum = pk.sum_encrypted(C[b] for b in bidders_sorted)
        total = len(bidders_sorted) * (len(bidders_sorted) - 1) // 2
        comps, done, last = [], 0, time.time()
        for i in range(len(bidders_sorted)):
            for j in range(i + 1, len(bidders_sorted)):
                a, b = bidders_sorted[i], bidders_sorted[j]
                comps.append([i, j, format(blinded_compare(pk, C[a], inv[b]), "x")])
                done += 1
                if time.time() - last > 1.0:
                    last = time.time()
                    with engine.begin() as conn:
                        conn.execute(update(db.tenders).where(db.tenders.c.id == tender_id)
                                     .values(package_progress=done / max(total, 1)))
        package = {"tender_id": tender_id, "bidders": bidders_sorted,
                   "encrypted_sum": format(encrypted_sum, "x"),
                   "comparisons": comps, "computed_at_ms": int(now() * 1000)}
        signed = {"package": package, "cloud_signature": cloud_sign(package)}
        with engine.begin() as conn:
            conn.execute(update(db.tenders).where(db.tenders.c.id == tender_id).values(
                package_json=json.dumps(signed), package_status="READY", package_progress=1.0,
                status="EVALUATED"))
        db.audit_record(engine, "CLOUD", "Encrypted result computed and signed",
                        {"tender_id": tender_id, "bidders": len(bidders_sorted),
                         "comparisons": total, "package_hash": message_digest(package).hex()[:16]})
    except Exception as e:                                       # pragma: no cover
        with engine.begin() as conn:
            conn.execute(update(db.tenders).where(db.tenders.c.id == tender_id)
                         .values(package_status="NONE", package_progress=0))
        db.audit_record(engine, "CLOUD", "Result computation failed", {"error": str(e)[:200]})


@app.post("/api/tenders/{tender_id}/compute")
def compute(tender_id: str, body: dict = Body(...)):
    req, sig = body.get("request"), body.get("sig")
    if not isinstance(req, dict) or req.get("action") != "compute" or req.get("tender_id") != tender_id:
        raise HTTPException(400, "bad compute request")
    with engine.begin() as conn:
        t = get_tender(conn, tender_id)
        if t.status == "OPEN":
            raise HTTPException(409, "results can only be computed after the tender is closed")
        n = bid_count(conn, tender_id)
        if n < 2:
            raise HTTPException(409, "at least 2 bids are needed for evaluation")
        if t.package_status in ("COMPUTING", "READY"):
            return {"status": t.package_status}
    verify_authority(req, sig)
    with engine.begin() as conn:
        conn.execute(update(db.tenders).where(db.tenders.c.id == tender_id)
                     .values(package_status="COMPUTING", package_progress=0))
    threading.Thread(target=_compute_package, args=(tender_id,), daemon=True).start()
    return {"status": "COMPUTING"}


@app.get("/api/tenders/{tender_id}/package")
def get_package(tender_id: str):
    with engine.begin() as conn:
        t = get_tender(conn, tender_id)
        if t.status == "OPEN":
            raise HTTPException(409, "results can only be computed after the tender is closed")
        if t.package_status != "READY":
            return JSONResponse({"status": t.package_status or "NONE",
                                 "progress": t.package_progress or 0}, status_code=202)
        return JSONResponse(json.loads(t.package_json))


# ---------------------------------------------------------------------------
#  Authority: release ONLY the winning bid  (losing bids never leave the cloud)
# ---------------------------------------------------------------------------
@app.post("/api/tenders/{tender_id}/release")
def release_winner(tender_id: str, body: dict = Body(...)):
    req, sig = body.get("request"), body.get("sig")
    if not isinstance(req, dict) or req.get("action") != "release" or req.get("tender_id") != tender_id:
        raise HTTPException(400, "bad release request")
    verify_authority(req, sig)
    winner = str(req.get("winner", ""))
    with engine.begin() as conn:
        t = get_tender(conn, tender_id)
        if t.package_status != "READY":
            raise HTTPException(409, "result package not computed yet")
        if t.released_bidder:
            raise HTTPException(403, "winner already released for this tender")
        b = conn.execute(select(db.bids).where(db.bids.c.tender_id == tender_id,
                                               db.bids.c.bidder_id == winner)).first()
        if not b:
            raise HTTPException(404, "no bid from this bidder")
        conn.execute(update(db.tenders).where(db.tenders.c.id == tender_id)
                     .values(released_bidder=winner))
    payload = {"tender_id": tender_id, "winner": winner, "cipher": b.cipher,
               "bid_hash": b.bid_hash, "pk_commitment": b.pk_commitment,
               "bidder_signature": json.loads(b.signature)}
    db.audit_record(engine, "CLOUD", "Winning bid ciphertext released (only this one)",
                    {"tender_id": tender_id, "winner": winner[:16]})
    return {"payload": payload, "cloud_signature": cloud_sign(payload)}


# ---------------------------------------------------------------------------
#  Authority: publish the final result (signed)
# ---------------------------------------------------------------------------
@app.post("/api/tenders/{tender_id}/result")
def publish_result(tender_id: str, body: dict = Body(...)):
    result, sig = body.get("result"), body.get("sig")
    if not isinstance(result, dict) or result.get("tender_id") != tender_id:
        raise HTTPException(400, "bad result")
    verify_authority({"action": "result", "result": result}, sig)
    with engine.begin() as conn:
        t = get_tender(conn, tender_id)
        if t.released_bidder != result.get("winner"):
            raise HTTPException(409, "result winner does not match the released bid")
        conn.execute(update(db.tenders).where(db.tenders.c.id == tender_id).values(
            status="AWARDED", result_json=json.dumps({"result": result, "authority_sig": sig})))
    db.audit_record(engine, "AUTHORITY", "Tender result published",
                    {"tender_id": tender_id, "winner": result["winner"][:16],
                     "amount": result["winning_amount"]})
    return {"ok": True}


# ---------------------------------------------------------------------------
#  Web pages
# ---------------------------------------------------------------------------
STATIC = Path(__file__).resolve().parent / "static"


@app.get("/healthz")
def healthz():
    return {"ok": True}


app.mount("/", StaticFiles(directory=STATIC, html=True), name="static")


@app.on_event("startup")
def _warm():
    threading.Thread(target=cloud_signer, daemon=True).start()
