"""
Security and correctness test-suite (Phase I suite of 18 tests, moved to the
cloud version and extended). Run:   python -m pytest -q tests
"""
import copy
import json
import os
import random
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
_tmp = tempfile.mkdtemp()
os.environ.setdefault("DATABASE_URL", f"sqlite:///{_tmp}/test.db")
os.environ.pop("AUTHORITY_ROOT", None)

import pytest                                                    # noqa: E402
from fastapi.testclient import TestClient                        # noqa: E402

import server.app as cloud_app                                   # noqa: E402
from etender_core.clients import Api, APIError, Authority, prepare_bid, verify_receipt  # noqa: E402
from etender_core.crypto import (PaillierPublicKey, bidder_id_for, code_hash,  # noqa: E402
                                 lamport_commitment, lamport_sign, bid_hash,
                                 verify_audit_chain, audit_entry_hash)

BITS = 1024
client = TestClient(cloud_app.app)
api = Api(client)
AUTH = Authority(api, data_dir=f"{_tmp}/authority", log=lambda *a: None)
AUTH.register()


def names(n):
    return [(f"Bidder {k}", f"Company {k} Pvt Ltd") for k in range(1, n + 1)]


def new_tender(tid, n=5, minutes=30):
    rec = AUTH.create_tender(tid, f"Test tender {tid}", "test", names(n), minutes=minutes, key_bits=BITS)
    _, detail = api.get(f"/api/tenders/{tid}")
    return rec, detail


def submit(detail, slip, amount):
    sub = prepare_bid(detail, slip["name"], slip["company"], slip["secret_code"], amount)
    _, receipt = api.post(f"/api/tenders/{detail['id']}/bids", sub)
    return sub, receipt


def rejected(tid, sub):
    with pytest.raises(APIError) as e:
        api.post(f"/api/tenders/{tid}/bids", sub)
    return e.value


# ------------------------------------------------------------------ fixtures
REC, DETAIL = new_tender("T-SEC", n=5)
S = REC["slips"]
PK = PaillierPublicKey(int(DETAIL["paillier_n"], 16))
GOOD = prepare_bid(DETAIL, S[0]["name"], S[0]["company"], S[0]["secret_code"], 2_500_000)


def test_01_tampered_ciphertext_rejected():
    evil = copy.deepcopy(GOOD)
    evil["cipher"] = format((int(evil["cipher"], 16) * 7) % PK.nsquare, "x")
    evil.pop("bid_hash")
    assert "INVALID" in str(rejected("T-SEC", evil).detail)


def test_02_homomorphic_modification_rejected():
    evil = copy.deepcopy(GOOD)
    evil["cipher"] = format(PK.add_constant(int(evil["cipher"], 16), -100000), "x")
    evil.pop("bid_hash")
    assert "INVALID" in str(rejected("T-SEC", evil).detail)


def test_03_impersonation_with_attacker_key_rejected():
    # attacker signs Bidder-1's bid with his own SHA-256 key but has no secret code
    evil = copy.deepcopy(GOOD)
    seed = os.urandom(32)
    evil["pk_commitment"] = lamport_commitment(seed).hex()
    evil["signature"] = lamport_sign(seed, bytes.fromhex(evil["bid_hash"]))
    evil["code_hash"] = code_hash("T-SEC", evil["bidder_id"], "GUESS-GUES-GUES")
    assert rejected("T-SEC", evil).status == 403
    # attacker keeps the real code hash but forges the signature with a different key
    evil2 = copy.deepcopy(GOOD)
    evil2["signature"] = lamport_sign(seed, bytes.fromhex(evil2["bid_hash"]))
    assert "INVALID" in str(rejected("T-SEC", evil2).detail)
    _reset_failures(GOOD["bidder_id"])


def _reset_failures(bidder_id):
    from sqlalchemy import update
    from server import db
    with cloud_app.engine.begin() as conn:
        conn.execute(update(db.bidders).where(db.bidders.c.bidder_id == bidder_id)
                     .values(failed=0, locked=False))


def test_04_unregistered_bidder_rejected():
    sub = prepare_bid(DETAIL, "Outsider", "Unknown Co", "AAAA-BBBB-CCCC", 2_000_000)
    assert "not registered" in str(rejected("T-SEC", sub).detail)


def test_05_ciphertext_copied_from_another_bidder_rejected():
    other = prepare_bid(DETAIL, S[1]["name"], S[1]["company"], S[1]["secret_code"], 2_400_000)
    stolen = copy.deepcopy(GOOD)
    stolen["cipher"] = other["cipher"]
    stolen.pop("bid_hash")
    assert "INVALID" in str(rejected("T-SEC", stolen).detail)


def test_06_07_08_genuine_receipt_replay():
    _, receipt = api.post("/api/tenders/T-SEC/bids", GOOD)
    assert receipt["receipt"]["bid_hash"] == GOOD["bid_hash"]          # 6 accepted
    assert verify_receipt(AUTH.cloud(), receipt)                      # 7 receipt valid
    assert rejected("T-SEC", GOOD).status == 409                      # 8 replay rejected
    # copied ciphertext re-signed by another *registered* bidder is still rejected
    s = S[1]
    bid_id = bidder_id_for(s["name"], s["company"], "T-SEC")
    seed = os.urandom(32)
    h = bid_hash("T-SEC", bid_id, GOOD["cipher"])
    copy_attack = {"bidder_id": bid_id, "code_hash": code_hash("T-SEC", bid_id, s["secret_code"]),
                   "cipher": GOOD["cipher"], "bid_hash": h,
                   "pk_commitment": lamport_commitment(seed).hex(),
                   "signature": lamport_sign(seed, bytes.fromhex(h))}
    assert "copied" in str(rejected("T-SEC", copy_attack).detail)


def test_09_no_computation_before_deadline():
    with pytest.raises(APIError) as e:
        api.get("/api/tenders/T-SEC/package")
    assert e.value.status == 409


def test_10_forged_close_rejected():
    attacker = Authority(api, data_dir=f"{_tmp}/attacker", log=lambda *a: None)
    req = {"action": "close", "tender_id": "T-SEC", "ts": time.time()}
    with pytest.raises(APIError) as e:
        api.post("/api/tenders/T-SEC/close", {"request": req, "sig": attacker.sign(req),
                                              "close_code": REC["close_code"]})
    assert e.value.status == 403
    with pytest.raises(APIError):                                   # wrong close code
        AUTH.close("T-SEC", "000000")


def test_lockout_after_three_wrong_codes():
    s = S[4]
    bid_id = bidder_id_for(s["name"], s["company"], "T-SEC")
    for left in (2, 1, 0):
        _, r = api.post("/api/tenders/T-SEC/auth",
                        {"bidder_id": bid_id, "code_hash": code_hash("T-SEC", bid_id, "WRONG")})
        assert not r["ok"] and r["attempts_left"] == left
    _, r = api.post("/api/tenders/T-SEC/auth",
                    {"bidder_id": bid_id, "code_hash": code_hash("T-SEC", bid_id, s["secret_code"])})
    assert not r["ok"] and "LOCKED" in r["reason"]


def test_11_to_17_evaluation_and_tamper_checks():
    amounts = {S[1]["bidder_id"]: 2_400_000, S[2]["bidder_id"]: 2_650_000,
               S[3]["bidder_id"]: 2_549_000}
    for s in S[1:4]:
        submit(DETAIL, s, amounts[s["bidder_id"]])
    AUTH.close("T-SEC", REC["close_code"])
    # 11. bid after close rejected
    late = prepare_bid(DETAIL, S[4]["name"], S[4]["company"], S[4]["secret_code"], 1)
    assert "closed" in str(rejected("T-SEC", late).detail)

    # 12. tampered cloud result package is rejected by the authority
    signed = AUTH.fetch_package("T-SEC", poll=0.05)
    bad = copy.deepcopy(signed)
    bad["package"]["comparisons"][0][2] = bad["package"]["comparisons"][1][2]
    from etender_core.crypto import merkle_verify
    info = AUTH.cloud()
    assert merkle_verify(info["cloud_root"], signed["package"], signed["cloud_signature"], info["cloud_height"])
    assert not merkle_verify(info["cloud_root"], bad["package"], bad["cloud_signature"], info["cloud_height"])

    # 13. forged winner-release request rejected
    attacker = Authority(api, data_dir=f"{_tmp}/attacker2", log=lambda *a: None)
    req = {"action": "release", "tender_id": "T-SEC", "winner": S[1]["bidder_id"], "ts": time.time()}
    with pytest.raises(APIError) as e:
        api.post("/api/tenders/T-SEC/release", {"request": req, "sig": attacker.sign(req)})
    assert e.value.status == 403

    result = AUTH.evaluate("T-SEC")
    assert result["winner"] == S[1]["bidder_id"] and result["winning_amount"] == 2_400_000
    all_amounts = [2_500_000, 2_400_000, 2_650_000, 2_549_000]
    assert result["average"] == f"{sum(all_amounts) / 4:.2f}"
    # losing bids never released: second release refused
    req = {"action": "release", "tender_id": "T-SEC", "winner": S[2]["bidder_id"], "ts": time.time()}
    with pytest.raises(APIError) as e:
        api.post("/api/tenders/T-SEC/release", {"request": req, "sig": AUTH.sign(req)})
    assert e.value.status == 403

    # authority signature replay rejected
    with pytest.raises(APIError):
        api.post("/api/tenders/T-SEC/release", {"request": req, "sig": AUTH.signer.sign(req, 0)})


def test_14_same_amount_twice_gives_different_ciphertexts():
    assert PK.encrypt(2_500_000) != PK.encrypt(2_500_000)


def test_15_cloud_holds_no_private_key():
    rec = REC["paillier_private"]
    p_hex, q_hex = rec["p"][2:], rec["q"][2:]
    from server import db
    parts = []
    with cloud_app.engine.begin() as conn:
        for table in db.metadata.sorted_tables:
            parts.extend(str(row) for row in conn.execute(table.select()))
    db_text = "\n".join(parts).lower()
    assert p_hex not in db_text and q_hex not in db_text


def test_16_17_audit_chain():
    _, a = api.get("/api/audit")
    assert a["chain_ok"] and len(a["entries"]) > 5
    entries = copy.deepcopy(a["entries"])
    entries[3]["details"]["bidder"] = "edited-by-insider"
    ok, bad = verify_audit_chain(entries)
    assert not ok and bad == 3
    entries = copy.deepcopy(a["entries"])
    entries[3]["details"]["bidder"] = "edited"
    entries[3]["hash"] = audit_entry_hash(entries[3])           # insider re-hashes one entry
    assert not verify_audit_chain(entries)[0]                   # next link still breaks


def test_18_random_tenders_correct():
    for k in range(5):
        n = random.randint(2, 9)
        rec, detail = new_tender(f"T-RND{k}", n=n)
        amounts = {}
        for s in rec["slips"]:
            amt = random.randint(1_000_000, 9_000_000)
            while amt in amounts.values():
                amt += 1
            amounts[s["bidder_id"]] = amt
            submit(detail, s, amt)
        AUTH.close(f"T-RND{k}", rec["close_code"])
        result = AUTH.evaluate(f"T-RND{k}")
        expected = sorted(amounts, key=amounts.get)
        assert [r["bidder_id"] for r in result["ranking"]] == expected
        assert result["winning_amount"] == min(amounts.values())
        assert abs(float(result["average"]) - sum(amounts.values()) / n) < 0.01


def test_deadline_closes_tender(monkeypatch):
    rec, detail = new_tender("T-DL", n=2, minutes=1)
    monkeypatch.setattr(cloud_app, "now", lambda: time.time() + 3600)
    late = prepare_bid(detail, rec["slips"][0]["name"], rec["slips"][0]["company"],
                       rec["slips"][0]["secret_code"], 5)
    assert "closed" in str(rejected("T-DL", late).detail)


def test_public_api_never_shows_secret_code_hashes():
    import json as _json
    _, detail = api.get("/api/tenders/T-SEC")
    public_text = _json.dumps(detail)
    for s in S:
        assert code_hash("T-SEC", s["bidder_id"], s["secret_code"]) not in public_text
    assert "code_hash" not in public_text
