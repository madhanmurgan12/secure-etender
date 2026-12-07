"""
LIVE SELF-TEST  -  Secure E-Tender System
=========================================
Runs one complete tender against the real cloud with no typing needed:
publish -> 3 bids from this laptop -> 1 bid from a web browser -> close ->
encrypted evaluation -> only the winner decrypted -> signed result.

Spyder: open this file and press F5.   Terminal: python live_selftest.py
Uses the same authority keys (authority_data) as authority_app.py.
"""
import json
import random
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))

import requests                                                     # noqa: E402

from etender_core.clients import Api, Authority, prepare_bid, verify_receipt  # noqa: E402
from etender_core.crypto import verify_audit_chain                  # noqa: E402

DATA_DIR = HERE / "authority_data"
URL_FILE = DATA_DIR / "cloud_url.txt"
CLOUD_URL = URL_FILE.read_text().strip() if URL_FILE.exists() else "https://etender-cloud.onrender.com"
BROWSER_WAIT_MINUTES = 10

PEOPLE = [("Ravi Kumar", "ABC Infra Pvt Ltd"), ("Anitha Shetty", "Coastal Builders"),
          ("Mohammed Irfan", "Irfan Engineering Works"), ("Priya Nayak", "Nayak Lab Systems")]


def step(msg):
    print(f"\n>>> {msg}", flush=True)


def main():
    api = Api(requests.Session(), CLOUD_URL)
    step(f"Waking up the cloud at {CLOUD_URL} (free servers can take a minute)")
    for _ in range(20):
        try:
            _, info = api.get("/api/info", timeout=90)
            break
        except Exception as e:                                     # noqa: BLE001
            print("   waiting ...", e.__class__.__name__)
            time.sleep(5)
    else:
        sys.exit("Cloud not reachable - check the internet connection.")
    print("   cloud is up")

    auth = Authority(api, DATA_DIR)
    auth.register()
    print(f"   authority key registered/confirmed: {auth.root[:24]}...")

    tid = time.strftime("TEST-%m%d-%H%M")
    step(f"Publishing test tender {tid} (Paillier 2048-bit key made on THIS laptop)")
    rec = auth.create_tender(tid, "Live self-test: supply of oscilloscopes",
                             "Automatic end-to-end test of the deployed system",
                             PEOPLE, minutes=30, key_bits=2048)
    _, detail = api.get(f"/api/tenders/{tid}")

    amounts = {}
    step("Submitting 3 encrypted + SHA-256-signed bids from this laptop")
    for s, amt in zip(rec["slips"][:3], [2613000, 2568000, 2701500]):
        _, receipt = api.post(f"/api/tenders/{tid}/bids",
                              prepare_bid(detail, s["name"], s["company"], s["secret_code"], amt))
        ok = verify_receipt(info, receipt)
        amounts[s["label"]] = amt
        print(f"   {s['label']} accepted, cloud receipt signature {'VALID' if ok else 'INVALID'}")

    last = rec["slips"][3]
    (DATA_DIR / "browser_bid.json").write_text(json.dumps(
        {"url": f"{CLOUD_URL}/bid.html?t={tid}", "name": last["name"], "company": last["company"],
         "secret_code": last["secret_code"], "amount": 2549000}, indent=2))
    step(f"Waiting up to {BROWSER_WAIT_MINUTES} min for {last['label']} to bid from a web browser")
    print(f"   page: {CLOUD_URL}/bid.html?t={tid}")
    print(f"   name: {last['name']}   company: {last['company']}   (code in authority_data/browser_bid.json)")
    deadline = time.time() + BROWSER_WAIT_MINUTES * 60
    browser_ok = False
    while time.time() < deadline:
        _, d = api.get(f"/api/tenders/{tid}")
        if any(b["bidder_id"] == last["bidder_id"] and b["has_bid"] for b in d["bidders"]):
            browser_ok = True
            amounts[last["label"]] = 2549000
            print("   browser bid received")
            break
        time.sleep(5)
    if not browser_ok:
        print("   no browser bid - continuing with 3 bids")

    step("Closing the tender with the authority close code + signed request")
    auth.close(tid, rec["close_code"])

    step("Cloud computes encrypted sum and blinded comparisons; authority decrypts only signs")
    result = auth.evaluate(tid)
    expected = min(amounts, key=amounts.get)

    _, a = api.get("/api/audit")
    chain_ok, _ = verify_audit_chain(a["entries"])

    print("\n" + "=" * 66)
    print(f"  WINNER (L1): {result['winner_label']} {result['winner_name']}  Rs. {result['winning_amount']:,}")
    print(f"  Average    : Rs. {result['average']}")
    print("  Ranking    : " + ", ".join(f"L{r['rank']}={r['label']}" for r in result["ranking"]))
    checks = {
        "correct winner": result["winner_label"] == expected,
        "correct amount": result["winning_amount"] == amounts[expected],
        "browser bid included": browser_ok,
        "audit chain intact": chain_ok,
    }
    for k, v in checks.items():
        print(f"  {'PASS' if v else 'FAIL'}  {k}")
    print(f"  Live board : {CLOUD_URL}/board.html?t={tid}")
    print("=" * 66)
    (DATA_DIR / "live_selftest_result.json").write_text(json.dumps(
        {"tender": tid, "checks": checks, "winner": result["winner_label"],
         "amount": result["winning_amount"], "time": time.ctime()}, indent=2))
    print("\nALL PASSED" if all(checks.values()) else "\nSOME CHECKS FAILED - send a screenshot")


if __name__ == "__main__":
    main()
