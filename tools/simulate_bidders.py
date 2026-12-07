"""
Bidder simulator - submits bids for many registered bidders at once, using the
same User-Site algorithm as the web page (for load testing with up to 100 bidders
when fewer laptops are available).

  python tools/simulate_bidders.py T-ID [how_many] [--url https://...]

It reads the secret-code slips from authority/authority_data/tender_T-ID.json,
so it must run on the authority laptop (test / demonstration use only).
"""
import json
import random
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import requests                                                     # noqa: E402

from etender_core.clients import Api, APIError, prepare_bid, verify_receipt  # noqa: E402


def main():
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    url = next((a.split("=", 1)[1] for a in sys.argv[1:] if a.startswith("--url=")), None)
    if not args:
        sys.exit(__doc__)
    tid = args[0]
    rec = json.loads((ROOT / "authority" / "authority_data" / f"tender_{tid}.json").read_text())
    if url is None:
        url = (ROOT / "authority" / "authority_data" / "cloud_url.txt").read_text().strip()
    api = Api(requests.Session(), url)
    _, info = api.get("/api/info", timeout=90)
    _, detail = api.get(f"/api/tenders/{tid}")
    done = {b["bidder_id"] for b in detail["bidders"] if b["has_bid"]}
    slips = [s for s in rec["slips"] if s["bidder_id"] not in done]
    if len(args) > 1:
        slips = slips[:int(args[1])]
    print(f"Submitting {len(slips)} bids to {url} for tender {tid} ...")
    amounts = {}

    def one(s):
        amount = random.randint(20, 30) * 100_000 + random.randint(0, 99) * 1000
        sub = prepare_bid(detail, s["name"], s["company"], s["secret_code"], amount)
        _, receipt = api.post(f"/api/tenders/{tid}/bids", sub, timeout=120)
        assert verify_receipt(info, receipt)
        amounts[s["label"]] = amount
        return s["label"], amount

    t0 = time.time()
    with ThreadPoolExecutor(8) as pool:
        for fut in [pool.submit(one, s) for s in slips]:
            try:
                label, amount = fut.result()
                print(f"  {label:<12} Rs. {amount:>12,}   accepted, receipt verified")
            except APIError as e:
                print(f"  rejected: {e.detail}")
    print(f"Done in {time.time() - t0:.1f} s.")
    if amounts:
        low = min(amounts, key=amounts.get)
        print(f"(Simulator knows its own amounts: expected L1 among these = {low}, Rs. {amounts[low]:,})")
    (ROOT / "authority" / "authority_data" / f"simulated_amounts_{tid}.json").write_text(json.dumps(amounts, indent=2))


if __name__ == "__main__":
    main()
