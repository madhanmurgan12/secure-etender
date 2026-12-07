"""
AUTHORITY SITE + KEY MANAGEMENT CENTER  -  Secure E-Tender System
=================================================================
Run this on the tender authority's laptop (Spyder: open the file and press F5,
or in a terminal: python authority_app.py).

The Paillier PRIVATE key and the authority's SHA-256 signing key are created and
kept ONLY in the folder `authority_data` next to this file. Nothing secret is
ever sent to the cloud.
"""
import csv
import os
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))

import requests                                                     # noqa: E402

from etender_core.clients import Api, APIError, Authority           # noqa: E402

# ---------------------------------------------------------------------------
#  SETTINGS - put your cloud address here (shown on Render after deployment)
# ---------------------------------------------------------------------------
DATA_DIR = HERE / "authority_data"
URL_FILE = DATA_DIR / "cloud_url.txt"
CLOUD_URL = os.environ.get("ETENDER_CLOUD") or (URL_FILE.read_text().strip() if URL_FILE.exists() else "")


def inr(x):
    """Indian digit grouping: 2108000 -> 21,08,000"""
    neg, x = x < 0, abs(x)
    whole, frac = f"{x:.2f}".split(".")
    head, tail = whole[:-3], whole[-3:]
    groups = []
    while len(head) > 2:
        groups.insert(0, head[-2:])
        head = head[:-2]
    if head:
        groups.insert(0, head)
    out = ",".join(groups + [tail]) if groups else tail
    out = ("-" if neg else "") + out + ("" if frac == "00" else "." + frac)
    return out


def line(ch="=", n=70):
    print(ch * n)


def ask(prompt, default=None):
    s = input(f"{prompt}{f' [{default}]' if default is not None else ''}: ").strip()
    return s if s else (default if default is not None else "")


def progress_bar(stage, frac):
    label = "Cloud computing blinded comparisons" if stage == "cloud" else "Authority decrypting signs        "
    filled = int(frac * 30)
    print(f"\r  {label} [{'#' * filled}{'.' * (30 - filled)}] {frac * 100:5.1f}%", end="", flush=True)
    if frac >= 1.0:
        print()


def connect():
    global CLOUD_URL
    if not CLOUD_URL:
        CLOUD_URL = input("Paste the cloud address from Render (e.g. https://etender-cloud.onrender.com): ").strip().rstrip("/")
        DATA_DIR.mkdir(parents=True, exist_ok=True)
        URL_FILE.write_text(CLOUD_URL)
    session = requests.Session()
    api = Api(session, CLOUD_URL)
    print(f"Connecting to cloud {CLOUD_URL} (a sleeping free server takes up to a minute)...")
    for attempt in range(12):
        try:
            _, info = api.get("/api/info", timeout=90)
            break
        except Exception as e:                                   # noqa: BLE001
            print(f"  waiting for cloud ... ({e.__class__.__name__})")
            time.sleep(5)
    else:
        sys.exit("Cloud not reachable. Check CLOUD_URL and your internet connection.")
    auth = Authority(api, DATA_DIR)
    try:
        auth.register()
    except APIError as e:
        print("\nThe cloud already has a DIFFERENT authority key registered.")
        print("This happens if the authority_data folder was deleted or this is another laptop.")
        print("Fix: use the original authority_data folder, OR in Render -> Environment add")
        print(f"     AUTHORITY_ROOT = {auth.root}")
        print("and redeploy. (Old tenders created with the old key cannot be evaluated here.)")
        sys.exit(1)
    print(f"Connected. Cloud key root   : {info['cloud_root'][:32]}…")
    print(f"           Authority root   : {auth.root[:32]}…  (SHA-256 Merkle key, "
          f"{1024 - auth.next_index} one-time keys left)")
    return api, auth


def read_bidders():
    print("\nEnter bidders: either the path of a CSV file with columns name,company")
    print("or press Enter to type them one per line as  name, company  (empty line to finish).")
    path = ask("CSV file", "")
    out = []
    if path:
        with open(path, newline="", encoding="utf-8-sig") as f:
            for row in csv.reader(f):
                if len(row) >= 2 and row[0].strip() and row[0].strip().lower() != "name":
                    out.append((row[0].strip(), row[1].strip()))
    else:
        while True:
            s = input(f"  Bidder {len(out) + 1} (name, company): ").strip()
            if not s:
                break
            if "," not in s:
                print("    please type: name, company")
                continue
            name, company = s.split(",", 1)
            out.append((name.strip(), company.strip()))
    return out


def create_tender(auth):
    line()
    print("CREATE AND PUBLISH A TENDER")
    line()
    tid = ask("Tender ID (letters, digits, -)", time.strftime("T-%Y%m%d-%H%M"))
    title = ask("Title", "Supply of laboratory equipment")
    desc = ask("Description", "Single-value sealed bid, L1 award")
    minutes = int(ask("Bidding open for how many minutes", "30"))
    bits = int(ask("Paillier key size in bits", "2048"))
    bidders = read_bidders()
    if not (2 <= len(bidders) <= 100):
        print("A tender needs 2 to 100 bidders.")
        return
    rec = auth.create_tender(tid, title, desc, bidders, minutes=minutes, key_bits=bits)
    line("-")
    print(f"Tender {tid} PUBLISHED (signed with the authority's SHA-256 key).")
    print(f"Bidders open:  {CLOUD_URL}/bid.html?t={tid}")
    print(f"Live board:    {CLOUD_URL}/board.html?t={tid}")
    line("-")
    print(f"AUTHORITY CLOSE CODE (keep secret): {rec['close_code']}")
    print("Secret-code slips for the bidders (also saved to "
          f"{DATA_DIR / f'secret_codes_{tid}.txt'}):")
    for s in rec["slips"]:
        print(f"  {s['label']:<11} {s['name'][:22]:<22} {s['company'][:24]:<24}  code: {s['secret_code']}")


def show_status(api):
    _, ts = api.get("/api/tenders")
    line()
    print(f"{'Tender':<18}{'Status':<11}{'Bids':>6}{'Reg':>5}  Closes / title")
    for t in ts:
        left = t["deadline"] - time.time()
        when = f"{int(left // 60)} min" if t["status"] == "OPEN" and left > 0 else "-"
        print(f"{t['id']:<18}{t['status']:<11}{t['bids']:>6}{t['registered']:>5}  {when:>7}  {t['title'][:30]}")
    line()


def choose_tender(api):
    show_status(api)
    return ask("Tender ID")


def close_tender(api, auth):
    tid = choose_tender(api)
    try:
        rec = auth.load_tender(tid)
    except FileNotFoundError:
        print("This laptop has no keys for that tender.")
        return
    code = ask("Authority close code", rec["close_code"])
    r = auth.close(tid, code)
    print(f"Tender {tid} CLOSED. {r['bids']} encrypted bids received.")


def evaluate(api, auth):
    tid = choose_tender(api)
    try:
        auth.load_tender(tid)
    except FileNotFoundError:
        print("This laptop has no keys for that tender.")
        return
    _, t = api.get(f"/api/tenders/{tid}")
    if t["status"] == "OPEN":
        if ask("Tender is still OPEN. Close it now? (y/n)", "y").lower() != "y":
            return
        auth.close(tid, auth.load_tender(tid)["close_code"])
    n = t["bids"]
    print(f"\n{n} bids -> {n * (n - 1) // 2} blinded comparisons.")
    t0 = time.time()
    result = auth.evaluate(tid, progress=progress_bar)
    line()
    print("  TENDER RESULT  (cloud signature verified, winner's SHA-256 signature re-verified)")
    line()
    print(f"  L1 winner      : {result['winner_label']}  {result['winner_name']}  ({result['winner_company']})")
    print(f"  Winning amount : Rs. {inr(result['winning_amount'])}")
    print(f"  Average bid    : Rs. {inr(float(result['average']))}   (from homomorphic sum)")
    print("  Ranking        : " + ", ".join(f"L{r['rank']}={r['label']}" for r in result["ranking"]))
    print(f"  Losing amounts : never decrypted.   Total time {time.time() - t0:.1f} s")
    print(f"  Published at   : {CLOUD_URL}/board.html?t={tid}")
    line()


def verify_audit(api):
    from etender_core.crypto import verify_audit_chain
    _, a = api.get("/api/audit")
    ok, bad = verify_audit_chain(a["entries"])
    print(f"Audit log: {len(a['entries'])} entries, chain {'INTACT' if ok else f'BROKEN at entry {bad}'}")


def main():
    line()
    print("  SECURE E-TENDER SYSTEM  -  AUTHORITY SITE + KEY MANAGEMENT CENTER")
    line()
    api, auth = connect()
    actions = {"1": ("Create and publish a tender", lambda: create_tender(auth)),
               "2": ("Show tender status", lambda: show_status(api)),
               "3": ("Close a tender (close code)", lambda: close_tender(api, auth)),
               "4": ("Evaluate tender and publish result", lambda: evaluate(api, auth)),
               "5": ("Verify audit log chain", lambda: verify_audit(api))}
    while True:
        print()
        for k, (label, _) in actions.items():
            print(f"  {k}. {label}")
        print("  0. Exit")
        choice = ask("Choose")
        if choice == "0":
            break
        if choice in actions:
            try:
                actions[choice][1]()
            except APIError as e:
                print(f"Cloud refused: {e.detail}")
            except (ValueError, FileNotFoundError) as e:
                print(f"Error: {e}")


if __name__ == "__main__":
    main()
