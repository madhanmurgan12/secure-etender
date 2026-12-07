# Secure and Privacy-Preserving E-Tender System
### Using Homomorphic Encryption and Digital Signatures — cloud version (Phase II)

Department of E&C (ACT), NMAM Institute of Technology, Nitte · Guide: Mr. Ramachandra H. N.
Team: Chinmay Shetty U, Madhan V Murgan, Manjunatha P, Shubham Jadhav

Bids are encrypted with **Paillier** homomorphic encryption in the bidder's own browser, signed with
**SHA-256 hash-based (quantum-resistant) digital signatures**, stored and evaluated by a **real cloud
server**, and ranked with the **randomly blinded comparison** protocol. Only the winning (L1) bid is
ever decrypted. Every event goes into a **SHA-256 hash-chained audit log**.

| Phase I (report) | This version |
|---|---|
| Paillier encryption, homomorphic sum, blinded comparison | **unchanged** |
| RSA hash-then-sign | **replaced** by SHA-256 hash-based signatures (Lamport one-time keys; Merkle tree for cloud and authority) — quantum-resistant |
| SHA-256: signatures, secret-code hashes, audit chain | **unchanged**, plus SHA-256 Bidder ID generated automatically from name + company |
| Laptop acting as cloud (USB) | **real cloud** (Render + Neon PostgreSQL, free tier), any number of laptops |
| ESP32 keypad terminal | browser on each bidder laptop (terminal kept as the Phase I prototype) |
| One tender, up to 9 bidders | many tenders, **2 – 100 bidders** each |

## The four entities (block diagram)

```
 Bidder laptops (browser)           Cloud (Render + Neon)                 Authority laptop
 ───────────────────────           ─────────────────────                 ────────────────
 name+company → SHA-256 Bidder ID   verify secret code (3-try lock-out)    KMC: Paillier key pair
 SHA-256 one-time signing key   ──► verify SHA-256 signature          ◄──  (private key stays here)
 Paillier E(bid)                    store ciphertext only                  signed tender / close /
 SHA-256 bid hash + signature   ◄── cloud-signed receipt                   release / result requests
                                    E(SUM), E(r(Ba−Bb)+r′) for all pairs ─► decrypt signs → ranking
                                    signs package (SHA-256 Merkle)         decrypt ONLY L1 + average
```

## How the SHA-256 identity and signature are generated automatically

1. Bidder types **name** and **company** → the page instantly shows
   `Bidder ID = SHA-256(NAME | COMPANY | tender-id)` and its visual "seal".
2. Bidder enters the **secret code** from the authority's slip → the cloud compares
   `SHA-256(tender : bidder : code)` with the stored hash (lock-out after 3 wrong codes).
3. On **Seal and submit** the browser automatically
   - derives a one-time signing seed `SHA-256(name | company | tender | code | device randomness)`,
   - builds the Lamport key (512 SHA-256 values) and its public key `SHA-256(all 512 hashes)`,
   - encrypts the amount `C = (1 + m·n)·rⁿ mod n²`,
   - computes `bid hash = SHA-256({"bidder_id","cipher","tender_id"})`,
   - signs the bid hash (reveals one secret per bit of the hash).
4. Cloud verifies, stores and returns a receipt signed with its own SHA-256 Merkle key, which the
   browser verifies.

Security of these signatures depends only on SHA-256 being one-way (same principle as NIST
SLH-DSA, FIPS 205). Paillier encryption itself is not quantum-resistant — stated limitation.

## Folder layout

```
etender_core/crypto.py      Paillier, SHA-256 signatures (Lamport + Merkle), blinded comparison, audit chain
etender_core/clients.py     Authority Site + KMC logic, Python User Site (simulator/tests)
server/app.py, db.py        Cloud (FastAPI + PostgreSQL)
server/static/              Web pages: tenders, bid, live board, receipt check, audit log
server/static/js/crypto.js  Browser User Site: SHA-256, Paillier, Lamport, Merkle verification
authority/authority_app.py  Authority console program (Spyder: open and press F5)
tools/simulate_bidders.py   Submit many bids at once (load test up to 100 bidders)
tests/                      Security + correctness suite, browser/Python interoperability
```

## Running the demonstration

**Authority laptop** (Anaconda already has everything needed):
1. Open `authority/authority_app.py` in Spyder and press F5 (first time: paste the Render URL).
2. Option 1 – create tender: title, minutes open, bidders (type `name, company` or give a CSV).
   Secret-code slips are printed and saved in `authority/authority_data/`.
3. Give each bidder their slip. Keep the close code.
4. Option 4 – evaluate: closes the tender, waits for the cloud's encrypted computation,
   decrypts only the comparison signs, releases and decrypts only L1, publishes the signed result.

**Bidder laptops** (any number, any network): open the cloud URL in Chrome/Edge → *Place a bid*.
**Projector:** open *Watch live* for the tender to show sealed bids arriving and the result.

## Measured performance (2048-bit Paillier)

| | 6 bidders | 100 bidders |
|---|---|---|
| Browser: key + encrypt + sign one bid | ≈ 0.1 s | ≈ 0.1 s |
| Cloud: E(SUM) + blinded comparisons | < 1 s | ≈ 15 s (4,950 pairs) |
| Authority: decrypt signs | 0.7 s | ≈ 3.5 min on 1 core, parallel on all cores |

Ranking and winning amount were correct in every run (100-bidder test included).

## Tests

```
pip install -r requirements.txt pytest httpx
python -m pytest -q tests
```
16 tests: the Phase I suite (tampered / homomorphically modified / impersonated / unregistered /
copied / replayed / late bids, forged close and release requests, tampered cloud package,
probabilistic encryption, no private key in the cloud database, audit-chain tamper detection,
random tenders correct) plus lock-out, deadline, one-time-key replay, and browser ↔ Python
interoperability.

## Deployment (free, no credit card)

1. **Neon** (neon.tech) → new project → copy the PostgreSQL connection string.
2. **Render** (render.com) → New → Blueprint → this repository → paste the Neon string as
   `DATABASE_URL`. Render builds and gives a URL like `https://etender-cloud.onrender.com`.
3. Run `authority/authority_app.py`; on first start it asks for that URL and remembers it.

Free Render services sleep after 15 minutes without visits; open the site a minute before the demo.

## Local run (no internet)

```
pip install -r requirements.txt
uvicorn server.app:app --host 0.0.0.0 --port 8000      # SQLite file is used automatically
```
Other laptops on the same Wi-Fi can open `http://<this-laptop-ip>:8000`.

## Important: keep `authority/authority_data`

It holds the Paillier private keys of your tenders, the authority's SHA-256 signing key and the
secret-code slips. Back it up (e.g. a pen drive). If it is lost, the program prints the new
authority key; add it in Render → Environment as `AUTHORITY_ROOT` and redeploy.
