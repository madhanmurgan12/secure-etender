"""
Python clients for the Authority Site (+ KMC key generation) and a Python
User Site used by the bidder simulator and the test-suite. Bidders normally use
the web page, which runs the same algorithm in the browser (static/js/crypto.js).
"""
import json
import os
import secrets
import time
from pathlib import Path

from .crypto import (MerkleSigner, PaillierPrivateKey, PaillierPublicKey,
                     bid_hash, bidder_id_for, bidder_seed, close_code_hash, code_hash,
                     generate_paillier_keypair, lamport_commitment, lamport_sign,
                     lamport_verify, merkle_verify, rank_from_signs)

_WORKER_KEY = {}


def _worker_init(priv_dict):
    _WORKER_KEY["k"] = PaillierPrivateKey.from_dict(priv_dict)


def _worker_signs(chunk):
    k = _WORKER_KEY["k"]
    return [k.decrypt(int(c_hex, 16)) < 0 for c_hex in chunk]


def decrypt_signs(priv, cipher_hexes, progress=None):
    """Decrypt the sign of every blinded comparison, using all CPU cores of the
    authority laptop when there are many (same Paillier decryption, in parallel)."""
    n = len(cipher_hexes)
    if n >= 200:
        try:
            from concurrent.futures import ProcessPoolExecutor
            workers = max(1, (os.cpu_count() or 2))
            size = 50
            chunks = [cipher_hexes[k:k + size] for k in range(0, n, size)]
            out, done = [], 0
            with ProcessPoolExecutor(workers, initializer=_worker_init,
                                     initargs=(priv.to_dict(),)) as pool:
                for res in pool.map(_worker_signs, chunks):
                    out.extend(res)
                    done += len(res)
                    if progress:
                        progress("authority", done / n)
            return out
        except Exception:                       # e.g. restricted environment -> serial
            pass
    out = []
    for k, c_hex in enumerate(cipher_hexes):
        out.append(priv.decrypt(int(c_hex, 16)) < 0)
        if progress and (k % 25 == 0 or k == n - 1):
            progress("authority", (k + 1) / n)
    return out


CODE_ALPHABET = "ABCDEFGHJKMNPQRSTUVWXYZ23456789"     # no 0/O, 1/I/L confusion
AUTHORITY_HEIGHT = 10


class APIError(Exception):
    def __init__(self, status, detail):
        super().__init__(f"HTTP {status}: {detail}")
        self.status, self.detail = status, detail


class Api:
    """Thin wrapper; works with requests.Session (real cloud) or FastAPI TestClient."""
    def __init__(self, session, base=""):
        self.s, self.base = session, base.rstrip("/")

    def _handle(self, r):
        try:
            data = r.json()
        except Exception:
            data = {"detail": r.text[:300]}
        if r.status_code >= 400:
            raise APIError(r.status_code, data.get("detail", data) if isinstance(data, dict) else data)
        return r.status_code, data

    def get(self, path, **kw):
        return self._handle(self.s.get(self.base + path, **kw))

    def post(self, path, payload, **kw):
        return self._handle(self.s.post(self.base + path, json=payload, **kw))


def new_secret_code():
    raw = "".join(secrets.choice(CODE_ALPHABET) for _ in range(12))
    return f"{raw[:4]}-{raw[4:8]}-{raw[8:]}"


# =============================================================================
#  USER SITE (Python version, identical algorithm to the browser)
# =============================================================================
def prepare_bid(tender_detail, name, company, code, amount):
    tid = tender_detail["id"]
    pk = PaillierPublicKey(int(tender_detail["paillier_n"], 16))
    bid_id = bidder_id_for(name, company, tid)                     # SHA-256 (automatic)
    seed = bidder_seed(name, company, tid, code, secrets.token_hex(32))
    commitment = lamport_commitment(seed).hex()                    # SHA-256 public key
    cipher_hex = format(pk.encrypt(int(amount)), "x")              # Paillier E(B_i)
    h = bid_hash(tid, bid_id, cipher_hex)                          # SHA-256 bid hash
    sig = lamport_sign(seed, bytes.fromhex(h))                     # SHA-256 signature
    return {"bidder_id": bid_id, "code_hash": code_hash(tid, bid_id, code),
            "cipher": cipher_hex, "bid_hash": h, "pk_commitment": commitment,
            "signature": sig}


def verify_receipt(info, signed_receipt):
    return merkle_verify(info["cloud_root"], signed_receipt["receipt"],
                         signed_receipt["cloud_signature"], info["cloud_height"])


# =============================================================================
#  AUTHORITY SITE  (+ Key Management Center key generation)
# =============================================================================
class Authority:
    def __init__(self, api: Api, data_dir="authority_data", log=print):
        self.api = api
        self.dir = Path(data_dir)
        self.dir.mkdir(parents=True, exist_ok=True)
        self.log = log
        self.id_file = self.dir / "authority_identity.json"
        self._load_identity()

    # ----- identity (SHA-256 Merkle signature key) -----
    def _load_identity(self):
        if self.id_file.exists():
            d = json.loads(self.id_file.read_text())
            self.signer = MerkleSigner.from_cache(bytes.fromhex(d["seed"]), d["height"], d["leaves"])
            self.next_index = d["next_index"]
        else:
            self.log("Generating the authority's SHA-256 signing key (1024 one-time keys)...")
            seed = secrets.token_bytes(32)
            self.signer = MerkleSigner(seed, AUTHORITY_HEIGHT)
            self.next_index = 0
            self._save_identity(seed.hex())

    def _save_identity(self, seed_hex=None):
        d = json.loads(self.id_file.read_text()) if self.id_file.exists() else {}
        if seed_hex:
            d.update({"seed": seed_hex, "height": AUTHORITY_HEIGHT,
                      "leaves": self.signer.leaves_hex()})
        d["next_index"] = self.next_index
        tmp = self.id_file.with_suffix(".tmp")
        tmp.write_text(json.dumps(d))
        os.replace(tmp, self.id_file)

    @property
    def root(self):
        return self.signer.root_hex

    def sign(self, message):
        index = self.next_index
        self.next_index += 1
        self._save_identity()            # never reuse a one-time key, even after a crash
        return self.signer.sign(message, index)

    def register(self):
        _, r = self.api.post("/api/authority/register", {"root": self.root})
        _, info = self.api.get("/api/info")
        self.cloud_info = info
        return r

    def cloud(self):
        if not getattr(self, "cloud_info", None):
            _, self.cloud_info = self.api.get("/api/info")
        return self.cloud_info

    # ----- create + publish tender -----
    def create_tender(self, tender_id, title, description, bidders, minutes=30,
                      key_bits=2048, deadline=None):
        """bidders: list of (name, company). Returns dict with codes for the slips."""
        self.log(f"KMC: generating Paillier {key_bits}-bit key pair for {tender_id} ...")
        t0 = time.time()
        pub, priv = generate_paillier_keypair(key_bits)
        self.log(f"     done in {time.time() - t0:.1f} s (private key stays on THIS laptop)")
        close_code = "".join(secrets.choice("0123456789") for _ in range(6))
        entries, slips, code_hashes = [], [], {}
        seen = set()
        for k, (name, company) in enumerate(bidders, 1):
            bid_id = bidder_id_for(name, company, tender_id)
            if bid_id in seen:
                raise ValueError(f"duplicate bidder: {name} / {company}")
            seen.add(bid_id)
            code = new_secret_code()
            label = f"Bidder-{k:02d}" if len(bidders) < 100 else f"Bidder-{k:03d}"
            entries.append({"bidder_id": bid_id, "label": label, "name": name, "company": company})
            code_hashes[bid_id] = code_hash(tender_id, bid_id, code)
            slips.append({"label": label, "name": name, "company": company,
                          "bidder_id": bid_id, "secret_code": code})
        tender = {"tender_id": tender_id, "title": title, "description": description,
                  "paillier_n": format(pub.n, "x"),
                  "deadline": deadline if deadline else round(time.time() + minutes * 60),
                  "bidders": entries}
        # code hashes are sent in a separate signed message that the cloud never publishes
        private = {"action": "codes", "tender_id": tender_id, "code_hashes": code_hashes,
                   "close_code_hash": close_code_hash(tender_id, close_code)}
        sig = self.sign({"action": "publish", "tender": tender})
        private_sig = self.sign(private)
        self.api.post("/api/tenders", {"tender": tender, "sig": sig,
                                       "private": private, "private_sig": private_sig})
        record = {"tender_id": tender_id, "title": title, "paillier_private": priv.to_dict(),
                  "close_code": close_code, "slips": slips, "created": time.time()}
        (self.dir / f"tender_{tender_id}.json").write_text(json.dumps(record, indent=2))
        self._write_slips(tender_id, title, slips, close_code)
        return record

    def _write_slips(self, tender_id, title, slips, close_code):
        lines = [f"SECRET CODE SLIPS - Tender {tender_id}: {title}", "=" * 64,
                 f"AUTHORITY CLOSE CODE (keep with authority only): {close_code}", ""]
        for s in slips:
            lines += ["-" * 64, f"{s['label']}   Name: {s['name']}   Company: {s['company']}",
                      f"Secret code: {s['secret_code']}",
                      f"Bidder ID (SHA-256): {s['bidder_id']}"]
        (self.dir / f"secret_codes_{tender_id}.txt").write_text("\n".join(lines) + "\n")

    def load_tender(self, tender_id):
        return json.loads((self.dir / f"tender_{tender_id}.json").read_text())

    # ----- close -----
    def close(self, tender_id, close_code):
        req = {"action": "close", "tender_id": tender_id, "ts": time.time()}
        _, r = self.api.post(f"/api/tenders/{tender_id}/close",
                             {"request": req, "sig": self.sign(req), "close_code": close_code})
        return r

    # ----- evaluate -----
    def fetch_package(self, tender_id, progress=None, poll=1.0, timeout=3600):
        status, data = self.api.get(f"/api/tenders/{tender_id}/package")
        if status == 202 and data.get("status") == "NONE":
            req = {"action": "compute", "tender_id": tender_id, "ts": time.time()}
            self.api.post(f"/api/tenders/{tender_id}/compute", {"request": req, "sig": self.sign(req)})
        t0 = time.time()
        while status == 202:
            if progress:
                progress("cloud", data.get("progress", 0))
            if time.time() - t0 > timeout:
                raise TimeoutError("cloud computation timed out")
            time.sleep(poll)
            status, data = self.api.get(f"/api/tenders/{tender_id}/package")
        if progress:
            progress("cloud", 1.0)
        return data

    def evaluate(self, tender_id, progress=None):
        """Complete Authority-Site evaluation. Returns the published result."""
        rec = self.load_tender(tender_id)
        priv = PaillierPrivateKey.from_dict(rec["paillier_private"])
        pk = priv.public_key
        info = self.cloud()

        signed = self.fetch_package(tender_id, progress)
        package = signed["package"]
        if not merkle_verify(info["cloud_root"], package, signed["cloud_signature"],
                             info["cloud_height"]):
            raise PermissionError("cloud result package signature INVALID - rejected")
        if package["tender_id"] != tender_id:
            raise PermissionError("package is for another tender")
        bidders = package["bidders"]
        comps = package["comparisons"]

        # decrypt ONLY the sign of every blinded comparison
        t0 = time.time()
        negatives = decrypt_signs(priv, [c for _, _, c in comps], progress)
        signs = [(bidders[i], bidders[j], neg) for (i, j, _), neg in zip(comps, negatives)]
        decrypt_time = time.time() - t0
        ranking, wins = rank_from_signs(bidders, signs)
        winner = ranking[0]

        # request ONLY the winner's ciphertext (signed request)
        req = {"action": "release", "tender_id": tender_id, "winner": winner, "ts": time.time()}
        _, released = self.api.post(f"/api/tenders/{tender_id}/release",
                                    {"request": req, "sig": self.sign(req)})
        payload = released["payload"]
        if not merkle_verify(info["cloud_root"], payload, released["cloud_signature"],
                             info["cloud_height"]):
            raise PermissionError("cloud release signature INVALID")
        # re-verify the winner's own SHA-256 signature (non-repudiation)
        h = bid_hash(tender_id, winner, payload["cipher"])
        if h != payload["bid_hash"] or not lamport_verify(payload["pk_commitment"], bytes.fromhex(h),
                                                          payload["bidder_signature"]):
            raise PermissionError("winner's SHA-256 signature INVALID")
        amount = priv.decrypt(int(payload["cipher"], 16))
        total = priv.decrypt(int(package["encrypted_sum"], 16))
        average = f"{total / len(bidders):.2f}"

        slips = {s["bidder_id"]: s for s in rec["slips"]}
        result = {"tender_id": tender_id, "winner": winner,
                  "winner_label": slips.get(winner, {}).get("label"),
                  "winner_name": slips.get(winner, {}).get("name"),
                  "winner_company": slips.get(winner, {}).get("company"),
                  "winning_amount": amount, "average": average, "bids": len(bidders),
                  "ranking": [{"rank": r + 1, "bidder_id": b,
                               "label": slips.get(b, {}).get("label")}
                              for r, b in enumerate(ranking)],
                  "winner_bid_hash": h, "comparisons": len(comps),
                  "decrypt_seconds": f"{decrypt_time:.2f}", "published_at_ms": int(time.time() * 1000)}
        sig = self.sign({"action": "result", "result": result})
        self.api.post(f"/api/tenders/{tender_id}/result", {"result": result, "sig": sig})
        return result
