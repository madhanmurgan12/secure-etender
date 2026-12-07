"""
Secure and Privacy-Preserving E-Tender System - cryptographic core
==================================================================

Algorithms (same as the Phase I report, RSA removed):

  * Paillier partially homomorphic encryption        (bid confidentiality)
  * SHA-256                                          (hashing, IDs, audit chain)
  * SHA-256 hash-based digital signatures            (quantum-resistant signing)
      - Lamport one-time signature built only from SHA-256 (one bid = one key)
      - Merkle tree of Lamport keys built only from SHA-256 (cloud / authority,
        which must sign many messages)
  * Randomly blinded pairwise comparison             (privacy-preserving L1)
  * Hash-chained audit log                           (tamper evidence)

Everything is written from first principles with the Python standard library,
exactly like the Phase I implementation (etender_final.py).
"""

import hashlib
import json
import math
import secrets

##############################################################################
#  PART 1 - NUMBER THEORY  (unchanged from Phase I)
##############################################################################

_SMALL_PRIMES = [p for p in range(3, 2000)
                 if all(p % d for d in range(2, int(p ** 0.5) + 1))]


def is_probable_prime(n, rounds=40):
    """Miller-Rabin primality test (error probability < 4^-rounds)."""
    if n < 2:
        return False
    if n in (2, 3):
        return True
    if n % 2 == 0:
        return False
    for p in _SMALL_PRIMES:
        if n == p:
            return True
        if n % p == 0:
            return False
    d, s = n - 1, 0
    while d % 2 == 0:
        d //= 2
        s += 1
    for _ in range(rounds):
        a = secrets.randbelow(n - 3) + 2
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(s - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


def generate_prime(bits):
    """Random prime with exactly `bits` bits (top two bits and low bit forced)."""
    while True:
        candidate = secrets.randbits(bits) | (0b11 << (bits - 2)) | 1
        if is_probable_prime(candidate):
            return candidate


def lcm(a, b):
    return a * b // math.gcd(a, b)


def modinv(a, m):
    return pow(a, -1, m)


##############################################################################
#  PART 2 - PAILLIER CRYPTOSYSTEM  (unchanged maths from Phase I)
##############################################################################

class PaillierPublicKey:
    def __init__(self, n):
        self.n = n
        self.nsquare = n * n
        self.g = n + 1
        self.max_int = n // 3          # values above n - max_int decode as negative

    def encode(self, m):
        if abs(m) > self.max_int:
            raise ValueError("plaintext too large for this key size")
        return m % self.n

    def encrypt(self, m):
        m = self.encode(m)
        while True:
            r = secrets.randbelow(self.n - 1) + 1
            if math.gcd(r, self.n) == 1:
                break
        gm = (1 + m * self.n) % self.nsquare          # g^m = 1 + m*n (mod n^2)
        return (gm * pow(r, self.n, self.nsquare)) % self.nsquare

    def add_encrypted(self, c1, c2):                   # E(m1)E(m2) = E(m1+m2)
        return (c1 * c2) % self.nsquare

    def add_constant(self, c, k):                      # E(m) g^k = E(m+k)
        return (c * ((1 + self.encode(k) * self.n) % self.nsquare)) % self.nsquare

    def multiply_by_constant(self, c, k):              # E(m)^k = E(k m)
        return pow(c, self.encode(k), self.nsquare)

    def subtract_encrypted(self, c1, c2):              # E(m1)E(m2)^-1 = E(m1-m2)
        return (c1 * modinv(c2, self.nsquare)) % self.nsquare

    def sum_encrypted(self, ciphertexts):
        total = 1
        for c in ciphertexts:
            total = self.add_encrypted(total, c)
        return total


class PaillierPrivateKey:
    def __init__(self, public_key, p, q):
        self.public_key = public_key
        n = public_key.n
        self.p, self.q = p, q
        self.lam = lcm(p - 1, q - 1)                                   # lambda
        self.mu = modinv((pow(public_key.g, self.lam, public_key.nsquare) - 1) // n, n)
        # Pre-computed values for faster decryption with the Chinese Remainder
        # Theorem. This is the SAME Paillier decryption L(c^lambda mod n^2)*mu,
        # evaluated modulo p^2 and q^2 separately (about 4x faster).
        self._p2, self._q2 = p * p, q * q
        self._q2_inv_p2 = modinv(self._q2, self._p2)

    def _pow_crt(self, c, e):
        """c^e mod n^2 using CRT over p^2 and q^2."""
        xp = pow(c % self._p2, e, self._p2)
        xq = pow(c % self._q2, e, self._q2)
        h = ((xp - xq) * self._q2_inv_p2) % self._p2
        return xq + h * self._q2

    def decrypt(self, c):
        pk = self.public_key
        x = self._pow_crt(c, self.lam)            # = c^lambda mod n^2
        L = (x - 1) // pk.n
        m = (L * self.mu) % pk.n
        if m > pk.n - pk.max_int:
            m -= pk.n
        return m

    def to_dict(self):
        return {"p": hex(self.p), "q": hex(self.q)}

    @classmethod
    def from_dict(cls, d):
        p, q = int(d["p"], 16), int(d["q"], 16)
        return cls(PaillierPublicKey(p * q), p, q)


def generate_paillier_keypair(n_bits=2048):
    while True:
        p = generate_prime(n_bits // 2)
        q = generate_prime(n_bits // 2)
        if p != q and math.gcd(p * q, (p - 1) * (q - 1)) == 1:
            break
    pub = PaillierPublicKey(p * q)
    return pub, PaillierPrivateKey(pub, p, q)


##############################################################################
#  PART 3 - SHA-256 HELPERS
##############################################################################

def sha256(b: bytes) -> bytes:
    return hashlib.sha256(b).digest()


def sha256_hex(b) -> str:
    if isinstance(b, str):
        b = b.encode()
    return hashlib.sha256(b).hexdigest()


def canonical_bytes(message):
    """Deterministic JSON (sorted keys, no spaces) - same as Phase I."""
    if isinstance(message, bytes):
        return message
    return json.dumps(message, sort_keys=True, separators=(",", ":"),
                      default=str).encode()


def message_digest(message) -> bytes:
    return sha256(canonical_bytes(message))


def normalise(text: str) -> str:
    """Name / company normalisation so the same person always gets the same ID."""
    return " ".join(str(text).split()).upper()


def bidder_id_for(name: str, company: str, tender_id: str) -> str:
    """Bidder ID generated automatically by SHA-256 from name + company + tender."""
    return sha256_hex(f"{normalise(name)}|{normalise(company)}|{tender_id}")


def normalise_code(code: str) -> str:
    return "".join(ch for ch in str(code).upper() if ch.isalnum())


def code_hash(tender_id: str, bidder_id: str, code: str) -> str:
    """Secret code is stored only as SHA-256(tender : bidder : code) (Phase I rule)."""
    return sha256_hex(f"{tender_id}:{bidder_id}:{normalise_code(code)}")


def close_code_hash(tender_id: str, code: str) -> str:
    """Authority close code stored as SHA-256(tender : AUTHORITY : code) (Phase I rule)."""
    return sha256_hex(f"{tender_id}:AUTHORITY:{code.strip()}")


def bid_message(tender_id: str, bidder_id: str, cipher_hex: str) -> dict:
    """The exact message that is hashed and signed for every bid (Phase I format)."""
    return {"bidder_id": bidder_id, "cipher": cipher_hex, "tender_id": tender_id}


def bid_hash(tender_id, bidder_id, cipher_hex) -> str:
    return message_digest(bid_message(tender_id, bidder_id, cipher_hex)).hex()


##############################################################################
#  PART 4 - SHA-256 DIGITAL SIGNATURES  (quantum-resistant, replaces RSA)
##############################################################################
#
#  Lamport one-time signature (only SHA-256 is used):
#    private key : 256 pairs of secrets  sk[i][0], sk[i][1]   (derived from a seed)
#    public key  : pk[i][b] = SHA-256(sk[i][b])
#    commitment  : SHA-256(pk[0][0] || pk[0][1] || ... || pk[255][1])   (32 bytes)
#    sign(h)     : for each bit i of h = SHA-256(message) reveal sk[i][bit_i]
#                  and give pk[i][1-bit_i] so the verifier can rebuild the commitment
#    verify      : hash the revealed secrets, rebuild all pk, hash -> commitment?
#
#  Security rests only on SHA-256 being one-way. Grover's quantum algorithm only
#  halves the security level, so these signatures are quantum-resistant
#  (the same principle as NIST SLH-DSA, FIPS 205).

def _bits(digest: bytes):
    return [(digest[i >> 3] >> (7 - (i & 7))) & 1 for i in range(256)]


def _lamport_sk(seed: bytes, i: int, b: int) -> bytes:
    return sha256(seed + i.to_bytes(2, "big") + bytes([b]))


def lamport_commitment(seed: bytes) -> bytes:
    parts = []
    for i in range(256):
        parts.append(sha256(_lamport_sk(seed, i, 0)))
        parts.append(sha256(_lamport_sk(seed, i, 1)))
    return sha256(b"".join(parts))


def lamport_sign(seed: bytes, digest: bytes) -> dict:
    reveal, other = [], []
    for i, bit in enumerate(_bits(digest)):
        reveal.append(_lamport_sk(seed, i, bit))
        other.append(sha256(_lamport_sk(seed, i, 1 - bit)))
    return {"r": b"".join(reveal).hex(), "o": b"".join(other).hex()}


def lamport_commitment_from_signature(digest: bytes, sig: dict):
    try:
        r = bytes.fromhex(sig["r"])
        o = bytes.fromhex(sig["o"])
    except (KeyError, ValueError, TypeError):
        return None
    if len(r) != 256 * 32 or len(o) != 256 * 32:
        return None
    parts = []
    for i, bit in enumerate(_bits(digest)):
        revealed_pk = sha256(r[i * 32:(i + 1) * 32])
        given_pk = o[i * 32:(i + 1) * 32]
        parts.extend([revealed_pk, given_pk] if bit == 0 else [given_pk, revealed_pk])
    return sha256(b"".join(parts))


def lamport_verify(commitment_hex: str, digest: bytes, sig: dict) -> bool:
    c = lamport_commitment_from_signature(digest, sig)
    return c is not None and secrets.compare_digest(c.hex(), str(commitment_hex))


def bidder_seed(name, company, tender_id, code, device_random_hex) -> bytes:
    """Bidder signing seed, generated automatically by SHA-256 from the name,
    company, tender, secret code and fresh randomness from the bidder's own
    device (so not even the authority that issued the code can recreate it)."""
    text = (f"ETENDER-SIGN|{normalise(name)}|{normalise(company)}|{tender_id}|"
            f"{normalise_code(code)}|{device_random_hex}")
    return sha256(text.encode())


# ---------------------------------------------------------------------------
#  Merkle signature scheme: many Lamport keys under ONE public key (the root).
#  Used by the Cloud (receipts, result packages) and the Authority (tenders,
#  close / release / result requests). Each leaf key is used exactly once.
# ---------------------------------------------------------------------------

def _node(left: bytes, right: bytes) -> bytes:
    return sha256(b"\x01" + left + right)


class MerkleSigner:
    def __init__(self, master_seed: bytes, height: int, leaves=None):
        self.master_seed = master_seed
        self.height = height
        self.count = 1 << height
        if leaves is None:
            leaves = [lamport_commitment(self._leaf_seed(j)) for j in range(self.count)]
        self.levels = [list(leaves)]
        while len(self.levels[-1]) > 1:
            lv = self.levels[-1]
            self.levels.append([_node(lv[k], lv[k + 1]) for k in range(0, len(lv), 2)])

    def _leaf_seed(self, j: int) -> bytes:
        return sha256(self.master_seed + b"|leaf|" + j.to_bytes(4, "big"))

    @property
    def root_hex(self) -> str:
        return self.levels[-1][0].hex()

    def leaves_hex(self) -> str:
        return b"".join(self.levels[0]).hex()

    @classmethod
    def from_cache(cls, master_seed, height, leaves_hex):
        raw = bytes.fromhex(leaves_hex)
        leaves = [raw[k:k + 32] for k in range(0, len(raw), 32)]
        return cls(master_seed, height, leaves)

    def sign(self, message, index: int) -> dict:
        if not (0 <= index < self.count):
            raise RuntimeError("all one-time keys of this signer have been used")
        digest = message_digest(message)
        sig = lamport_sign(self._leaf_seed(index), digest)
        path, k = [], index
        for lv in self.levels[:-1]:
            path.append(lv[k ^ 1].hex())
            k >>= 1
        sig.update({"i": index, "path": path})
        return sig


def merkle_verify(root_hex: str, message, sig: dict, height: int) -> bool:
    try:
        index = int(sig["i"])
        path = sig["path"]
        if len(path) != height or not (0 <= index < (1 << height)):
            return False
        digest = message_digest(message)
        node = lamport_commitment_from_signature(digest, sig)
        if node is None:
            return False
        k = index
        for sib_hex in path:
            sib = bytes.fromhex(sib_hex)
            node = _node(node, sib) if k % 2 == 0 else _node(sib, node)
            k >>= 1
        return secrets.compare_digest(node.hex(), str(root_hex))
    except (KeyError, ValueError, TypeError):
        return False


##############################################################################
#  PART 5 - BLINDED COMPARISON + RANKING  (unchanged algorithm from Phase I)
##############################################################################

def blinded_compare(pk: PaillierPublicKey, c_a: int, c_b_inv: int) -> int:
    """E(r*(Ba - Bb) + r'), r in [1, 2^64], 0 <= r' < r.  c_b_inv = E(Bb)^-1."""
    r = secrets.randbelow(2 ** 64) + 1
    r2 = secrets.randbelow(r)
    diff = (c_a * c_b_inv) % pk.nsquare                    # E(Ba - Bb)
    return pk.add_constant(pk.multiply_by_constant(diff, r), r2)


def rank_from_signs(bidders, signs):
    """signs: list of (a, b, negative?) -> ranking list, ranking[0] = L1."""
    lower_than = {b: 0 for b in bidders}
    for a, b, negative in signs:
        if negative:
            lower_than[a] += 1
        else:
            lower_than[b] += 1
    return sorted(bidders, key=lambda x: -lower_than[x]), lower_than


##############################################################################
#  PART 6 - HASH-CHAINED AUDIT LOG  (unchanged rule from Phase I)
##############################################################################

GENESIS = "0" * 64


def audit_entry_hash(entry: dict) -> str:
    body = {k: v for k, v in entry.items() if k != "hash"}
    return sha256_hex(canonical_bytes(body))


def verify_audit_chain(entries):
    prev = GENESIS
    for e in entries:
        if e["prev_hash"] != prev or audit_entry_hash(e) != e["hash"]:
            return False, e["index"]
        prev = e["hash"]
    return True, None
