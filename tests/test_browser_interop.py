"""Browser crypto (static/js/crypto.js run in Node) must agree with the Python core."""
import hashlib, json, shutil, subprocess, sys, tempfile
from pathlib import Path
import pytest
ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from etender_core.crypto import *

JS = r"""
const fs=require('fs'); globalThis.crypto=require('crypto').webcrypto;
eval(fs.readFileSync(process.argv[2],'utf8'));
const E=globalThis.ETCrypto; const inp=JSON.parse(fs.readFileSync(process.argv[3],'utf8'));
const out={abc:E.sha256Hex("abc"), empty:E.sha256Hex(""), long:E.sha256Hex("a".repeat(1000))};
out.bid=E.prepareBid(inp.tender,"Ravi Kumar ","ABC  Infra",inp.code,2549000);
out.id=E.bidderId("ravi kumar","abc infra",inp.tender.id);
out.merkle_ok=E.merkleVerify(inp.root,inp.msg,inp.sig,inp.height);
out.merkle_bad=E.merkleVerify(inp.root,Object.assign({},inp.msg,{x:"evil"}),inp.sig,inp.height);
out.canon=E.canonical(inp.msg);
console.log(JSON.stringify(out));
"""

@pytest.mark.skipif(not shutil.which("node"), reason="node not installed")
def test_js_matches_python():
    pub, priv = generate_paillier_keypair(1024)
    m = MerkleSigner(b"k" * 32, 4)
    msg = {"tender_id": "T-1", "received_at_ms": 1765000000123, "name": "Café \"Q\"\n",
           "list": [1, "x", None, True], "avg": "2524750.00"}
    sig = m.sign(msg, 3)
    code = "ABCD-EFGH-JKMN"
    d = Path(tempfile.mkdtemp())
    (d / "t.js").write_text(JS)
    (d / "inp.json").write_text(json.dumps({"tender": {"id": "T-1", "paillier_n": format(pub.n, "x")},
        "code": code, "root": m.root_hex, "msg": msg, "sig": sig, "height": 4}))
    o = json.loads(subprocess.check_output(["node", str(d / "t.js"),
                   str(ROOT / "server/static/js/crypto.js"), str(d / "inp.json")]))
    assert o["abc"] == hashlib.sha256(b"abc").hexdigest()
    assert o["long"] == hashlib.sha256(b"a" * 1000).hexdigest()
    b = o["bid"]
    assert b["bidder_id"] == bidder_id_for("Ravi Kumar", "ABC Infra", "T-1") == o["id"]
    assert b["code_hash"] == code_hash("T-1", b["bidder_id"], code)
    assert b["bid_hash"] == bid_hash("T-1", b["bidder_id"], b["cipher"])
    assert lamport_verify(b["pk_commitment"], bytes.fromhex(b["bid_hash"]), b["signature"])
    assert priv.decrypt(int(b["cipher"], 16)) == 2549000
    assert o["merkle_ok"] and not o["merkle_bad"]
    assert o["canon"].encode() == canonical_bytes(msg)
