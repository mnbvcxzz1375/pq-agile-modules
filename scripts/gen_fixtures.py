#!/usr/bin/env python3
"""Offline NIST PQ fixture generator for pq-agile-modules (zero FFI in CI).

Generates committed JSON test vectors for:
- FIPS 204 ML-DSA-44 (pure mode, empty context, ZKNox 21,216-byte flat expanded pk + 2,420-byte sig)
- FIPS 205 SLH-DSA-SHA2-128s (pure mode, empty context, 32-byte pk + 7,856-byte sig)

Usage (dev-only, never invoked by `forge test`):
    npm install --prefix scripts --no-package-lock
    python3 scripts/gen_fixtures.py
"""

from __future__ import annotations

import hashlib
import json
import subprocess
import sys
from pathlib import Path
from typing import Dict, List, Tuple

ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = ROOT / "scripts"
FIXTURES_DIR = ROOT / "test" / "fixtures"

# FIPS 204 ML-DSA-44 parameters matching ZKNox ZKNOX_dilithium.sol
MLDSA_Q = 8380417
MLDSA_ZETA = 1753
MLDSA_N = 256
MLDSA_K = 4
MLDSA_L = 4
MLDSA_D = 13
MLDSA_RAW_PK_LEN = 1312
MLDSA_EXPANDED_PK_LEN = 21216  # 20 * 1056 + 96
MLDSA_SIG_LEN = 2420

# FIPS 205 SLH-DSA-SHA2-128s parameters matching Skale SLHDSAVerifier.sol
SLHDSA_PK_LEN = 32
SLHDSA_SIG_LEN = 7856

MLDSA_KEY_NAMES = ["mldsaKey1", "mldsaKey2"]
SLHDSA_KEY_NAMES = ["emergency1", "emergency2", "slotHashPQ"]


def _bitrev8(k: int) -> int:
    return int(f"{k:08b}"[::-1], 2)


MLDSA_ZETAS = [pow(MLDSA_ZETA, _bitrev8(k), MLDSA_Q) for k in range(MLDSA_N)]


def _ntt_fw(coeffs: List[int]) -> List[int]:
    """FIPS 204 Algorithm 41 forward NTT matching ZKNOX_NTT_dilithium.sol."""
    a = [c % MLDSA_Q for c in coeffs]
    t = MLDSA_N
    m = 1
    while m < MLDSA_N:
        t >>= 1
        for i in range(m):
            s = MLDSA_ZETAS[m + i]
            j1 = 2 * i * t
            for j in range(j1, j1 + t):
                u = a[j]
                v = (a[j + t] * s) % MLDSA_Q
                a[j] = (u + v) % MLDSA_Q
                a[j + t] = (u - v) % MLDSA_Q
        m <<= 1
    return a


def _rej_ntt_poly(rho: bytes, i: int, j: int) -> List[int]:
    """FIPS 204 Algorithm 30 RejNTTPoly(rho || byte(j) || byte(i))."""
    xof_in = rho + bytes([j, i])
    buf_len = 1024
    stream = hashlib.shake_128(xof_in).digest(buf_len)
    coeffs: List[int] = []
    pos = 0
    while len(coeffs) < MLDSA_N:
        if pos + 3 > len(stream):
            buf_len *= 2
            stream = hashlib.shake_128(xof_in).digest(buf_len)
        val = (stream[pos] | (stream[pos + 1] << 8) | (stream[pos + 2] << 16)) & 0x7FFFFF
        pos += 3
        if val < MLDSA_Q:
            coeffs.append(val)
    return coeffs


def _unpack_t1_poly(buf: bytes) -> List[int]:
    """Unpack 256 10-bit coefficients from 320 bytes (FIPS 204 SimpleBitUnpack)."""
    if len(buf) != 320:
        raise ValueError(f"Expected 320 bytes for t1 polynomial, got {len(buf)}")
    bits = int.from_bytes(buf, "little")
    return [(bits >> (10 * i)) & 0x3FF for i in range(MLDSA_N)]


def _compact_256_32(coeffs: List[int]) -> List[int]:
    """Pack 256 32-bit coefficients into 32 256-bit words (8 fields/word, low-to-high)."""
    if len(coeffs) != MLDSA_N:
        raise ValueError(f"Expected {MLDSA_N} coefficients, got {len(coeffs)}")
    words = [0] * 32
    for i, c in enumerate(coeffs):
        if not (0 <= c < MLDSA_Q):
            raise ValueError(f"Coefficient out of range: {c}")
        words[i >> 3] |= c << ((i & 7) * 32)
    return words


def expand_mldsa44_pk_flat(raw_pk: bytes) -> bytes:
    """Expand a standard 1,312-byte FIPS 204 ML-DSA-44 public key into ZKNox's
    21,216-byte flat calldata layout (matches prepare_pk_for_deployment.py `flat`
    and ZKNOX_dilithium_core_packed.sol `encodePubKeyFlat`).

    Layout:
      - 16 polynomials A_hat[i][j] at offset (4*i + j) * 1056: [uint256(32)][32 x uint256]
      - 4 polynomials NTT(t1[i] << 13) at offset (16 + i) * 1056: [uint256(32)][32 x uint256]
      - tr = SHAKE256(raw_pk, 64) at offset 20 * 1056: [uint256(64)][64 bytes]
    """
    if len(raw_pk) != MLDSA_RAW_PK_LEN:
        raise ValueError(f"Expected {MLDSA_RAW_PK_LEN}-byte raw ML-DSA-44 pk, got {len(raw_pk)}")

    rho = raw_pk[:32]
    t1_bytes = raw_pk[32:]
    tr = hashlib.shake_256(raw_pk).digest(64)

    polys: List[List[int]] = []
    for i in range(MLDSA_K):
        for j in range(MLDSA_L):
            polys.append(_compact_256_32(_rej_ntt_poly(rho, i, j)))

    for i in range(MLDSA_K):
        t1_poly = _unpack_t1_poly(t1_bytes[i * 320 : (i + 1) * 320])
        t1_scaled_ntt = _ntt_fw([(c << MLDSA_D) % MLDSA_Q for c in t1_poly])
        polys.append(_compact_256_32(t1_scaled_ntt))

    out = bytearray()
    for poly_words in polys:
        out += (32).to_bytes(32, "big")
        for w in poly_words:
            out += w.to_bytes(32, "big")
    out += (64).to_bytes(32, "big") + tr

    if len(out) != MLDSA_EXPANDED_PK_LEN:
        raise AssertionError(f"Expanded pk length mismatch: {len(out)} != {MLDSA_EXPANDED_PK_LEN}")
    return bytes(out)


def _derive_mldsa_seed(key_name: str) -> bytes:
    """Deterministic 32-byte FIPS 204 ML-DSA-44 keygen seed."""
    return hashlib.sha256(f"pq-agile-modules/mldsa44/{key_name}".encode("utf-8")).digest()


def _derive_slhdsa_seed(key_name: str) -> bytes:
    """Deterministic 48-byte FIPS 205 SLH-DSA-SHA2-128s keygen seed (3 * n, n = 16)."""
    part0 = hashlib.sha256(f"pq-agile-modules/slhdsa128s/{key_name}/0".encode("utf-8")).digest()
    part1 = hashlib.sha256(f"pq-agile-modules/slhdsa128s/{key_name}/1".encode("utf-8")).digest()
    return part0 + part1[:16]


NODE_DRIVER = r"""
const fs = require("fs");
const path = require("path");
const { ml_dsa44 } = require(path.join(process.argv[1], "node_modules/@noble/post-quantum/ml-dsa.js"));
const { slh_dsa_sha2_128s } = require(path.join(process.argv[1], "node_modules/@noble/post-quantum/slh-dsa.js"));
const { keccak_256 } = require(path.join(process.argv[1], "node_modules/@noble/hashes/sha3.js"));

const input = JSON.parse(fs.readFileSync(0, "utf8"));

if (input.op === "keccak256_batch") {
  const out = {};
  for (const [k, hex] of Object.entries(input.items)) {
    out[k] = Buffer.from(keccak_256(Buffer.from(hex, "hex"))).toString("hex");
  }
  process.stdout.write(JSON.stringify(out));
} else if (input.op === "sign_all") {
  const mldsaKeys = {};
  for (const [name, seedHex] of Object.entries(input.mldsaSeeds)) {
    const kp = ml_dsa44.keygen(Buffer.from(seedHex, "hex"));
    mldsaKeys[name] = {
      publicKeyHex: Buffer.from(kp.publicKey).toString("hex"),
      secretKey: kp.secretKey,
      publicKey: kp.publicKey,
    };
  }

  const mldsaVectors = {};
  for (const req of input.mldsaRequests) {
    const kp = mldsaKeys[req.key];
    if (!kp) throw new Error(`Unknown ML-DSA key: ${req.key}`);
    const digest = Buffer.from(req.digestHex, "hex");
    if (digest.length !== 32) throw new Error(`Digest must be 32 bytes for ${req.name}`);
    // Pure FIPS 204 with empty context (default) and deterministic signing (extraEntropy: false).
    const sig = ml_dsa44.sign(digest, kp.secretKey, { extraEntropy: false });
    if (!ml_dsa44.verify(sig, digest, kp.publicKey)) {
      throw new Error(`ML-DSA-44 self-verify failed for ${req.name}`);
    }
    mldsaVectors[req.name] = {
      key: req.key,
      digestHex: req.digestHex,
      signatureHex: Buffer.from(sig).toString("hex"),
    };
  }

  const slhKeys = {};
  for (const [name, seedHex] of Object.entries(input.slhSeeds)) {
    const kp = slh_dsa_sha2_128s.keygen(Buffer.from(seedHex, "hex"));
    slhKeys[name] = {
      publicKeyHex: Buffer.from(kp.publicKey).toString("hex"),
      secretKey: kp.secretKey,
      publicKey: kp.publicKey,
    };
  }

  const slhVectors = {};
  for (const req of input.slhRequests) {
    const kp = slhKeys[req.key];
    if (!kp) throw new Error(`Unknown SLH-DSA key: ${req.key}`);
    const digest = Buffer.from(req.digestHex, "hex");
    if (digest.length !== 32) throw new Error(`Digest must be 32 bytes for ${req.name}`);
    // Pure FIPS 205 with empty context (default) and deterministic signing (extraEntropy: false).
    const sig = slh_dsa_sha2_128s.sign(digest, kp.secretKey, { extraEntropy: false });
    if (!slh_dsa_sha2_128s.verify(sig, digest, kp.publicKey)) {
      throw new Error(`SLH-DSA-SHA2-128s self-verify failed for ${req.name}`);
    }
    slhVectors[req.name] = {
      key: req.key,
      digestHex: req.digestHex,
      signatureHex: Buffer.from(sig).toString("hex"),
    };
  }

  const outMldsaKeys = {};
  for (const [name, obj] of Object.entries(mldsaKeys)) {
    outMldsaKeys[name] = obj.publicKeyHex;
  }
  const outSlhKeys = {};
  for (const [name, obj] of Object.entries(slhKeys)) {
    outSlhKeys[name] = obj.publicKeyHex;
  }

  process.stdout.write(JSON.stringify({
    mldsaPublicKeys: outMldsaKeys,
    mldsaVectors,
    slhPublicKeys: outSlhKeys,
    slhVectors,
  }));
} else {
  throw new Error(`Unknown op: ${input.op}`);
}
"""


def _run_node(payload: dict) -> dict:
    node_modules = SCRIPTS_DIR / "node_modules" / "@noble" / "post-quantum"
    if not node_modules.exists():
        raise SystemExit(
            f"Missing {node_modules}. Run `npm install --prefix scripts --no-package-lock` first."
        )
    proc = subprocess.run(
        ["node", "-e", NODE_DRIVER, str(SCRIPTS_DIR)],
        input=json.dumps(payload).encode("utf-8"),
        capture_output=True,
        check=False,
    )
    if proc.returncode != 0:
        raise SystemExit(
            f"Node driver failed (exit {proc.returncode}):\n{proc.stderr.decode('utf-8', errors='replace')}"
        )
    return json.loads(proc.stdout.decode("utf-8"))


def keccak256_batch(items: Dict[str, bytes]) -> Dict[str, bytes]:
    res = _run_node(
        {
            "op": "keccak256_batch",
            "items": {k: v.hex() for k, v in items.items()},
        }
    )
    return {k: bytes.fromhex(v) for k, v in res.items()}


def unit_requests(unit_digests: Dict[str, bytes]) -> Tuple[List[dict], List[dict]]:
    """Build unit-test signing requests for all keys over unit_digest_1 and unit_digest_2."""
    d1 = unit_digests["unit_digest_1"].hex()
    d2 = unit_digests["unit_digest_2"].hex()

    mldsa_reqs = [
        {"name": "unit_key1_digest1", "key": "mldsaKey1", "digestHex": d1},
        {"name": "unit_key1_digest2", "key": "mldsaKey1", "digestHex": d2},
        {"name": "unit_key2_digest1", "key": "mldsaKey2", "digestHex": d1},
        {"name": "unit_key2_digest2", "key": "mldsaKey2", "digestHex": d2},
    ]
    slh_reqs = [
        {"name": "unit_emergency1_digest1", "key": "emergency1", "digestHex": d1},
        {"name": "unit_emergency1_digest2", "key": "emergency1", "digestHex": d2},
        {"name": "unit_emergency2_digest1", "key": "emergency2", "digestHex": d1},
        {"name": "unit_emergency2_digest2", "key": "emergency2", "digestHex": d2},
        {"name": "unit_slotHashPQ_digest1", "key": "slotHashPQ", "digestHex": d1},
        {"name": "unit_slotHashPQ_digest2", "key": "slotHashPQ", "digestHex": d2},
    ]
    return mldsa_reqs, slh_reqs


def scenario_requests(
    mldsa_keys: Dict[str, dict], slh_keys: Dict[str, dict]
) -> Tuple[List[dict], List[dict]]:
    """Extension hook for Task 8 deterministic Scenario 1-5 EIP-712 digests.

    Args:
        mldsa_keys: Mapping of key name -> {"rawPk": bytes, "expandedPk": bytes, "pkHash": bytes}.
        slh_keys: Mapping of key name -> {"pk": bytes}.

    Returns:
        Tuple of (mldsa_requests, slh_requests), each a list of dicts:
        {"name": "<vector_name>", "key": "<key_name>", "digestHex": "<64-hex-chars>"}.
    """
    _ = (mldsa_keys, slh_keys)
    return [], []


def main() -> int:
    FIXTURES_DIR.mkdir(parents=True, exist_ok=True)

    mldsa_seeds = {name: _derive_mldsa_seed(name) for name in MLDSA_KEY_NAMES}
    slh_seeds = {name: _derive_slhdsa_seed(name) for name in SLHDSA_KEY_NAMES}

    unit_digests = keccak256_batch(
        {
            "unit_digest_1": b"pq-agile-unit-digest-1",
            "unit_digest_2": b"pq-agile-unit-digest-2",
        }
    )

    # First pass: derive public keys + sign unit requests.
    mldsa_reqs, slh_reqs = unit_requests(unit_digests)
    first_pass = _run_node(
        {
            "op": "sign_all",
            "mldsaSeeds": {k: v.hex() for k, v in mldsa_seeds.items()},
            "slhSeeds": {k: v.hex() for k, v in slh_seeds.items()},
            "mldsaRequests": mldsa_reqs,
            "slhRequests": slh_reqs,
        }
    )

    # Expand ML-DSA-44 public keys into ZKNox's 21,216-byte flat calldata format and compute pkHash.
    mldsa_expanded: Dict[str, bytes] = {}
    for name in MLDSA_KEY_NAMES:
        raw_pk = bytes.fromhex(first_pass["mldsaPublicKeys"][name])
        mldsa_expanded[name] = expand_mldsa44_pk_flat(raw_pk)
    mldsa_pk_hashes = keccak256_batch(mldsa_expanded)

    mldsa_key_info = {
        name: {
            "rawPk": bytes.fromhex(first_pass["mldsaPublicKeys"][name]),
            "expandedPk": mldsa_expanded[name],
            "pkHash": mldsa_pk_hashes[name],
        }
        for name in MLDSA_KEY_NAMES
    }
    slh_key_info = {
        name: {"pk": bytes.fromhex(first_pass["slhPublicKeys"][name])}
        for name in SLHDSA_KEY_NAMES
    }

    # Optional second pass: Scenario 1-5 requests (added in Task 8 using pkHash / pk).
    extra_mldsa_reqs, extra_slh_reqs = scenario_requests(mldsa_key_info, slh_key_info)
    all_mldsa_vectors = dict(first_pass["mldsaVectors"])
    all_slh_vectors = dict(first_pass["slhVectors"])
    if extra_mldsa_reqs or extra_slh_reqs:
        second_pass = _run_node(
            {
                "op": "sign_all",
                "mldsaSeeds": {k: v.hex() for k, v in mldsa_seeds.items()},
                "slhSeeds": {k: v.hex() for k, v in slh_seeds.items()},
                "mldsaRequests": extra_mldsa_reqs,
                "slhRequests": extra_slh_reqs,
            }
        )
        all_mldsa_vectors.update(second_pass["mldsaVectors"])
        all_slh_vectors.update(second_pass["slhVectors"])

    # Sanity-check lengths and build JSON payloads.
    mldsa_json = {
        "algorithm": "ML-DSA-44",
        "standard": "FIPS-204",
        "mode": "pure-empty-context-deterministic",
        "keys": {
            name: {
                "seed": "0x" + mldsa_seeds[name].hex(),
                "rawPk": "0x" + mldsa_key_info[name]["rawPk"].hex(),
                "expandedPk": "0x" + mldsa_key_info[name]["expandedPk"].hex(),
                "pkHash": "0x" + mldsa_key_info[name]["pkHash"].hex(),
            }
            for name in MLDSA_KEY_NAMES
        },
        "vectors": {},
    }
    for vec_name, vec in all_mldsa_vectors.items():
        sig_bytes = bytes.fromhex(vec["signatureHex"])
        if len(sig_bytes) != MLDSA_SIG_LEN:
            raise AssertionError(f"ML-DSA-44 sig {vec_name} len {len(sig_bytes)} != {MLDSA_SIG_LEN}")
        mldsa_json["vectors"][vec_name] = {
            "key": vec["key"],
            "digest": "0x" + vec["digestHex"],
            "signature": "0x" + vec["signatureHex"],
        }

    slh_json = {
        "algorithm": "SLH-DSA-SHA2-128s",
        "standard": "FIPS-205",
        "algorithmId": "0x0201",
        "mode": "pure-empty-context-deterministic",
        "keys": {
            name: {
                "seed": "0x" + slh_seeds[name].hex(),
                "pk": "0x" + slh_key_info[name]["pk"].hex(),
            }
            for name in SLHDSA_KEY_NAMES
        },
        "vectors": {},
    }
    for vec_name, vec in all_slh_vectors.items():
        pk_bytes = slh_key_info[vec["key"]]["pk"]
        sig_bytes = bytes.fromhex(vec["signatureHex"])
        if len(pk_bytes) != SLHDSA_PK_LEN:
            raise AssertionError(f"SLH-DSA pk len {len(pk_bytes)} != {SLHDSA_PK_LEN}")
        if len(sig_bytes) != SLHDSA_SIG_LEN:
            raise AssertionError(f"SLH-DSA sig {vec_name} len {len(sig_bytes)} != {SLHDSA_SIG_LEN}")
        slh_json["vectors"][vec_name] = {
            "key": vec["key"],
            "digest": "0x" + vec["digestHex"],
            "signature": "0x" + vec["signatureHex"],
        }

    mldsa_path = FIXTURES_DIR / "mldsa44_vectors.json"
    slh_path = FIXTURES_DIR / "slhdsa128s_vectors.json"
    mldsa_path.write_text(json.dumps(mldsa_json, indent=2) + "\n", encoding="utf-8")
    slh_path.write_text(json.dumps(slh_json, indent=2) + "\n", encoding="utf-8")

    print(
        f"Generated {mldsa_path.relative_to(ROOT)}: "
        f"{len(mldsa_json['keys'])} keys, {len(mldsa_json['vectors'])} vectors"
    )
    print(
        f"Generated {slh_path.relative_to(ROOT)}: "
        f"{len(slh_json['keys'])} keys, {len(slh_json['vectors'])} vectors"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
