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
SLHDSA_KEY_NAMES = ["emergency1", "emergency2", "slotHashPQ", "attackerSlh"]

# Deterministic Scenario 1-5 deployment & UserOp constants (shared verbatim with Scenarios4337.t.sol).
SCENARIO_CHAIN_ID = 31337
FIXED_DEPLOYER = bytes.fromhex("1111111111111111111111111111111111111111")
DAPP_SENDER = bytes.fromhex("2222222222222222222222222222222222222222")
ZERO_ADDRESS = b"\x00" * 20
ZERO_BYTES32 = b"\x00" * 32

# PackedUserOperation gas parameters (high verificationGasLimit for real ML-DSA-44 + SLH-DSA-128s).
USEROP_VERIFICATION_GAS_LIMIT = 8_000_000
USEROP_CALL_GAS_LIMIT = 500_000
USEROP_PRE_VERIFICATION_GAS = 100_000
USEROP_MAX_PRIORITY_FEE_PER_GAS = 1_000_000_000  # 1 gwei
USEROP_MAX_FEE_PER_GAS = 1_000_000_000  # 1 gwei

# AlgoFamily enum values matching IHybridAgileValidator.sol.
ALGO_FAMILY_LATTICE_MLDSA = 2
ALGO_FAMILY_HASH_SLHDSA = 5

# AuthKind enum values matching IHybridAgileValidator.sol.
AUTH_KIND_EMERGENCY = 0
AUTH_KIND_ALL_ORIGINAL = 1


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
    if (Object.prototype.hasOwnProperty.call(mldsaVectors, req.name)) {
      throw new Error(`Duplicate ML-DSA vector name: ${req.name}`);
    }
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
    if (Object.prototype.hasOwnProperty.call(slhVectors, req.name)) {
      throw new Error(`Duplicate SLH-DSA vector name: ${req.name}`);
    }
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
    for pkg in ("post-quantum", "hashes"):
        pkg_dir = SCRIPTS_DIR / "node_modules" / "@noble" / pkg
        if not pkg_dir.exists():
            raise SystemExit(
                f"Missing {pkg_dir}. Run `npm install --prefix scripts --no-package-lock` first."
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


def _abi_uint(value: int) -> bytes:
    if value < 0 or value >= (1 << 256):
        raise ValueError(f"uint256 out of range: {value}")
    return value.to_bytes(32, "big")


def _abi_address(addr: bytes) -> bytes:
    if len(addr) != 20:
        raise ValueError(f"Expected 20-byte address, got {len(addr)}")
    return (b"\x00" * 12) + addr


def _rlp_encode_uint(n: int) -> bytes:
    if n < 0:
        raise ValueError(f"RLP uint cannot be negative: {n}")
    if n == 0:
        return b"\x80"
    if n < 0x80:
        return bytes([n])
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 + len(raw)]) + raw


def _rlp_create_input(deployer: bytes, nonce: int) -> bytes:
    if len(deployer) != 20:
        raise ValueError(f"Expected 20-byte deployer, got {len(deployer)}")
    payload = b"\x94" + deployer + _rlp_encode_uint(nonce)
    if len(payload) >= 56:
        raise ValueError("Unexpectedly long CREATE RLP payload")
    return bytes([0xC0 + len(payload)]) + payload


def _encode_erc7579_execute_set_value(
    execute_sel: bytes, set_value_sel: bytes, mock_target: bytes, new_value: int
) -> bytes:
    """ABI-encode `account.execute(bytes32(0), abi.encodePacked(mockTarget, uint256(0), setValue(newValue)))`."""
    inner_call = set_value_sel + _abi_uint(new_value)
    exec_calldata = mock_target + _abi_uint(0) + inner_call
    padded_len = ((len(exec_calldata) + 31) // 32) * 32
    padded_exec = exec_calldata + (b"\x00" * (padded_len - len(exec_calldata)))
    return (
        execute_sel
        + ZERO_BYTES32  # mode = CALLTYPE_SINGLE (0x00) | EXECTYPE_DEFAULT (0x00)
        + _abi_uint(64)  # offset to executionCalldata
        + _abi_uint(len(exec_calldata))
        + padded_exec
    )


def _validate_unique_request_names(
    reqs: List[dict], label: str, existing: set[str] | None = None
) -> None:
    seen = set(existing) if existing is not None else set()
    for req in reqs:
        name = req["name"]
        if name in seen:
            raise ValueError(f"Duplicate {label} vector name: {name}")
        seen.add(name)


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
) -> Tuple[List[dict], List[dict], Dict[str, str]]:
    """Build deterministic Scenario 1-5 EIP-712 UserOpAuth, ERC1271Auth, and ControlAction
    signing requests for `test/integration/Scenarios4337.t.sol` on chainId = 31337.

    Deterministic `CREATE` deployment table from `FIXED_DEPLOYER` (`0x1111...1111`):
      nonce 0: EntryPoint (v0.9)
      nonce 1: MockFrameEnv
      nonce 2: HybridAgileValidator
      nonce 3: ReferenceFrameAccount
      nonce 4: ERC7913MlDsa44Adapter
      nonce 5: ERC7913SlhDsa128sAdapter
      nonce 6: MockTarget
    """
    # Pass 1: CREATE addresses, EIP-712 typehashes, domain labels, selectors, constants.
    b1 = keccak256_batch(
        {
            "create_0": _rlp_create_input(FIXED_DEPLOYER, 0),
            "create_1": _rlp_create_input(FIXED_DEPLOYER, 1),
            "create_2": _rlp_create_input(FIXED_DEPLOYER, 2),
            "create_3": _rlp_create_input(FIXED_DEPLOYER, 3),
            "create_4": _rlp_create_input(FIXED_DEPLOYER, 4),
            "create_5": _rlp_create_input(FIXED_DEPLOYER, 5),
            "create_6": _rlp_create_input(FIXED_DEPLOYER, 6),
            "eip712_domain_typehash": (
                b"EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"
            ),
            "ep_name": b"ERC4337",
            "ep_version": b"1",
            "val_name": b"HybridAgileValidator",
            "val_version": b"1",
            "packed_userop_typehash": (
                b"PackedUserOperation(address sender,uint256 nonce,bytes initCode,bytes callData,"
                b"bytes32 accountGasLimits,uint256 preVerificationGas,bytes32 gasFees,bytes paymasterAndData)"
            ),
            "userop_auth_typehash": b"UserOpAuth(address account,uint64 policyEpoch,bytes32 userOpHash)",
            "erc1271_auth_typehash": b"ERC1271Auth(address account,uint64 policyEpoch,address sender,bytes32 hash)",
            "control_action_typehash": (
                b"ControlAction(address account,uint64 policyEpoch,uint8 authKind,uint64 nonce,bytes32 actionHash)"
            ),
            "action_freeze_typehash": b"Freeze(uint8 slotIndex,uint8 auth)",
            "action_unfreeze_typehash": b"Unfreeze(uint8 slotIndex)",
            "action_propose_swap_typehash": (
                b"ProposeSwap(uint8 slotIndex,bytes32 signerHash,address frameVerifier,bytes32 frameKey,uint8 family,uint8 auth)"
            ),
            "action_cancel_swap_typehash": b"CancelSwap()",
            "action_confirm_swap_typehash": b"ConfirmSwap()",
            "action_revert_swap_typehash": b"RevertSwap()",
            "action_rotate_emerg_typehash": b"RotateEmergencyKey(bytes32 signerHash,uint8 family)",
            "sel_execute": b"execute(bytes32,bytes)",
            "sel_set_value": b"setValue(uint256)",
            "empty_bytes": b"",
            "erc1271_msg_hash": b"pq-agile-scenario1-erc1271-order",
        }
    )

    addr_entry_point = b1["create_0"][12:]
    addr_frame_env = b1["create_1"][12:]
    addr_validator = b1["create_2"][12:]
    addr_account = b1["create_3"][12:]
    addr_mldsa_adapter = b1["create_4"][12:]
    addr_slhdsa_adapter = b1["create_5"][12:]
    addr_mock_target = b1["create_6"][12:]

    addr_table = {
        "deployer": "0x" + FIXED_DEPLOYER.hex(),
        "entryPoint": "0x" + addr_entry_point.hex(),
        "frameEnv": "0x" + addr_frame_env.hex(),
        "validator": "0x" + addr_validator.hex(),
        "account": "0x" + addr_account.hex(),
        "mlDsaAdapter": "0x" + addr_mldsa_adapter.hex(),
        "slhDsaAdapter": "0x" + addr_slhdsa_adapter.hex(),
        "mockTarget": "0x" + addr_mock_target.hex(),
    }

    # ERC-7913 signer bytes for swap targets and rotated emergency key.
    slh_slot_signer = addr_slhdsa_adapter + slh_keys["slotHashPQ"]["pk"]
    attacker_slh_signer = addr_slhdsa_adapter + slh_keys["attackerSlh"]["pk"]
    attacker_mldsa2_signer = addr_mldsa_adapter + mldsa_keys["mldsaKey2"]["pkHash"]
    emerg2_signer = addr_slhdsa_adapter + slh_keys["emergency2"]["pk"]

    execute_sel = b1["sel_execute"][:4]
    set_value_sel = b1["sel_set_value"][:4]

    # UserOp calldatas for Scenarios 1, 2, 3, 5.
    userop_specs = {
        "s1_attacker": (0, 0, 999),  # (policyEpoch, seq, targetValue)
        "s1_postswap": (1, 0, 101),
        "s2_normal": (0, 0, 202),
        "s3_attacker": (1, 0, 999),
        "s3_normal": (2, 0, 303),
        "s5_post_qday": (1, 0, 505),
    }
    userop_calldatas = {
        name: _encode_erc7579_execute_set_value(execute_sel, set_value_sel, addr_mock_target, val)
        for name, (_, _, val) in userop_specs.items()
    }

    # Pass 2: Domain separators, signer hashes, calldata hashes, simple action hashes.
    b2_in: Dict[str, bytes] = {
        "ep_domain": (
            b1["eip712_domain_typehash"]
            + b1["ep_name"]
            + b1["ep_version"]
            + _abi_uint(SCENARIO_CHAIN_ID)
            + _abi_address(addr_entry_point)
        ),
        "val_domain": (
            b1["eip712_domain_typehash"]
            + b1["val_name"]
            + b1["val_version"]
            + _abi_uint(SCENARIO_CHAIN_ID)
            + _abi_address(addr_validator)
        ),
        "signer_hash_slh_slot": slh_slot_signer,
        "signer_hash_attacker_slh": attacker_slh_signer,
        "signer_hash_attacker_mldsa2": attacker_mldsa2_signer,
        "signer_hash_emerg2": emerg2_signer,
        "action_freeze_1_emerg": b1["action_freeze_typehash"] + _abi_uint(1) + _abi_uint(AUTH_KIND_EMERGENCY),
        "action_unfreeze_1": b1["action_unfreeze_typehash"] + _abi_uint(1),
        "action_cancel_swap": b1["action_cancel_swap_typehash"],
        "action_confirm_swap": b1["action_confirm_swap_typehash"],
        "action_revert_swap": b1["action_revert_swap_typehash"],
    }
    for name, cd in userop_calldatas.items():
        b2_in[f"cd_hash_{name}"] = cd
    b2 = keccak256_batch(b2_in)

    # Pass 3: Action hashes that depend on signer hashes + PackedUserOperation struct hashes + ERC-1271 struct hashes.
    account_gas_limits = _abi_uint((USEROP_VERIFICATION_GAS_LIMIT << 128) | USEROP_CALL_GAS_LIMIT)
    gas_fees = _abi_uint((USEROP_MAX_PRIORITY_FEE_PER_GAS << 128) | USEROP_MAX_FEE_PER_GAS)
    validator_nonce_prefix = int.from_bytes(addr_validator, "big") << 96

    b3_in: Dict[str, bytes] = {
        "action_propose_slot1_slh_emerg": (
            b1["action_propose_swap_typehash"]
            + _abi_uint(1)
            + b2["signer_hash_slh_slot"]
            + _abi_address(ZERO_ADDRESS)
            + ZERO_BYTES32
            + _abi_uint(ALGO_FAMILY_HASH_SLHDSA)
            + _abi_uint(AUTH_KIND_EMERGENCY)
        ),
        "action_propose_slot1_attacker_slh_emerg": (
            b1["action_propose_swap_typehash"]
            + _abi_uint(1)
            + b2["signer_hash_attacker_slh"]
            + _abi_address(ZERO_ADDRESS)
            + ZERO_BYTES32
            + _abi_uint(ALGO_FAMILY_HASH_SLHDSA)
            + _abi_uint(AUTH_KIND_EMERGENCY)
        ),
        "action_propose_slot0_attacker_mldsa2_emerg": (
            b1["action_propose_swap_typehash"]
            + _abi_uint(0)
            + b2["signer_hash_attacker_mldsa2"]
            + _abi_address(ZERO_ADDRESS)
            + ZERO_BYTES32
            + _abi_uint(ALGO_FAMILY_LATTICE_MLDSA)
            + _abi_uint(AUTH_KIND_EMERGENCY)
        ),
        "action_propose_slot0_slh_all": (
            b1["action_propose_swap_typehash"]
            + _abi_uint(0)
            + b2["signer_hash_slh_slot"]
            + _abi_address(ZERO_ADDRESS)
            + ZERO_BYTES32
            + _abi_uint(ALGO_FAMILY_HASH_SLHDSA)
            + _abi_uint(AUTH_KIND_ALL_ORIGINAL)
        ),
        "action_rotate_emerg2": (
            b1["action_rotate_emerg_typehash"]
            + b2["signer_hash_emerg2"]
            + _abi_uint(ALGO_FAMILY_HASH_SLHDSA)
        ),
        "erc1271_struct_epoch0": (
            b1["erc1271_auth_typehash"]
            + _abi_address(addr_account)
            + _abi_uint(0)
            + _abi_address(DAPP_SENDER)
            + b1["erc1271_msg_hash"]
        ),
        "erc1271_struct_epoch1": (
            b1["erc1271_auth_typehash"]
            + _abi_address(addr_account)
            + _abi_uint(1)
            + _abi_address(DAPP_SENDER)
            + b1["erc1271_msg_hash"]
        ),
    }
    for name, (_, seq, _) in userop_specs.items():
        nonce = validator_nonce_prefix | seq
        b3_in[f"uo_struct_{name}"] = (
            b1["packed_userop_typehash"]
            + _abi_address(addr_account)
            + _abi_uint(nonce)
            + b1["empty_bytes"]
            + b2[f"cd_hash_{name}"]
            + account_gas_limits
            + _abi_uint(USEROP_PRE_VERIFICATION_GAS)
            + gas_fees
            + b1["empty_bytes"]
        )
    b3 = keccak256_batch(b3_in)

    # Collect all action hashes into one lookup dict.
    action_hashes = {
        "freeze_1_emerg": b2["action_freeze_1_emerg"],
        "unfreeze_1": b2["action_unfreeze_1"],
        "cancel_swap": b2["action_cancel_swap"],
        "confirm_swap": b2["action_confirm_swap"],
        "revert_swap": b2["action_revert_swap"],
        "propose_slot1_slh_emerg": b3["action_propose_slot1_slh_emerg"],
        "propose_slot1_attacker_slh_emerg": b3["action_propose_slot1_attacker_slh_emerg"],
        "propose_slot0_attacker_mldsa2_emerg": b3["action_propose_slot0_attacker_mldsa2_emerg"],
        "propose_slot0_slh_all": b3["action_propose_slot0_slh_all"],
        "rotate_emerg2": b3["action_rotate_emerg2"],
    }

    # Control-plane digests to sign:
    #   (vector_name, algo, key_name, policy_epoch, auth_kind, authority_nonce, action_key).
    # `EMERGENCY` consumes `emergencyNonce`; `ALL_ORIGINAL` consumes `ownerNonce`.
    control_specs = [
        # Scenario 1: lattice compromised -> freeze(1), proposeSwap(1, slhDsaSlot), execute, confirmSwap
        ("s1_freeze1_emerg1", "slh", "emergency1", 0, AUTH_KIND_EMERGENCY, 0, "freeze_1_emerg"),
        ("s1_propose_slot1_slh_emerg1", "slh", "emergency1", 0, AUTH_KIND_EMERGENCY, 1, "propose_slot1_slh_emerg"),
        ("s1_confirm_slotHashPQ", "slh", "slotHashPQ", 1, AUTH_KIND_ALL_ORIGINAL, 0, "confirm_swap"),
        # Scenario 2: stolen emergency key -> attacker freezes & proposes, owner cancels, unfreezes, rotates
        ("s2_freeze1_emerg1", "slh", "emergency1", 0, AUTH_KIND_EMERGENCY, 0, "freeze_1_emerg"),
        (
            "s2_propose_attacker_emerg1",
            "slh",
            "emergency1",
            0,
            AUTH_KIND_EMERGENCY,
            1,
            "propose_slot1_attacker_slh_emerg",
        ),
        ("s2_cancel_mldsa1", "mldsa", "mldsaKey1", 0, AUTH_KIND_ALL_ORIGINAL, 0, "cancel_swap"),
        ("s2_unfreeze1_mldsa1", "mldsa", "mldsaKey1", 0, AUTH_KIND_ALL_ORIGINAL, 1, "unfreeze_1"),
        ("s2_rotate_emerg2_mldsa1", "mldsa", "mldsaKey1", 0, AUTH_KIND_ALL_ORIGINAL, 2, "rotate_emerg2"),
        ("s2_old_emerg1_freeze_rejected", "slh", "emergency1", 0, AUTH_KIND_EMERGENCY, 2, "freeze_1_emerg"),
        # Scenario 3: stolen emergency key + missed timelock -> execute, 2nd propose blocked (S3), revert, rotate
        (
            "s3_propose_attacker_emerg1",
            "slh",
            "emergency1",
            0,
            AUTH_KIND_EMERGENCY,
            0,
            "propose_slot1_attacker_slh_emerg",
        ),
        (
            "s3_second_propose_emerg1",
            "slh",
            "emergency1",
            1,
            AUTH_KIND_EMERGENCY,
            1,
            "propose_slot0_attacker_mldsa2_emerg",
        ),
        ("s3_revert_mldsa1", "mldsa", "mldsaKey1", 1, AUTH_KIND_ALL_ORIGINAL, 0, "revert_swap"),
        ("s3_rotate_emerg2_mldsa1", "mldsa", "mldsaKey1", 2, AUTH_KIND_ALL_ORIGINAL, 1, "rotate_emerg2"),
        ("s3_old_emerg1_freeze_rejected", "slh", "emergency1", 2, AUTH_KIND_EMERGENCY, 1, "freeze_1_emerg"),
        # Scenario 4: compromised lattice attacker cannot cancel or unfreeze legitimate swap (S5)
        ("s4_freeze1_emerg1", "slh", "emergency1", 0, AUTH_KIND_EMERGENCY, 0, "freeze_1_emerg"),
        ("s4_propose_slot1_slh_emerg1", "slh", "emergency1", 0, AUTH_KIND_EMERGENCY, 1, "propose_slot1_slh_emerg"),
        ("s4_attacker_cancel_mldsa1", "mldsa", "mldsaKey1", 0, AUTH_KIND_ALL_ORIGINAL, 0, "cancel_swap"),
        ("s4_attacker_unfreeze_mldsa1", "mldsa", "mldsaKey1", 0, AUTH_KIND_ALL_ORIGINAL, 0, "unfreeze_1"),
        # Scenario 5: Q-Day retire classical -> owner proposes swapping slot 0 ECDSA -> SLH-DSA
        ("s5_propose_retire_ecc_mldsa1", "mldsa", "mldsaKey1", 0, AUTH_KIND_ALL_ORIGINAL, 0, "propose_slot0_slh_all"),
    ]

    # Validate upfront uniqueness of all control_specs names across BOTH algorithms before building b4_in/b5_in.
    seen_control_names: set[str] = set()
    for spec in control_specs:
        vec_name = spec[0]
        if vec_name in seen_control_names:
            raise ValueError(f"Duplicate control_specs vector name across algorithms: {vec_name}")
        seen_control_names.add(vec_name)

    # Pass 4: EntryPoint userOpHashes, ControlAction struct hashes, final ERC-1271 digests.
    b4_in: Dict[str, bytes] = {
        "erc1271_digest_epoch0": b"\x19\x01" + b2["val_domain"] + b3["erc1271_struct_epoch0"],
        "erc1271_digest_epoch1": b"\x19\x01" + b2["val_domain"] + b3["erc1271_struct_epoch1"],
    }
    for name in userop_specs:
        b4_in[f"uo_hash_{name}"] = b"\x19\x01" + b2["ep_domain"] + b3[f"uo_struct_{name}"]
    for vec_name, _, _, epoch, auth_kind, nonce, action_key in control_specs:
        b4_in[f"ctrl_struct_{vec_name}"] = (
            b1["control_action_typehash"]
            + _abi_address(addr_account)
            + _abi_uint(epoch)
            + _abi_uint(auth_kind)
            + _abi_uint(nonce)
            + action_hashes[action_key]
        )
    b4 = keccak256_batch(b4_in)

    # Pass 5: UserOpAuth struct hashes and final ControlAction EIP-712 digests.
    b5_in: Dict[str, bytes] = {}
    for name, (epoch, _, _) in userop_specs.items():
        b5_in[f"uo_auth_struct_{name}"] = (
            b1["userop_auth_typehash"]
            + _abi_address(addr_account)
            + _abi_uint(epoch)
            + b4[f"uo_hash_{name}"]
        )
    for vec_name, _, _, _, _, _, _ in control_specs:
        b5_in[f"ctrl_digest_{vec_name}"] = b"\x19\x01" + b2["val_domain"] + b4[f"ctrl_struct_{vec_name}"]
    b5 = keccak256_batch(b5_in)

    # Pass 6: Final UserOpAuth EIP-712 digests.
    b6 = keccak256_batch(
        {
            f"uo_digest_{name}": b"\x19\x01" + b2["val_domain"] + b5[f"uo_auth_struct_{name}"]
            for name in userop_specs
        }
    )

    mldsa_reqs: List[dict] = [
        {
            "name": "s1_erc1271_epoch0_mldsa1",
            "key": "mldsaKey1",
            "digestHex": b4["erc1271_digest_epoch0"].hex(),
        },
        {
            "name": "s1_op_attacker_mldsa1",
            "key": "mldsaKey1",
            "digestHex": b6["uo_digest_s1_attacker"].hex(),
        },
        {
            "name": "s2_op_normal_mldsa1",
            "key": "mldsaKey1",
            "digestHex": b6["uo_digest_s2_normal"].hex(),
        },
        {
            "name": "s3_op_normal_mldsa1",
            "key": "mldsaKey1",
            "digestHex": b6["uo_digest_s3_normal"].hex(),
        },
        {
            "name": "s5_op_post_qday_mldsa1",
            "key": "mldsaKey1",
            "digestHex": b6["uo_digest_s5_post_qday"].hex(),
        },
    ]

    slh_reqs: List[dict] = [
        {
            "name": "s1_erc1271_epoch1_slotHashPQ",
            "key": "slotHashPQ",
            "digestHex": b4["erc1271_digest_epoch1"].hex(),
        },
        {
            "name": "s1_op_postswap_slotHashPQ",
            "key": "slotHashPQ",
            "digestHex": b6["uo_digest_s1_postswap"].hex(),
        },
        {
            "name": "s3_op_attacker_slh",
            "key": "attackerSlh",
            "digestHex": b6["uo_digest_s3_attacker"].hex(),
        },
        {
            "name": "s5_op_post_qday_slotHashPQ",
            "key": "slotHashPQ",
            "digestHex": b6["uo_digest_s5_post_qday"].hex(),
        },
    ]

    for vec_name, algo, key_name, _, _, _, _ in control_specs:
        req = {
            "name": vec_name,
            "key": key_name,
            "digestHex": b5[f"ctrl_digest_{vec_name}"].hex(),
        }
        if algo == "mldsa":
            mldsa_reqs.append(req)
        elif algo == "slh":
            slh_reqs.append(req)
        else:
            raise ValueError(f"Unknown algo: {algo}")

    return mldsa_reqs, slh_reqs, addr_table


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
    _validate_unique_request_names(mldsa_reqs, "ML-DSA unit")
    _validate_unique_request_names(slh_reqs, "SLH-DSA unit")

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

    # Second pass: Scenario 1-5 deterministic EIP-712 requests.
    extra_mldsa_reqs, extra_slh_reqs, addr_table = scenario_requests(mldsa_key_info, slh_key_info)
    all_mldsa_vectors = dict(first_pass["mldsaVectors"])
    all_slh_vectors = dict(first_pass["slhVectors"])
    _validate_unique_request_names(extra_mldsa_reqs, "ML-DSA scenario", existing=set(all_mldsa_vectors))
    _validate_unique_request_names(extra_slh_reqs, "SLH-DSA scenario", existing=set(all_slh_vectors))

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

    print("Deterministic CREATE address table (chainId=31337):")
    for label, addr in addr_table.items():
        print(f"  {label}: {addr}")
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
