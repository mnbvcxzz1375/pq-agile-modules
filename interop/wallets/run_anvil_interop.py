#!/usr/bin/env python3
"""Live Anvil end-to-end interoperability suite for HybridAgileValidator across
three pinned upstream ERC-7579 smart accounts (test-only external interop harness;
none of these upstream wallets or EntryPoint are imported by `src/`):

  1. Rhinestone Safe7579 + Official Safe v1.4.1 proxy (external GPL-3.0 / LGPL-3.0-only)
  2. Biconomy Nexus v1.2.1 UUPS proxy (MIT) with K1Validator default & ERC-7579 module install
  3. OpenZeppelin AccountERC7579 v5.7 (MIT)

All three wallets install the EXACT SAME deployed HybridAgileValidator singleton via
ERC-7579 Type 1 (`isModuleInstalled(1, validator, "") == true`) against canonical
eth-infinitism EntryPoint v0.7.0 (GPL-3.0, test-only) and execute real on-chain
EntryPoint.handleOps bundles, real ERC-1271 isValidSignature checks, and real
FIPS 205 SLH-DSA-128s emergency freeze / swap / timelock / UNCONFIRMED / confirm flows
with REAL dynamically signed FIPS 204 ML-DSA-44 (ZKNox) and FIPS 205 SLH-DSA-SHA2-128s
(Skale) signatures over live Anvil JSON-RPC.
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import socket
import subprocess
import sys
import time
import urllib.request
from pathlib import Path
from typing import Any, Dict, List, Tuple

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(REPO_ROOT / "scripts"))
from gen_fixtures import expand_mldsa44_pk_flat  # noqa: E402

SCRIPTS_DIR = REPO_ROOT / "scripts"
ENTRYPOINT_V07_ADDR = "0x0000000071727De22E5E9d8BAf0edAc6f37da032"
ERC1271_MAGIC_WORD = "0x1626ba7e" + "00" * 28
ERC1271_INVALID_WORD = "0xffffffff" + "00" * 28
FAILED_OP_SELECTOR = "0x220266b6"  # FailedOp(uint256,string)

# Default Anvil account #0 (deployer/bundler) and deterministic ECDSA slot keys.
DEPLOYER_PK = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80"
DEPLOYER_ADDR = "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266"
BENEFICIARY_ADDR = "0x70997970C51812dc3A010C7d01b50e0d17dc79C8"
DAPP_SENDER = "0x2222222222222222222222222222222222222222"
DEAD_OWNER = "0x000000000000000000000000000000000000dEaD"

SAFE_ECC_PK = "0x" + "11" * 32
NEXUS_ECC_PK = "0x" + "22" * 32
OZ_ECC_PK = "0x" + "33" * 32

F1600_EXPECTED_CODEHASH = "0xc81c32521076a8d972e911488f29316721043e88b33e02914caae8432b89c20b"

NODE_PQ_HELPER = r"""
const fs = require("fs");
const path = require("path");
const { ml_dsa44 } = require(path.join(process.argv[1], "node_modules/@noble/post-quantum/ml-dsa.js"));
const { slh_dsa_sha2_128s } = require(path.join(process.argv[1], "node_modules/@noble/post-quantum/slh-dsa.js"));
const { keccak_256 } = require(path.join(process.argv[1], "node_modules/@noble/hashes/sha3.js"));

const req = JSON.parse(fs.readFileSync(0, "utf8"));
if (req.op === "keygen") {
  const out = { mldsa: {}, slh: {} };
  for (const [name, seedHex] of Object.entries(req.mldsaSeeds || {})) {
    const kp = ml_dsa44.keygen(Buffer.from(seedHex, "hex"));
    out.mldsa[name] = {
      publicKeyHex: Buffer.from(kp.publicKey).toString("hex"),
      secretKeyHex: Buffer.from(kp.secretKey).toString("hex"),
    };
  }
  for (const [name, seedHex] of Object.entries(req.slhSeeds || {})) {
    const kp = slh_dsa_sha2_128s.keygen(Buffer.from(seedHex, "hex"));
    out.slh[name] = {
      publicKeyHex: Buffer.from(kp.publicKey).toString("hex"),
      secretKeyHex: Buffer.from(kp.secretKey).toString("hex"),
    };
  }
  process.stdout.write(JSON.stringify(out));
} else if (req.op === "sign_mldsa") {
  const sig = ml_dsa44.sign(
    Buffer.from(req.digestHex, "hex"),
    Buffer.from(req.secretKeyHex, "hex"),
    { extraEntropy: false }
  );
  process.stdout.write(JSON.stringify({ sigHex: Buffer.from(sig).toString("hex") }));
} else if (req.op === "sign_slh") {
  const sig = slh_dsa_sha2_128s.sign(
    Buffer.from(req.digestHex, "hex"),
    Buffer.from(req.secretKeyHex, "hex"),
    { extraEntropy: false }
  );
  process.stdout.write(JSON.stringify({ sigHex: Buffer.from(sig).toString("hex") }));
} else if (req.op === "keccak256") {
  const h = keccak_256(Buffer.from(req.dataHex, "hex"));
  process.stdout.write(JSON.stringify({ hashHex: Buffer.from(h).toString("hex") }));
} else {
  throw new Error("unknown op: " + req.op);
}
"""


class JsonRpcError(RuntimeError):
    def __init__(self, method: str, error: Dict[str, Any]):
        super().__init__(f"RPC {method} error: {error}")
        self.error = error


def run_cmd(args: List[str], env: Dict[str, str] | None = None, check: bool = True) -> subprocess.CompletedProcess[str]:
    merged_env = os.environ.copy()
    merged_env["PATH"] = f"{Path.home() / '.foundry' / 'bin'}:{merged_env.get('PATH', '')}"
    if env:
        merged_env.update(env)
    proc = subprocess.run(args, capture_output=True, text=True, env=merged_env)
    if check and proc.returncode != 0:
        raise RuntimeError(f"Command failed ({proc.returncode}): {' '.join(args)}\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}")
    return proc


def node_pq(payload: Dict[str, Any]) -> Dict[str, Any]:
    proc = subprocess.run(
        ["node", "-e", NODE_PQ_HELPER, str(SCRIPTS_DIR)],
        input=json.dumps(payload),
        capture_output=True,
        text=True,
        check=True,
    )
    return json.loads(proc.stdout)


def keccak256_bytes(data: bytes) -> str:
    return "0x" + node_pq({"op": "keccak256", "dataHex": data.hex()})["hashHex"]


def find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def rpc_call(url: str, method: str, params: List[Any]) -> Any:
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode()
    req = urllib.request.Request(url, data=body, headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=30) as resp:
        data = json.loads(resp.read().decode())
    if "error" in data:
        raise JsonRpcError(method, data["error"])
    return data["result"]


def load_bytecode(json_path: Path) -> str:
    art = json.loads(json_path.read_text())
    bc = art["bytecode"]
    if isinstance(bc, dict):
        bc = bc["object"]
    return bc if bc.startswith("0x") else "0x" + bc


def cast_addr(pk: str) -> str:
    return run_cmd(["cast", "wallet", "address", "--private-key", pk]).stdout.strip()


def cast_sign_digest(pk: str, digest_hex: str) -> str:
    return run_cmd(["cast", "wallet", "sign", "--no-hash", "--private-key", pk, digest_hex]).stdout.strip()


def cast_abi_encode(sig: str, *args: str) -> str:
    return run_cmd(["cast", "abi-encode", sig, *args]).stdout.strip()


def cast_calldata(sig: str, *args: str) -> str:
    return run_cmd(["cast", "calldata", sig, *args]).stdout.strip()


def cast_call(rpc_url: str, to: str, sig: str, *args: str, from_addr: str | None = None) -> str:
    cmd = ["cast", "call", "--rpc-url", rpc_url]
    if from_addr:
        cmd += ["--from", from_addr]
    cmd += [to, sig, *args]
    return run_cmd(cmd).stdout.strip()


def cast_send_ok(rpc_url: str, to: str, sig: str, *args: str, gas_limit: int = 30_000_000) -> Dict[str, Any]:
    proc = run_cmd([
        "cast", "send", "--rpc-url", rpc_url, "--private-key", DEPLOYER_PK,
        "--gas-limit", str(gas_limit), "--json", to, sig, *args,
    ])
    receipt = json.loads(proc.stdout)
    if receipt.get("status") != "0x1":
        raise RuntimeError(f"Transaction reverted ({sig}): {receipt}")
    return receipt


def deploy_raw(rpc_url: str, init_code_hex: str, gas_limit: int = 30_000_000) -> str:
    proc = run_cmd([
        "cast", "send", "--rpc-url", rpc_url, "--private-key", DEPLOYER_PK,
        "--gas-limit", str(gas_limit), "--json", "--create", init_code_hex,
    ])
    receipt = json.loads(proc.stdout)
    if receipt.get("status") != "0x1":
        raise RuntimeError(f"Deployment failed: {receipt}")
    return receipt["contractAddress"]


def deploy_with_args(rpc_url: str, bytecode_hex: str, ctor_sig: str | None = None, ctor_args: List[str] | None = None) -> str:
    init_code = bytecode_hex
    if ctor_sig:
        enc = cast_abi_encode(ctor_sig, *(ctor_args or []))
        init_code = bytecode_hex + enc[2:]
    return deploy_raw(rpc_url, init_code)


def resolve_solc_bin() -> str:
    env_bin = os.environ.get("SOLC_BIN")
    if env_bin:
        resolved = shutil.which(env_bin) or (env_bin if Path(env_bin).exists() else None)
        if not resolved:
            raise FileNotFoundError(f"SOLC_BIN={env_bin!r} not found")
        return resolved
    svm_bin = Path.home() / ".svm" / "0.8.30" / "solc-0.8.30"
    if svm_bin.exists():
        return str(svm_bin)
    found = shutil.which("solc")
    if not found:
        raise FileNotFoundError("solc not found on PATH or in ~/.svm/0.8.30")
    return found


def compile_frame_env_real_yul() -> str:
    solc_bin = resolve_solc_bin()
    proc = run_cmd([solc_bin, "--strict-assembly", "--evm-version", "osaka", "--optimize", "--bin", str(REPO_ROOT / "src/frame/FrameEnvReal.yul")])
    lines = [l.strip() for l in proc.stdout.splitlines()]
    idx = lines.index("Binary representation:")
    return "0x" + lines[idx + 1]


def build_init_config_bytes(
    ecc_addr: str,
    ml_adapter: str,
    ml_pk_hash: str,
    slh_adapter: str,
    em_slh_pk_hex: str,
    timelock_delay: int = 48 * 3600,
) -> str:
    ml_signer = "0x" + ml_adapter[2:].lower() + ml_pk_hash[2:].lower()
    em_signer = "0x" + slh_adapter[2:].lower() + em_slh_pk_hex.lower()
    zero_addr = "0x" + "00" * 20
    zero_b32 = "0x" + "00" * 32
    tuple_arg = f"([({ecc_addr},{zero_addr},{zero_b32},1),({ml_signer},{zero_addr},{zero_b32},2)],{em_signer},5,{timelock_delay})"
    return cast_abi_encode("f(((bytes,address,bytes32,uint8)[],bytes,uint8,uint64))", tuple_arg)


def pack_gas_limits(verif_gas: int, call_gas: int) -> str:
    return "0x" + ((verif_gas << 128) | call_gas).to_bytes(32, "big").hex()


def pack_gas_fees(max_prio: int, max_fee: int) -> str:
    return "0x" + ((max_prio << 128) | max_fee).to_bytes(32, "big").hex()


def encode_7579_single_execute(target: str, set_value: int) -> str:
    inner = cast_calldata("setValue(uint256)", str(set_value))
    exec_calldata = "0x" + target[2:].lower() + ("00" * 32) + inner[2:]
    mode = "0x" + ("00" * 32)
    return cast_calldata("execute(bytes32,bytes)", mode, exec_calldata)


def _pad32(data: bytes) -> bytes:
    rem = len(data) % 32
    return data if rem == 0 else data + b"\x00" * (32 - rem)


def _enc_u256(v: int) -> bytes:
    return v.to_bytes(32, "big")


def _enc_addr(addr: str) -> bytes:
    return b"\x00" * 12 + bytes.fromhex(addr[2:])


def _enc_bytes(data: bytes) -> bytes:
    return _enc_u256(len(data)) + _pad32(data)


def encode_two_sigs(sig0_hex: str, sig1_hex: str) -> str:
    """Pure-Python canonical `abi.encode(bytes[] [sig0, sig1])` (avoids Linux MAX_ARG_STRLEN)."""
    s0 = bytes.fromhex(sig0_hex[2:])
    s1 = bytes.fromhex(sig1_hex[2:])
    e0 = _enc_bytes(s0)
    e1 = _enc_bytes(s1)
    body = _enc_u256(0x20) + _enc_u256(2) + _enc_u256(0x40) + _enc_u256(0x40 + len(e0)) + e0 + e1
    return "0x" + body.hex()


def encode_packed_userop(op: Dict[str, Any]) -> bytes:
    """Pure-Python ABI encoding of one PackedUserOperation dynamic tuple."""
    init_code = bytes.fromhex(op["initCode"][2:])
    call_data = bytes.fromhex(op["callData"][2:])
    pm_data = bytes.fromhex(op["paymasterAndData"][2:])
    sig = bytes.fromhex(op["signature"][2:])

    head_size = 9 * 32
    enc_init = _enc_bytes(init_code)
    enc_call = _enc_bytes(call_data)
    enc_pm = _enc_bytes(pm_data)
    enc_sig = _enc_bytes(sig)

    off_init = head_size
    off_call = off_init + len(enc_init)
    off_pm = off_call + len(enc_call)
    off_sig = off_pm + len(enc_pm)

    head = (
        _enc_addr(op["sender"])
        + _enc_u256(int(op["nonce"]))
        + _enc_u256(off_init)
        + _enc_u256(off_call)
        + bytes.fromhex(op["accountGasLimits"][2:])
        + _enc_u256(int(op["preVerificationGas"]))
        + bytes.fromhex(op["gasFees"][2:])
        + _enc_u256(off_pm)
        + _enc_u256(off_sig)
    )
    return head + enc_init + enc_call + enc_pm + enc_sig


def encode_handle_ops_calldata(ops: List[Dict[str, Any]], beneficiary: str) -> str:
    selector = bytes.fromhex(keccak256_bytes(b"handleOps((address,uint256,bytes,bytes,bytes32,uint256,bytes32,bytes,bytes)[],address)")[2:10])
    encoded_ops = [encode_packed_userop(op) for op in ops]
    arr_head_size = len(ops) * 32
    offsets = []
    cur = arr_head_size
    for enc in encoded_ops:
        offsets.append(_enc_u256(cur))
        cur += len(enc)
    arr_payload = _enc_u256(len(ops)) + b"".join(offsets) + b"".join(encoded_ops)
    data = selector + _enc_u256(0x40) + _enc_addr(beneficiary) + arr_payload
    return "0x" + data.hex()


def encode_is_valid_signature_calldata(msg_hash: str, sig_hex: str) -> str:
    selector = bytes.fromhex("1626ba7e")
    sig_bytes = bytes.fromhex(sig_hex[2:])
    data = selector + bytes.fromhex(msg_hash[2:]) + _enc_u256(0x40) + _enc_bytes(sig_bytes)
    return "0x" + data.hex()


def decode_failed_op(revert_data_hex: str) -> Tuple[int, str]:
    """Decodes EntryPoint `error FailedOp(uint256 opIndex, string reason)` (0x220266b6)."""
    if not revert_data_hex.lower().startswith(FAILED_OP_SELECTOR):
        raise AssertionError(f"Expected FailedOp selector {FAILED_OP_SELECTOR}, got: {revert_data_hex}")
    raw = bytes.fromhex(revert_data_hex[10:])
    if len(raw) < 96:
        raise AssertionError(f"Truncated FailedOp payload: {revert_data_hex}")
    op_index = int.from_bytes(raw[0:32], "big")
    str_offset = int.from_bytes(raw[32:64], "big")
    str_len = int.from_bytes(raw[str_offset : str_offset + 32], "big")
    reason = raw[str_offset + 32 : str_offset + 32 + str_len].decode("utf-8")
    return op_index, reason


def assert_handle_ops_fails_aa24(rpc_url: str, op: Dict[str, Any], label: str) -> None:
    """Calls EntryPoint.handleOps via eth_call and asserts exact FailedOp(0, 'AA24 signature error')."""
    calldata = encode_handle_ops_calldata([op], BENEFICIARY_ADDR)
    try:
        res = rpc_eth_call(rpc_url, ENTRYPOINT_V07_ADDR, calldata)
        raise AssertionError(f"{label}: expected FailedOp(0, 'AA24 signature error'), but eth_call succeeded with {res}")
    except JsonRpcError as exc:
        err_data = exc.error.get("data", "")
        if not isinstance(err_data, str) or not err_data.startswith("0x"):
            raise AssertionError(f"{label}: RPC error missing revert data: {exc.error}") from exc
        op_idx, reason = decode_failed_op(err_data)
        assert op_idx == 0 and reason == "AA24 signature error", (
            f"{label}: expected FailedOp(0, 'AA24 signature error'), got FailedOp({op_idx}, {reason!r})"
        )


def rpc_send_tx(rpc_url: str, to: str, data_hex: str, gas_limit: int = 40_000_000) -> Dict[str, Any]:
    tx_hash = rpc_call(rpc_url, "eth_sendTransaction", [{
        "from": DEPLOYER_ADDR,
        "to": to,
        "data": data_hex,
        "gas": hex(gas_limit),
    }])
    for _ in range(100):
        receipt = rpc_call(rpc_url, "eth_getTransactionReceipt", [tx_hash])
        if receipt is not None:
            if receipt.get("status") != "0x1":
                raise RuntimeError(f"Transaction reverted: {receipt}")
            return receipt
        time.sleep(0.05)
    raise RuntimeError(f"Timed out waiting for receipt {tx_hash}")


def rpc_eth_call(rpc_url: str, to: str, data_hex: str, from_addr: str = DEPLOYER_ADDR) -> str:
    return rpc_call(rpc_url, "eth_call", [{"from": from_addr, "to": to, "data": data_hex}, "latest"])


def format_userop_tuple(op: Dict[str, Any]) -> str:
    return (
        f"({op['sender']},{op['nonce']},{op['initCode']},{op['callData']},"
        f"{op['accountGasLimits']},{op['preVerificationGas']},{op['gasFees']},"
        f"{op['paymasterAndData']},{op['signature']})"
    )


def build_and_sign_userop(
    rpc_url: str,
    validator: str,
    sender: str,
    nonce: int,
    target: str,
    target_val: int,
    ecc_pk: str,
    pq_kind: str,
    pq_key_info: Dict[str, Any],
) -> Tuple[Dict[str, Any], str]:
    call_data = encode_7579_single_execute(target, target_val)
    op = {
        "sender": sender,
        "nonce": str(nonce),
        "initCode": "0x",
        "callData": call_data,
        "accountGasLimits": pack_gas_limits(8_000_000, 500_000),
        "preVerificationGas": "100000",
        "gasFees": pack_gas_fees(1_000_000_000, 1_000_000_000),
        "paymasterAndData": "0x",
        "signature": "0x",
    }
    user_op_hash = cast_call(
        rpc_url,
        ENTRYPOINT_V07_ADDR,
        "getUserOpHash((address,uint256,bytes,bytes,bytes32,uint256,bytes32,bytes,bytes))(bytes32)",
        format_userop_tuple(op),
    )
    digest = cast_call(rpc_url, validator, "userOpDigest(address,bytes32)(bytes32)", sender, user_op_hash)
    ecdsa_sig = cast_sign_digest(ecc_pk, digest)

    if pq_kind == "mldsa":
        raw_sig = node_pq({"op": "sign_mldsa", "digestHex": digest[2:], "secretKeyHex": pq_key_info["secretKeyHex"]})["sigHex"]
        pq_sig = "0x" + pq_key_info["expandedPkHex"] + raw_sig
    elif pq_kind == "slh":
        raw_sig = node_pq({"op": "sign_slh", "digestHex": digest[2:], "secretKeyHex": pq_key_info["secretKeyHex"]})["sigHex"]
        pq_sig = "0x" + raw_sig
    else:
        raise ValueError(pq_kind)

    op["signature"] = encode_two_sigs(ecdsa_sig, pq_sig)
    return op, digest


def assert_slot_status(rpc_url: str, validator: str, account: str, slot_idx: int, expected: int) -> None:
    out = cast_call(rpc_url, validator, "getSlot(address,uint8)(((bytes,address,bytes32,uint8),uint8))", account, str(slot_idx))
    # cast formats tuple as `((0x..., 0x..., 0x..., 2), 2)` — extract trailing uint8 status before closing `)`.
    status_str = out.rstrip(")").rsplit(",", 1)[-1].strip()
    actual = int(status_str)
    assert actual == expected, f"Slot {slot_idx} status for {account}: got {actual}, want {expected} (raw={out})"


def main() -> None:
    safe_dir = Path(os.environ.get("SAFE7579_DIR", "/tmp/wallets-work/safe7579"))
    nexus_dir = Path(os.environ.get("NEXUS_DIR", "/tmp/wallets-work/nexus"))
    ep07_json = Path(os.environ.get("ENTRYPOINT_V07_JSON", "/tmp/wallets-work/account-abstraction-v07/out/EntryPoint.sol/EntryPoint.json"))

    safe_singleton_json = safe_dir / "node_modules/@safe-global/safe-contracts/build/artifacts/contracts/Safe.sol/Safe.json"
    safe_factory_json = safe_dir / "node_modules/@safe-global/safe-contracts/build/artifacts/contracts/proxies/SafeProxyFactory.sol/SafeProxyFactory.json"
    safe7579_json = safe_dir / "out/Safe7579.sol/Safe7579.json"
    safe7579_launchpad_json = safe_dir / "out/Safe7579Launchpad.sol/Safe7579Launchpad.json"
    nexus_json = nexus_dir / "out/Nexus.sol/Nexus.json"
    nexus_bootstrap_json = nexus_dir / "out/NexusBootstrap.sol/NexusBootstrap.json"
    nexus_factory_json = nexus_dir / "out/NexusAccountFactory.sol/NexusAccountFactory.json"
    nexus_k1_json = nexus_dir / "out/K1Validator.sol/K1Validator.json"

    for p in [
        ep07_json, safe_singleton_json, safe_factory_json, safe7579_json, safe7579_launchpad_json,
        nexus_json, nexus_bootstrap_json, nexus_factory_json, nexus_k1_json,
        REPO_ROOT / "out/HybridAgileValidator.sol/HybridAgileValidator.json",
        REPO_ROOT / "out/ZKNOX_dilithium.sol/ZKNOX_dilithium.json",
        REPO_ROOT / "out/SLHDSAVerifier.sol/SLHDSAVerifier.json",
        REPO_ROOT / "out/PlainOZAccountERC7579.sol/PlainOZAccountERC7579.json",
    ]:
        if not p.exists():
            raise FileNotFoundError(f"Missing required artifact: {p}")

    # Generate real NIST FIPS 204 ML-DSA-44 and FIPS 205 SLH-DSA-128s keys for all 3 wallets + Safe swap key.
    print("[1/7] Generating real FIPS 204 ML-DSA-44 & FIPS 205 SLH-DSA-128s keys via @noble/post-quantum...")
    mldsa_names = ["safe_ml", "nexus_ml", "oz_ml"]
    slh_names = ["safe_em", "nexus_em", "oz_em", "safe_swap_slh"]
    mldsa_seeds = {n: hashlib.sha256(f"anvil-interop/mldsa/{n}".encode()).hexdigest() for n in mldsa_names}
    slh_seeds = {
        n: (hashlib.sha256(f"anvil-interop/slh/{n}/0".encode()).digest()
            + hashlib.sha256(f"anvil-interop/slh/{n}/1".encode()).digest()[:16]).hex()
        for n in slh_names
    }
    pq_keys = node_pq({"op": "keygen", "mldsaSeeds": mldsa_seeds, "slhSeeds": slh_seeds})
    for info in pq_keys["mldsa"].values():
        expanded = expand_mldsa44_pk_flat(bytes.fromhex(info["publicKeyHex"]))
        info["expandedPkHex"] = expanded.hex()
        info["pkHash"] = keccak256_bytes(expanded)

    port = find_free_port()
    rpc_url = f"http://127.0.0.1:{port}"
    print(f"[2/7] Starting live Anvil (Osaka) node at {rpc_url}...")
    anvil_env = os.environ.copy()
    anvil_env["PATH"] = f"{Path.home() / '.foundry' / 'bin'}:{anvil_env.get('PATH', '')}"
    anvil = subprocess.Popen(
        [
            "anvil", "--port", str(port), "--hardfork", "osaka",
            "--gas-limit", "60000000", "--code-size-limit", "24576", "--silent",
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
        env=anvil_env,
    )
    try:
        for _ in range(50):
            try:
                rpc_call(rpc_url, "eth_blockNumber", [])
                break
            except Exception:
                time.sleep(0.1)
        else:
            raise RuntimeError("Anvil failed to start")

        # Deploy canonical eth-infinitism EntryPoint v0.7.0 and etch at canonical v0.7 address.
        print("[3/7] Deploying canonical EntryPoint v0.7.0, PQ verifiers, FrameEnvReal.yul & shared HybridAgileValidator...")
        ep_tmp = deploy_raw(rpc_url, load_bytecode(ep07_json))
        ep_runtime = rpc_call(rpc_url, "eth_getCode", [ep_tmp, "latest"])
        rpc_call(rpc_url, "anvil_setCode", [ENTRYPOINT_V07_ADDR, ep_runtime])
        assert rpc_call(rpc_url, "eth_getCode", [ENTRYPOINT_V07_ADDR, "latest"]) == ep_runtime

        # Deploy ZKNox F1600Helper + ZKNOX_dilithium + ERC7913MlDsa44Adapter.
        f1600_hex = (REPO_ROOT / "lib/ethdilithium/test/f1600_170.hex").read_text().strip()
        f1600_raw = bytes.fromhex(f1600_hex[2:] if f1600_hex.startswith("0x") else f1600_hex)
        f1600_init = "0x61" + len(f1600_raw).to_bytes(2, "big").hex() + "8061000b5f395ff3" + f1600_raw.hex()
        f1600_addr = deploy_raw(rpc_url, f1600_init)
        f1600_code = bytes.fromhex(rpc_call(rpc_url, "eth_getCode", [f1600_addr, "latest"])[2:])
        assert keccak256_bytes(f1600_code) == F1600_EXPECTED_CODEHASH, "F1600Helper codehash mismatch"

        dilithium_addr = deploy_with_args(rpc_url, load_bytecode(REPO_ROOT / "out/ZKNOX_dilithium.sol/ZKNOX_dilithium.json"), "f(address)", [f1600_addr])
        ml_adapter = deploy_with_args(rpc_url, load_bytecode(REPO_ROOT / "out/ERC7913MlDsa44Adapter.sol/ERC7913MlDsa44Adapter.json"), "f(address)", [dilithium_addr])

        slh_verifier = deploy_raw(rpc_url, load_bytecode(REPO_ROOT / "out/SLHDSAVerifier.sol/SLHDSAVerifier.json"))
        slh_adapter = deploy_with_args(rpc_url, load_bytecode(REPO_ROOT / "out/ERC7913SlhDsa128sAdapter.sol/ERC7913SlhDsa128sAdapter.json"), "f(address)", [slh_verifier])

        frame_env_real = deploy_raw(rpc_url, compile_frame_env_real_yul())
        shared_validator = deploy_with_args(
            rpc_url,
            load_bytecode(REPO_ROOT / "out/HybridAgileValidator.sol/HybridAgileValidator.json"),
            "f(address)",
            [frame_env_real],
        )
        val_runtime_len = len(bytes.fromhex(rpc_call(rpc_url, "eth_getCode", [shared_validator, "latest"])[2:]))
        assert val_runtime_len <= 24576, f"HybridAgileValidator exceeded EIP-170: {val_runtime_len}"
        print(f"      Shared HybridAgileValidator deployed at {shared_validator} ({val_runtime_len} runtime bytes)")

        mock_target = deploy_raw(rpc_url, load_bytecode(REPO_ROOT / "out/MockTarget.sol/MockTarget.json"))

        # Deploy all THREE pinned upstream ERC-7579 smart accounts sharing the exact same HybridAgileValidator.
        print("[4/7] Deploying Safe7579 (Safe v1.4.1), Biconomy Nexus v1.2.1 (ERC-7579 module), and OZ AccountERC7579 v5.7...")
        safe_ecc = cast_addr(SAFE_ECC_PK)
        nexus_ecc = cast_addr(NEXUS_ECC_PK)
        oz_ecc = cast_addr(OZ_ECC_PK)
        zero_addr = "0x" + "00" * 20

        # --- Wallet 1: Rhinestone Safe7579 + Official Safe v1.4.1 ---
        safe_singleton = deploy_raw(rpc_url, load_bytecode(safe_singleton_json))
        safe_factory = deploy_raw(rpc_url, load_bytecode(safe_factory_json))
        safe7579 = deploy_raw(rpc_url, load_bytecode(safe7579_json))
        safe_launchpad = deploy_with_args(rpc_url, load_bytecode(safe7579_launchpad_json), "f(address,address)", [ENTRYPOINT_V07_ADDR, zero_addr])

        safe_init_cfg = build_init_config_bytes(
            safe_ecc, ml_adapter, pq_keys["mldsa"]["safe_ml"]["pkHash"], slh_adapter, pq_keys["slh"]["safe_em"]["publicKeyHex"]
        )
        add_safe7579_data = cast_calldata(
            "addSafe7579(address,(address,bytes,uint256)[],address[],uint8)",
            safe7579,
            f"[({shared_validator},{safe_init_cfg},1)]",
            "[]",
            "0",
        )
        safe_setup_data = cast_calldata(
            "setup(address[],uint256,address,bytes,address,address,uint256,address)",
            f"[{safe_ecc}]", "1", safe_launchpad, add_safe7579_data,
            zero_addr, zero_addr, "0", zero_addr,
        )
        safe_tx = cast_send_ok(
            rpc_url, safe_factory, "createProxyWithNonce(address,bytes,uint256)", safe_singleton, safe_setup_data, "1"
        )
        proxy_creation_topic = keccak256_bytes(b"ProxyCreation(address,address)")
        safe_proxy = None
        for lg in safe_tx["logs"]:
            if lg["topics"][0].lower() == proxy_creation_topic.lower():
                safe_proxy = "0x" + (lg["topics"][1][-40:] if len(lg["topics"]) >= 2 else lg["data"][2:66][-40:])
                break
        assert safe_proxy is not None, f"Could not find SafeProxy address in logs: {safe_tx['logs']}"
        assert cast_call(rpc_url, shared_validator, "isInitialized(address)(bool)", safe_proxy) == "true"
        assert cast_call(rpc_url, safe_proxy, "isModuleInstalled(uint256,address,bytes)(bool)", "1", shared_validator, "0x") == "true"
        print(f"      Wallet 1 (Safe v1.4.1 + Safe7579):      {safe_proxy}")

        # --- Wallet 2: Biconomy Nexus v1.2.1 (production K1Validator default + ERC-7579 module install, M4) ---
        k1_validator = deploy_raw(rpc_url, load_bytecode(nexus_k1_json))
        nexus_impl = deploy_with_args(
            rpc_url, load_bytecode(nexus_json), "f(address,address,bytes)", [ENTRYPOINT_V07_ADDR, k1_validator, DEAD_OWNER]
        )
        nexus_bootstrap = deploy_with_args(
            rpc_url, load_bytecode(nexus_bootstrap_json), "f(address,bytes)", [k1_validator, DEAD_OWNER]
        )
        nexus_factory = deploy_with_args(
            rpc_url, load_bytecode(nexus_factory_json), "f(address,address)", [nexus_impl, DEPLOYER_ADDR]
        )
        nexus_init_cfg = build_init_config_bytes(
            nexus_ecc, ml_adapter, pq_keys["mldsa"]["nexus_ml"]["pkHash"], slh_adapter, pq_keys["slh"]["nexus_em"]["publicKeyHex"]
        )
        bootstrap_call = cast_calldata("initNexusWithSingleValidatorNoRegistry(address,bytes)", shared_validator, nexus_init_cfg)
        nexus_init_data = cast_abi_encode("f(address,bytes)", nexus_bootstrap, bootstrap_call)
        nexus_salt = "0x" + "00" * 31 + "01"
        nexus_proxy = cast_call(rpc_url, nexus_factory, "computeAccountAddress(bytes,bytes32)(address)", nexus_init_data, nexus_salt)
        cast_send_ok(rpc_url, nexus_factory, "createAccount(bytes,bytes32)", nexus_init_data, nexus_salt)
        assert cast_call(rpc_url, shared_validator, "isInitialized(address)(bool)", nexus_proxy) == "true"
        assert cast_call(rpc_url, shared_validator, "isInitialized(address)(bool)", nexus_impl) == "false"
        assert cast_call(rpc_url, shared_validator, "isInitialized(address)(bool)", nexus_bootstrap) == "false"
        assert cast_call(rpc_url, nexus_proxy, "isModuleInstalled(uint256,address,bytes)(bool)", "1", shared_validator, "0x") == "true"
        print(f"      Wallet 2 (Biconomy Nexus v1.2.1):       {nexus_proxy}")

        # --- Wallet 3: OpenZeppelin AccountERC7579 v5.7 ---
        oz_wallet = deploy_with_args(
            rpc_url, load_bytecode(REPO_ROOT / "out/PlainOZAccountERC7579.sol/PlainOZAccountERC7579.json"), "f(address)", [ENTRYPOINT_V07_ADDR]
        )
        oz_init_cfg = build_init_config_bytes(
            oz_ecc, ml_adapter, pq_keys["mldsa"]["oz_ml"]["pkHash"], slh_adapter, pq_keys["slh"]["oz_em"]["publicKeyHex"]
        )
        cast_send_ok(rpc_url, oz_wallet, "initialize(address,bytes)", shared_validator, oz_init_cfg)
        assert cast_call(rpc_url, shared_validator, "isInitialized(address)(bool)", oz_wallet) == "true"
        assert cast_call(rpc_url, oz_wallet, "isModuleInstalled(uint256,address,bytes)(bool)", "1", shared_validator, "0x") == "true"
        print(f"      Wallet 3 (OpenZeppelin AccountERC7579): {oz_wallet}")

        # Fund all three smart accounts with 10 ETH each on live Anvil.
        ten_eth_hex = hex(10 * 10**18)
        for w in [safe_proxy, nexus_proxy, oz_wallet]:
            rpc_call(rpc_url, "anvil_setBalance", [w, ten_eth_hex])

        # --- TEST A: Simultaneous 3-wallet EntryPoint v0.7.0 handleOps bundle with REAL ECDSA + REAL ML-DSA-44 ---
        print("[5/7] Executing simultaneous 3-wallet EntryPoint.handleOps bundle with REAL ECDSA + ML-DSA-44...")
        val_int = int(shared_validator, 16)
        safe_nonce_0 = (val_int << 96) | 0        # Safe7579: validator in upper 160 bits
        nexus_nonce_0 = (val_int << 64) | 0       # Nexus NonceLib: [3B 0x00][1B mode=0x00][20B validator][8B seq]
        oz_nonce_0 = (val_int << 96) | 0          # OZ AccountERC7579: validator in upper 160 bits

        op_safe, _ = build_and_sign_userop(rpc_url, shared_validator, safe_proxy, safe_nonce_0, mock_target, 7579, SAFE_ECC_PK, "mldsa", pq_keys["mldsa"]["safe_ml"])
        op_nexus, _ = build_and_sign_userop(rpc_url, shared_validator, nexus_proxy, nexus_nonce_0, mock_target, 121, NEXUS_ECC_PK, "mldsa", pq_keys["mldsa"]["nexus_ml"])
        op_oz, _ = build_and_sign_userop(rpc_url, shared_validator, oz_wallet, oz_nonce_0, mock_target, 570, OZ_ECC_PK, "mldsa", pq_keys["mldsa"]["oz_ml"])

        bundle_receipt = rpc_send_tx(
            rpc_url,
            ENTRYPOINT_V07_ADDR,
            encode_handle_ops_calldata([op_safe, op_nexus, op_oz], BENEFICIARY_ADDR),
            gas_limit=40_000_000,
        )
        assert int(cast_call(rpc_url, mock_target, "callCount()(uint256)")) == 3
        assert int(cast_call(rpc_url, mock_target, "value()(uint256)")) == 570
        print(f"      PASS: All 3 real wallets executed in 1 handleOps tx (gasUsed={int(bundle_receipt['gasUsed'], 16):,})")

        # --- TEST B: Real ERC-1271 isValidSignature across all 3 real wallets (exact 32-byte ABI word check) ---
        print("[6/7] Verifying real ERC-1271 isValidSignature across Safe7579, Nexus, and OZ AccountERC7579...")
        msg_hash = keccak256_bytes(b"pq-agile-live-anvil-erc1271-order-v1")
        safe_pre_swap_1271_sig = ""
        for label, wallet, ecc_pk, ml_key in [
            ("Safe7579", safe_proxy, SAFE_ECC_PK, pq_keys["mldsa"]["safe_ml"]),
            ("Nexus", nexus_proxy, NEXUS_ECC_PK, pq_keys["mldsa"]["nexus_ml"]),
            ("OZ AccountERC7579", oz_wallet, OZ_ECC_PK, pq_keys["mldsa"]["oz_ml"]),
        ]:
            digest = cast_call(rpc_url, shared_validator, "erc1271Digest(address,address,bytes32)(bytes32)", wallet, DAPP_SENDER, msg_hash)
            ecdsa_sig = cast_sign_digest(ecc_pk, digest)
            ml_raw = node_pq({"op": "sign_mldsa", "digestHex": digest[2:], "secretKeyHex": ml_key["secretKeyHex"]})["sigHex"]
            inner_sig = encode_two_sigs(ecdsa_sig, "0x" + ml_key["expandedPkHex"] + ml_raw)
            prefixed_sig = "0x" + shared_validator[2:].lower() + inner_sig[2:]
            if label == "Safe7579":
                safe_pre_swap_1271_sig = prefixed_sig

            res_ok = rpc_eth_call(rpc_url, wallet, encode_is_valid_signature_calldata(msg_hash, prefixed_sig), from_addr=DAPP_SENDER)
            assert res_ok.lower() == ERC1271_MAGIC_WORD, f"{label} ERC-1271 failed: got {res_ok}"

            bad_ml_raw = ml_raw[:-2] + f"{(int(ml_raw[-2:], 16) ^ 1):02x}"
            bad_inner = encode_two_sigs(ecdsa_sig, "0x" + ml_key["expandedPkHex"] + bad_ml_raw)
            bad_prefixed = "0x" + shared_validator[2:].lower() + bad_inner[2:]
            res_bad = rpc_eth_call(rpc_url, wallet, encode_is_valid_signature_calldata(msg_hash, bad_prefixed), from_addr=DAPP_SENDER)
            assert res_bad.lower() == ERC1271_INVALID_WORD, f"{label} tampered ERC-1271 unexpectedly accepted: {res_bad}"
            print(f"      PASS: {label} ERC-1271 valid={res_ok[:10]}, tampered={res_bad[:10]}")

        # --- TEST C: Real SLH-DSA-128s Emergency Freeze + Exact AA24 + Cross-Wallet Isolation + Swap -> UNCONFIRMED -> Confirm ---
        print("[7/7] Executing REAL SLH-DSA-128s emergency freeze + swap + timelock + confirm on Safe7579...")
        freeze_action = cast_call(rpc_url, shared_validator, "actionHashFreeze(uint8,uint8)(bytes32)", "1", "0")
        freeze_digest = cast_call(rpc_url, shared_validator, "controlDigest(address,uint8,bytes32)(bytes32)", safe_proxy, "0", freeze_action)
        freeze_slh_sig = "0x" + node_pq({"op": "sign_slh", "digestHex": freeze_digest[2:], "secretKeyHex": pq_keys["slh"]["safe_em"]["secretKeyHex"]})["sigHex"]
        freeze_rcpt = cast_send_ok(rpc_url, shared_validator, "freeze(address,uint8,uint8,bytes)", safe_proxy, "1", "0", freeze_slh_sig)
        assert_slot_status(rpc_url, shared_validator, safe_proxy, 1, 2)  # SlotStatus.FROZEN == 2
        print(f"      Safe7579 Slot 1 frozen via real SLH-DSA-128s (gasUsed={int(freeze_rcpt['gasUsed'], 16):,})")

        # C1: Assert EXACT FailedOp(0, "AA24 signature error"), unchanged callCount==3, and ERC-1271==0xffffffff while frozen.
        frozen_safe_op, _ = build_and_sign_userop(rpc_url, shared_validator, safe_proxy, (val_int << 96) | 1, mock_target, 9999, SAFE_ECC_PK, "mldsa", pq_keys["mldsa"]["safe_ml"])
        assert_handle_ops_fails_aa24(rpc_url, frozen_safe_op, "Frozen Safe7579")
        assert int(cast_call(rpc_url, mock_target, "callCount()(uint256)")) == 3
        frozen_1271 = rpc_eth_call(rpc_url, safe_proxy, encode_is_valid_signature_calldata(msg_hash, safe_pre_swap_1271_sig), from_addr=DAPP_SENDER)
        assert frozen_1271.lower() == ERC1271_INVALID_WORD, f"Frozen Safe7579 ERC-1271 expected INVALID, got {frozen_1271}"

        # Nexus (explicit validator<<64 nonce seq 1) and OZ still execute cleanly while Safe7579 is frozen.
        op_nexus_2, _ = build_and_sign_userop(rpc_url, shared_validator, nexus_proxy, (val_int << 64) | 1, mock_target, 2222, NEXUS_ECC_PK, "mldsa", pq_keys["mldsa"]["nexus_ml"])
        op_oz_2, _ = build_and_sign_userop(rpc_url, shared_validator, oz_wallet, (val_int << 96) | 1, mock_target, 3333, OZ_ECC_PK, "mldsa", pq_keys["mldsa"]["oz_ml"])
        iso_rcpt = rpc_send_tx(
            rpc_url,
            ENTRYPOINT_V07_ADDR,
            encode_handle_ops_calldata([op_nexus_2, op_oz_2], BENEFICIARY_ADDR),
            gas_limit=30_000_000,
        )
        assert int(cast_call(rpc_url, mock_target, "callCount()(uint256)")) == 5
        print(f"      PASS: Safe7579 failed exact AA24 & ERC-1271=0xffffffff while Nexus (<<64 nonce) + OZ executed (gasUsed={int(iso_rcpt['gasUsed'], 16):,})")

        # Complete emergency swap on Safe7579: Slot 1 (ML-DSA-44) -> SLH-DSA-128s!
        swap_slh_signer = "0x" + slh_adapter[2:].lower() + pq_keys["slh"]["safe_swap_slh"]["publicKeyHex"].lower()
        zero_b32 = "0x" + "00" * 32
        new_slot_tuple = f"({swap_slh_signer},{zero_addr},{zero_b32},5)"
        prop_action = cast_call(rpc_url, shared_validator, "actionHashProposeSwap(uint8,(bytes,address,bytes32,uint8),uint8)(bytes32)", "1", new_slot_tuple, "0")
        prop_digest = cast_call(rpc_url, shared_validator, "controlDigest(address,uint8,bytes32)(bytes32)", safe_proxy, "0", prop_action)
        prop_slh_sig = "0x" + node_pq({"op": "sign_slh", "digestHex": prop_digest[2:], "secretKeyHex": pq_keys["slh"]["safe_em"]["secretKeyHex"]})["sigHex"]
        cast_send_ok(rpc_url, shared_validator, "proposeSwap(address,uint8,(bytes,address,bytes32,uint8),uint8,bytes)", safe_proxy, "1", new_slot_tuple, "0", prop_slh_sig)

        # Advance Anvil chain time by 48 hours + 1 second and execute swap.
        rpc_call(rpc_url, "evm_increaseTime", [48 * 3600 + 1])
        rpc_call(rpc_url, "evm_mine", [])
        cast_send_ok(rpc_url, shared_validator, "executeSwap(address)", safe_proxy)

        # Option-A S1/S3: after emergency executeSwap, Slot 1 MUST be UNCONFIRMED (3) and block daily UserOps with AA24!
        assert_slot_status(rpc_url, shared_validator, safe_proxy, 1, 3)  # SlotStatus.UNCONFIRMED == 3
        unconf_op, _ = build_and_sign_userop(
            rpc_url, shared_validator, safe_proxy, (val_int << 96) | 1, mock_target, 7777, SAFE_ECC_PK, "slh", pq_keys["slh"]["safe_swap_slh"]
        )
        assert_handle_ops_fails_aa24(rpc_url, unconf_op, "UNCONFIRMED Safe7579 pre-confirmSwap")

        # Confirm swap with owner slots [ECDSA + new SLH-DSA-128s].
        confirm_action = cast_call(rpc_url, shared_validator, "actionHashConfirmSwap()(bytes32)")
        confirm_digest = cast_call(rpc_url, shared_validator, "controlDigest(address,uint8,bytes32)(bytes32)", safe_proxy, "1", confirm_action)
        confirm_ecdsa = cast_sign_digest(SAFE_ECC_PK, confirm_digest)
        confirm_slh = "0x" + node_pq({"op": "sign_slh", "digestHex": confirm_digest[2:], "secretKeyHex": pq_keys["slh"]["safe_swap_slh"]["secretKeyHex"]})["sigHex"]
        cast_send_ok(rpc_url, shared_validator, "confirmSwap(address,bytes)", safe_proxy, encode_two_sigs(confirm_ecdsa, confirm_slh))
        assert_slot_status(rpc_url, shared_validator, safe_proxy, 1, 1)  # SlotStatus.ACTIVE == 1

        # Pre-swap epoch-0 ERC-1271 signature must remain permanently invalidated (S4/S8).
        stale_1271 = rpc_eth_call(rpc_url, safe_proxy, encode_is_valid_signature_calldata(msg_hash, safe_pre_swap_1271_sig), from_addr=DAPP_SENDER)
        assert stale_1271.lower() == ERC1271_INVALID_WORD, f"Pre-swap ERC-1271 unexpectedly still valid: {stale_1271}"

        # Execute post-swap UserOp on Safe7579 with [ECDSA + new SLH-DSA-128s]!
        op_safe_post_swap, _ = build_and_sign_userop(
            rpc_url, shared_validator, safe_proxy, (val_int << 96) | 1, mock_target, 8888, SAFE_ECC_PK, "slh", pq_keys["slh"]["safe_swap_slh"]
        )
        post_rcpt = rpc_send_tx(
            rpc_url,
            ENTRYPOINT_V07_ADDR,
            encode_handle_ops_calldata([op_safe_post_swap], BENEFICIARY_ADDR),
            gas_limit=20_000_000,
        )
        assert int(cast_call(rpc_url, mock_target, "value()(uint256)")) == 8888
        assert int(cast_call(rpc_url, mock_target, "callCount()(uint256)")) == 6
        print(f"      PASS: UNCONFIRMED blocked with AA24, confirmSwap activated SLH-DSA-128s, stale 1271 rejected, post-swap UserOp mined (gasUsed={int(post_rcpt['gasUsed'], 16):,})")
        print("\n=== ALL LIVE ANVIL REAL-WALLET INTEROP CHECKS PASSED (Safe7579 + Biconomy Nexus + OZ AccountERC7579) ===")
    finally:
        anvil.terminate()
        try:
            anvil.wait(timeout=5)
        except subprocess.TimeoutExpired:
            anvil.kill()


if __name__ == "__main__":
    main()
