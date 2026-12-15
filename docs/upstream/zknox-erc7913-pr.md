# ZKNox `ETHDILITHIUM` PR Draft — Non-Reverting Commitment-Key ERC-7913 Adapter

> **Target repository:** `ZKNoxHQ/ETHDILITHIUM` (Pull Request against `perf/dot-kernels` or `main`)
> **Pinned upstream commit verified against:** `ZKNoxHQ/ETHDILITHIUM@3c8a728c0fa795678397f1c81fbd8204ca49aae8` (`perf/dot-kernels`, MIT)
> **Status:** Ready to open as a standalone PR (source: `src/verifiers/ERC7913MlDsa44Adapter.sol`, tests: `test/unit/ERC7913Adapters.t.sol`)

---

## PR Title

`feat: add non-reverting commitment-key ERC7913MlDsa44Adapter for NIST FIPS 204 ML-DSA-44`

---

## Summary

This PR introduces `ERC7913MlDsa44Adapter` (`1,651 B` runtime bytecode, MIT), a stateless ERC-7913 (`IERC7913SignatureVerifier`) adapter for `ZKNOX_dilithium` (standard NIST FIPS 204 ML-DSA-44, pure mode, empty context) designed for direct plug-and-play use with OpenZeppelin `SignatureChecker.isValidSignatureNow` and ERC-7579 / ERC-4337 smart accounts.

---

## Motivation: Two Integration Friction Points Solved

While integrating `ZKNOX_dilithium` (`perf/dot-kernels`) into an ERC-7579 / ERC-4337 hybrid validator (`pq-agile-modules`), we ran into two practical obstacles when wiring `ZKNOX_dilithium` directly behind OpenZeppelin's `SignatureChecker`:

### 1. Avoiding 21,216 B On-Chain Public-Key Storage (`663` Storage Slots -> `1` Slot)
`ZKNOX_dilithium.verify(bytes pk, bytes32 hash, bytes sig)` accepts ZKNox's flat pre-expanded ML-DSA-44 public key (`20 * 1056 + 96 = 21,216` bytes). In ERC-7913, a smart account stores each signer as `verifier (20 B) || key`. Storing `21,216 B` directly in account storage requires 663 `SSTORE` slots (~`13.3M` gas just to install/rotate a signer) and bloats every `SLOAD` during validation.

**Solution — 32-Byte Commitment Key Layout:**
- **ERC-7913 `key` (`32 B`)**: `keccak256(expandedPk)` (so the full ERC-7913 signer stored by an account is only **52 bytes**: `adapter (20 B) || pkHash (32 B)`).
- **ERC-7913 `signature` (`23,636 B`)**: `expandedPk (21,216 B) || rawSig (2,420 B)`.
- Inside `verify(key, hash, signature)`, the adapter checks exact lengths (`32` and `23,636`), checks `keccak256(signature[:21216]) == bytes32(key)`, and only then delegates to `ZKNOX_dilithium`.

### 2. Strict Non-Reverting ERC-7913 Compliance (Catching `BadPubKeyBlob()`)
`ZKNOX_dilithium.verify` reverts with `BadPubKeyBlob()` when passed a `21,216`-byte blob containing an invalid polynomial length header (for example, an all-zero blob or a mutated length header word). In ERC-4337 `validateUserOp` and ERC-7913 callers, **reverts during signature verification are prohibited** — a malformed signature must cleanly return `0xffffffff` (`INVALID_SIGNATURE`) to avoid bundler reputation penalties and invalidation loops.

**Solution — Low-Level `staticcall` + Canonical Returndata Check:**
```solidity
function verify(bytes calldata key, bytes32 hash, bytes calldata signature) external view returns (bytes4) {
    if (key.length != PK_HASH_LEN || signature.length != SIGNATURE_LEN) {
        return INVALID_SIGNATURE;
    }

    bytes calldata expandedPk = signature[:EXPANDED_PK_LEN];
    if (keccak256(expandedPk) != bytes32(key)) {
        return INVALID_SIGNATURE;
    }

    bytes calldata rawSig = signature[EXPANDED_PK_LEN:];
    (bool ok, bytes memory result) =
        DILITHIUM_VERIFIER.staticcall(abi.encodeCall(IERC7913SignatureVerifier.verify, (expandedPk, hash, rawSig)));

    if (
        ok && result.length == 32
            && abi.decode(result, (bytes32)) == bytes32(IERC7913SignatureVerifier.verify.selector)
    ) {
        return IERC7913SignatureVerifier.verify.selector;
    }

    return INVALID_SIGNATURE;
}
```

Key properties:
- **Zero reverts** on wrong lengths, commitment mismatches, `BadPubKeyBlob()` reverts, out-of-range polynomial coefficients (`>= q`), or malformed returndata.
- **Strictly `STATICCALL`** (`external view` + `.staticcall`), guaranteeing zero state mutation.
- **Exact canonical 32-byte ABI `bytes4` check** (`result.length == 32 && abi.decode(result, (bytes32)) == bytes32(IERC7913SignatureVerifier.verify.selector)`), rejecting short/dirty trailing-bit returns without risking an `abi.decode` panic.

---

## Measured Gas & Calldata Numbers

Measured on `solc 0.8.30`, `evm_version = "osaka"`, `via_ir = true`, `optimizer_runs = 1_000_000`, using real NIST FIPS 204 ML-DSA-44 vectors generated with `@noble/post-quantum` and ZKNox's `f1600_170.hex` Keccak-f[1600] helper (`ffi = false`):

| Measurement | Gas | Notes |
|---|---:|---|
| Runtime bytecode size | `1,651 B` | Initcode: `1,824 B` |
| `ERC7913MlDsa44Adapter.verify` (warm unit test) | `742,668` | Includes `keccak256(21,216 B)` commitment check + `ZKNOX_dilithium` |
| `SignatureChecker.isValidSignatureNow` (warm unit test) | `743,262` | +594 gas OpenZeppelin ERC-7913 dispatch overhead |
| Full 4337 `validateUserOp` (`ECDSA + ML-DSA-44`, cold) | `822,305` | `handleOps` calldata: `24,708 B` (`sig=23,936 B`, `78,510` tokens) |
| Full 4337 `validateUserOp` (`P-256 EIP-7951 + ML-DSA-44`, cold) | `835,041` | `handleOps` calldata: `24,676 B` (`sig=23,904 B`, `78,475` tokens) |

### Note on EIP-7976 Calldata Floor & Future SSTORE2 Companion Option
Because the commitment layout passes the `21,216 B` `expandedPk` in calldata on each signature, under EIP-7623 (Pectra, `40 gas/nonzero B`) execution still dominates (`806,100` floor vs. `1,157,345` exec+calldata), whereas under **EIP-7976** (`64 gas/nonzero B`) the L1 tx floor rises to **`1,277,160` gas**. A natural follow-up companion adapter (`ERC7913MlDsa44Sstore2Adapter`, where `key` is a 20-byte SSTORE2 pointer address and `signature` is just the `2,420 B` raw FIPS 204 signature) can eliminate ~90% of per-tx L1 calldata for high-frequency L1 accounts while keeping the exact same `ZKNOX_dilithium` core. We kept this first PR focused on the zero-deployment-overhead 32-byte commitment adapter.

---

## Test Coverage Included

From `test/unit/ERC7913Adapters.t.sol` (all passing with `ffi = false`):
- `test_constructors_revertOnZeroAddressOrNoCode`
- `test_mlDsa44Adapter_validSignaturePassesThroughSignatureChecker` (verifies `f1600Helper.codehash` binding, two independent NIST ML-DSA-44 keypairs, direct `verify` and OpenZeppelin `SignatureChecker.isValidSignatureNow`)
- `test_mlDsa44Adapter_rejectsWrongDigestFlippedBitWrongPkHash` (tests wrong digest, single-bit flips in `c~`/`z`/`h`, wrong `pkHash`, bit flip inside `expandedPk`, and off-by-one key/sig lengths)
- `test_mlDsa44Adapter_catchesInnerBadPubKeyBlobRevert` (explicitly triggers `BadPubKeyBlob()` on `ZKNOX_dilithium` directly for corrupted header word and all-zero `21,216 B` blob, and verifies the adapter catches it and returns `0xffffffff`, plus out-of-range coefficient `>= q`)
- `test_mlDsa44Adapter_neverRevertsOnMalformedInput` (256-run fuzz on arbitrary `(key, digest, sig)`)
- `test_mlDsa44Adapter_neverRevertsOnMutatedCommittedBlob` (256-run fuzz mutating random bytes inside a valid `21,216 B` blob *with a matching `keccak256` commitment*, ensuring every run penetrates `ZKNOX_dilithium.verify` without reverting)
- `test_adapters_catchRevertingAndMalformedReturnVerifiers` (reverts, empty returns, 4-byte unpadded returns, 31-byte returns, dirty trailing bits)
