# ZKNox `ETHDILITHIUM` PR Draft — Non-Reverting Commitment-Key ERC-7913 Adapter

> **Target repository:** `ZKNoxHQ/ETHDILITHIUM` (Pull Request targeting branch **`perf/dot-kernels`** — where `ZKNOX_dilithium` accepts the `21,216 B` flat expanded key directly, unlike `main`'s 20-byte SSTORE2 pointer)
> **Related upstream context:** Addresses on-chain public-key storage overhead discussed in `ZKNoxHQ/ETHDILITHIUM#30` and complements the ERC-7913 canonical key-length checks from `main` #46 / `test/ethdilithium_pk_length.t.sol`
> **Pinned upstream commit verified against:** `ZKNoxHQ/ETHDILITHIUM@3c8a728c0fa795678397f1c81fbd8204ca49aae8` (`perf/dot-kernels`, MIT)
> **Status:** Ready to package as a standalone PR (prototype source: `src/verifiers/ERC7913MlDsa44Adapter.sol`, tests: `test/unit/ERC7913Adapters.t.sol` — see *Standalone PR Packaging Notes* below)

---

## PR Title

`feat: add non-reverting commitment-key ERC7913MlDsa44Adapter for NIST FIPS 204 ML-DSA-44`

---

## Summary

This PR introduces `ERC7913MlDsa44Adapter` (`936 B` runtime bytecode at `optimizer_runs = 200`, MIT), a stateless ERC-7913 (`ISigVerifier` / `IERC7913SignatureVerifier`) adapter for `ZKNOX_dilithium` (standard NIST FIPS 204 ML-DSA-44, pure mode, empty context) designed for direct plug-and-play use with OpenZeppelin `SignatureChecker.isValidSignatureNow` and ERC-7579 / ERC-4337 smart accounts. It implements the exact `keccak256(expandedPk)` account commitment pattern documented in `ZKNOX_dilithium.sol`'s NatSpec while adding strict non-reverting ERC-7913 semantics.

---

## Motivation: Two Integration Friction Points Solved

While integrating `ZKNOX_dilithium` (`perf/dot-kernels`) into an ERC-7579 / ERC-4337 hybrid validator (`pq-agile-modules`), we ran into two practical obstacles when wiring `ZKNOX_dilithium` directly behind OpenZeppelin's `SignatureChecker`:

### 1. Avoiding 21,216 B On-Chain Public-Key Storage (`663` Storage Slots -> `1` Slot)
`ZKNOX_dilithium.verify(bytes pk, bytes32 hash, bytes sig)` accepts ZKNox's flat pre-expanded ML-DSA-44 public key (`20 * 1056 + 96 = 21,216` bytes). In ERC-7913, a smart account stores each signer as `verifier (20 B) || key`. Storing `21,216 B` directly in account storage requires 663 `SSTORE` slots (~`13.3M` gas just to install/rotate a signer) and bloats every `SLOAD` during validation.

**Solution — 32-Byte Commitment Key Layout:**
- **ERC-7913 `key` (`32 B`)**: `keccak256(expandedPk)` (so the full ERC-7913 signer stored by an account is only **52 bytes**: `adapter (20 B) || pkHash (32 B)`).
- **ERC-7913 `signature` (`23,636 B`)**: `expandedPk (21,216 B) || rawSig (2,420 B)`.
- Inside `verify(key, hash, signature)`, the adapter checks exact lengths (`32` and `23,636`), checks `keccak256(signature[:21216]) == bytes32(key)`, and only then delegates to `ZKNOX_dilithium`.

### 2. Strict Non-Reverting ERC-7913 Compliance (Catching `BadPubKeyBlob()`) & Returnbomb Safety
`ZKNOX_dilithium.verify` reverts with `BadPubKeyBlob()` when passed a `21,216`-byte blob containing an invalid polynomial length header (for example, an all-zero blob or a mutated length header word). In ERC-4337 `validateUserOp` and ERC-7913 callers, **reverts during signature verification are prohibited** — a malformed signature must cleanly return `0xffffffff` (`INVALID_SIGNATURE`) to avoid bundler reputation penalties and invalidation loops.

**Solution — Bounded 32-Byte Assembly `staticcall` + Canonical Returndata Check:**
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
    bytes memory callData = abi.encodeCall(IERC7913SignatureVerifier.verify, (expandedPk, hash, rawSig));
    address verifier = DILITHIUM_VERIFIER;
    bool ok;
    bytes32 word;
    assembly ("memory-safe") {
        ok := staticcall(gas(), verifier, add(callData, 32), mload(callData), 0x00, 0x20)
        ok := and(ok, eq(returndatasize(), 32))
        word := mload(0x00)
    }

    // Require exact 32-byte canonical bytes4 encoding with zero trailing padding.
    if (ok && word == bytes32(IERC7913SignatureVerifier.verify.selector)) {
        return IERC7913SignatureVerifier.verify.selector;
    }

    return INVALID_SIGNATURE;
}
```

Key properties:
- **Zero reverts** on wrong lengths, commitment mismatches, `BadPubKeyBlob()` reverts, out-of-range polynomial coefficients (`>= q`), or malformed returndata.
- **Strictly `STATICCALL`** (`external view` + assembly `staticcall`), guaranteeing zero state mutation.
- **Bounded 32-byte returndata copy** (`0x00, 0x20`) + `eq(returndatasize(), 32)` + exact `bytes32(selector)` check, rejecting short, oversized, returnbomb, or dirty-padding returns without risking an `abi.decode` panic or memory-expansion DoS.

### Design Tradeoff: External Commitment Adapter vs. Direct `ZKNOX_dilithium` Patch
- **Patching `ZKNOX_dilithium` directly** to return `0xffffffff` instead of reverting `BadPubKeyBlob()` is a clean upstream improvement for direct callers who already pass the full `21,216 B` `expandedPk` as `pk` — and we would be happy to submit that small patch alongside or ahead of this adapter.
- However, a direct `ZKNOX_dilithium` patch alone does **not** solve ERC-7913's `key`-in-storage problem (`663` storage slots per signer). Keeping `ERC7913MlDsa44Adapter` as a thin stateless 32-byte commitment wrapper leaves `ZKNOX_dilithium`'s core assembly/ABI untouched while making it immediately consumable by any standard OpenZeppelin `SignatureChecker` / ERC-7579 account with a 52-byte signer (`adapter || pkHash`).

---

## Measured Gas & Calldata Numbers

Measured on `solc 0.8.30`, `evm_version = "osaka"`, `via_ir = true`, split compiler profiles (`ERC7913MlDsa44Adapter` at `optimizer_runs = 200`, `ZKNOX_dilithium` at `optimizer_runs = 1_000_000`), `isolate = true`, using real NIST FIPS 204 ML-DSA-44 vectors generated with `@noble/post-quantum` and ZKNox's `f1600_170.hex` Keccak-f[1600] helper (`ffi = false`):

| Measurement | Gas | Notes |
|---|---:|---|
| Runtime bytecode size | `936 B` | Initcode: `1,108 B` (`optimizer_runs = 200`) |
| `ERC7913MlDsa44Adapter.verify` (unit test, first call) | `750,110` | Includes cold account warming (`mlDsaAdapter` + `f1600Helper`) + `keccak256(21,216 B)` commitment check + bounded `staticcall` to `ZKNOX_dilithium` |
| `SignatureChecker.isValidSignatureNow` (unit test, warm second call) | `743,275` | Warm verifier & helper accounts through OpenZeppelin `SignatureChecker` |
| Full 4337 `validateUserOp` (`ECDSA + ML-DSA-44`, cold) | `780,261` | `handleOps` calldata: `24,708 B` (`sig=23,936 B`, `78,510` tokens) |
| Full 4337 `validateUserOp` (`P-256 EIP-7951 + ML-DSA-44`, cold) | `792,760` | `handleOps` calldata: `24,676 B` (`sig=23,904 B`, `78,475` tokens) |

### Note on Calldata Layout vs. SSTORE2 (ZKNox ADR-007 / ADR-010 & EIP-8037)
Passing the `21,216 B` `expandedPk` in calldata aligns directly with ZKNox's ADR-007 / ADR-010 rationale: avoiding multi-million-gas one-time SSTORE2 code-deposit costs (~4.3M+ gas today, and substantially more under state-creation gas repricings such as EIP-8037) keeps account creation and key rotation affordable. Under EIP-7623 (Pectra, `40 gas/nonzero B`), execution still dominates (`806,100` floor vs. `1,115,301` `validateUserOp` + standard calldata); under EIP-7976 (`64 gas/nonzero B`), L1 tx floors rise to `1,277,160` gas for `handleOps` (while L2 rollups avoid L1 calldata floors via EIP-4844 blobs). Accordingly, we intentionally keep this adapter calldata-backed with zero key-deployment overhead rather than proposing SSTORE2 as a default.

---

## Standalone PR Packaging Notes (Adapting From `pq-agile-modules` to `ZKNoxHQ/ETHDILITHIUM`)

When opening the actual PR against `ZKNoxHQ/ETHDILITHIUM`, three minor repo-alignment changes will be applied cleanly:
1. **Interface dependency**: replace OpenZeppelin's `import {IERC7913SignatureVerifier} from "@openzeppelin/contracts/interfaces/IERC7913.sol";` with `ZKNoxHQ/ETHDILITHIUM`'s bundled `InterfaceVerifier/IVerifier.sol` (or an inline 1-function `IERC7913SignatureVerifier` interface) so `ETHDILITHIUM` adds zero new submodules.
2. **Compiler pragma**: relax `pragma solidity ^0.8.30;` to `pragma solidity ^0.8.25;` matching `ETHDILITHIUM`'s existing compiler profile.
3. **Test file split**: extract only the ML-DSA-44 tests and `MockRawReturnVerifier` out of `pq-agile-modules/test/unit/ERC7913Adapters.t.sol` into a dedicated `test/ERC7913MlDsa44Adapter.t.sol` (omitting `ERC7913SlhDsa128sAdapter` and `SLHDSAVerifier`).

---

## Test Coverage Included

Verified in `test/unit/ERC7913Adapters.t.sol` (all passing with `ffi = false`):
- `test_constructors_revertOnZeroAddressOrNoCode`
- `test_mlDsa44Adapter_validSignaturePassesThroughSignatureChecker` (verifies `f1600Helper.codehash` binding, two independent NIST ML-DSA-44 keypairs, direct `verify` and OpenZeppelin `SignatureChecker.isValidSignatureNow`)
- `test_mlDsa44Adapter_rejectsWrongDigestFlippedBitWrongPkHash` (tests wrong digest, single-bit flips in `c~`/`z`/`h`, wrong `pkHash`, bit flip inside `expandedPk`, and off-by-one key/sig lengths)
- `test_mlDsa44Adapter_catchesInnerBadPubKeyBlobRevert` (explicitly triggers `BadPubKeyBlob()` on `ZKNOX_dilithium` directly for corrupted header word and all-zero `21,216 B` blob, and verifies the adapter catches it and returns `0xffffffff`, plus out-of-range coefficient `>= q`)
- `test_mlDsa44Adapter_neverRevertsOnMalformedInput` (256-run fuzz on arbitrary `(key, digest, sig)`)
- `test_mlDsa44Adapter_neverRevertsOnMutatedCommittedBlob` (256-run fuzz mutating random bytes inside a valid `21,216 B` blob *with a matching `keccak256` commitment*, ensuring every run penetrates `ZKNOX_dilithium.verify` without reverting)
- `test_mlDsa44Adapter_neverRevertsOnMutatedRawSig` (256-run fuzz mutating random bytes inside an exact-length `2,420 B` ML-DSA-44 signature against a valid committed `expandedPk`)
- `test_adapters_catchRevertingAndMalformedReturnVerifiers` (inner custom-error revert, inner arithmetic div-by-zero panic, empty returndata, 4-byte unpadded magic, 31-byte truncated returndata, 64-byte returndata, 64 KB returnbomb, dirty trailing padding on `bytes4`, non-canonical bool `2`, `ATTEMPT_SSTORE` `STATICCALL` enforcement verifying `sstoreProbe == 0`, and exact canonical 32-byte success)
