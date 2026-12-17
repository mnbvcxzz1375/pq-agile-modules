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

This PR introduces `ERC7913MlDsa44Adapter` (`1,312 B` runtime at `optimizer_runs = 200` in `pq-agile-modules`; `2,926 B` runtime at `optimizer_runs = 1_000_000` in standalone `ETHDILITHIUM`, MIT), a stateless ERC-7913 (`ISigVerifier` / `IERC7913SignatureVerifier`) adapter for `ZKNOX_dilithium` (standard NIST FIPS 204 ML-DSA-44, pure mode, empty context) designed for direct plug-and-play use with OpenZeppelin `SignatureChecker.isValidSignatureNow` and ERC-7579 / ERC-4337 smart accounts. It implements the exact `keccak256(expandedPk)` account commitment pattern documented in `ZKNOX_dilithium.sol`'s NatSpec while enforcing `< q` coefficient canonicality (preventing `coeff + k*q` key aliasing) and strict non-reverting ERC-7913 semantics.

---

## Motivation: Three Integration Friction Points Solved

While integrating `ZKNOX_dilithium` (`perf/dot-kernels`) into an ERC-7579 / ERC-4337 hybrid validator (`pq-agile-modules`), we ran into three practical obstacles when wiring `ZKNOX_dilithium` directly behind OpenZeppelin's `SignatureChecker`:

### 1. Avoiding 21,216 B On-Chain Public-Key Storage (`663` Storage Slots -> `1` Slot)
`ZKNOX_dilithium.verify(bytes pk, bytes32 hash, bytes sig)` accepts ZKNox's flat pre-expanded ML-DSA-44 public key (`20 * 1056 + 96 = 21,216` bytes). In ERC-7913, a smart account stores each signer as `verifier (20 B) || key`. Storing `21,216 B` directly in account storage requires 663 `SSTORE` slots (~`13.3M` gas just to install/rotate a signer) and bloats every `SLOAD` during validation.

**Solution — 32-Byte Commitment Key Layout:**
- **ERC-7913 `key` (`32 B`)**: `keccak256(expandedPk)` (so the full ERC-7913 signer stored by an account is only **52 bytes**: `adapter (20 B) || pkHash (32 B)`).
- **ERC-7913 `signature` (`23,636 B`)**: `expandedPk (21,216 B) || rawSig (2,420 B)`.
- Inside `verify(key, hash, signature)`, the adapter checks exact lengths (`32` and `23,636`), checks `keccak256(signature[:21216]) == bytes32(key)`, verifies canonical flat-key shape and `< q` coefficient bounds, and only then delegates to `ZKNOX_dilithium`.

### 2. Preventing Permissionless `coeff + k*q` ERC-7913 Key Aliasing
`checkPubKeyCalldata` validates length and polynomial headers (`32` / `64`), but does not check `< q = 8,380,417` (`0x007fe001`) on the 5,120 packed 32-bit coefficients in `A_hat` and `t1`. Because `_matvecRowDotCalldata` shares ML-DSA-87's `_DBIAS` headroom, anyone without the secret key can add `+ q` to coefficients in `A_hat[0..3][0..2]` and produce `>= 2^3072` distinct blobs with distinct `keccak256` commitments that still verify on raw `ZKNOX_dilithium.verify` — violating ERC-7913's one-signer-one-encoding property.

**Solution — SWAR `< q` Canonicality Validation:**
`_isCanonicalPubKeyCalldata` verifies all 20 polynomial headers (`32`), the `tr` header (`64`), and all 640 polynomial words (5,120 packed 32-bit lanes) strictly `< q = 0x00800000 - 0x00001fff` via SWAR (`(w & 0xff800000...) | ((w + 0x00001fff...) & 0x00800000...) == 0`), closing `coeff + k*q` aliasing completely in both commitment derivation (`computeKeyCommitment` / `setKey`) and `verify`.

### 3. Strict Non-Reverting ERC-7913 Compliance (Catching `BadPubKeyBlob()` / `BadHelper()`) & Returnbomb Safety
`ZKNOX_dilithium.verify` reverts with `BadPubKeyBlob()` on malformed key headers and `BadHelper()` on helper codehash mismatch. In ERC-4337 `validateUserOp` and ERC-7913 callers, **reverts during signature verification are prohibited** — a malformed signature must cleanly return `0xffffffff` (`INVALID_SIGNATURE`) to avoid bundler reputation penalties and invalidation loops.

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

    if (!_isCanonicalPubKeyCalldata(expandedPk)) {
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
- **Zero reverts** on wrong lengths, commitment mismatches, non-canonical `>= q` coefficients, `BadPubKeyBlob()` / `BadHelper()` reverts, or malformed/oversized returndata (plus EIP-7702 delegated verifier rejection in the constructor).
- **Strictly `STATICCALL`** (`external view` + assembly `staticcall`), guaranteeing zero state mutation.
- **Bounded 32-byte returndata copy** (`0x00, 0x20`) + `eq(returndatasize(), 32)` + exact `bytes32(selector)` check, rejecting short, oversized, 64 KB return/revert bombs, or dirty-padding returns without risking an `abi.decode` panic or memory-expansion DoS.

---

## Measured Gas & Calldata Numbers

Measured on `solc 0.8.30`, `evm_version = "osaka"`, `via_ir = true`, split compiler profiles (`ERC7913MlDsa44Adapter` at `optimizer_runs = 200`, `ZKNOX_dilithium` at `optimizer_runs = 1_000_000`), `isolate = true`, using real NIST FIPS 204 ML-DSA-44 vectors generated with `@noble/post-quantum` and ZKNox's `f1600_170.hex` Keccak-f[1600] helper (`ffi = false`):

| Measurement | Gas | Notes |
|---|---:|---|
| Runtime bytecode size (`pq-agile-modules`, `runs = 200`) | `1,312 B` | Initcode: `1,547 B` (`2,926 B` / `3,161 B` in standalone `ETHDILITHIUM` at `runs = 1_000_000`) |
| `ERC7913MlDsa44Adapter.verify` (unit test, first call) | `807,801` | Includes cold warming + `keccak256(21,216 B)` commitment + SWAR `< q` canonical check (all 5,120 coefficients) + bounded `staticcall` to `ZKNOX_dilithium` (`797,926` gas at `runs = 1_000_000`) |
| `SignatureChecker.isValidSignatureNow` (unit test, warm second call) | `800,966` | Warm verifier & helper accounts through OpenZeppelin `SignatureChecker` |
| Full 4337 `validateUserOp` (`ECDSA + ML-DSA-44`, cold) | `837,952` | `handleOps` calldata: `24,708 B` (`sig=23,936 B`, `78,510` tokens) |
| Full 4337 `validateUserOp` (`P-256 EIP-7951 + ML-DSA-44`, cold) | `850,451` | `handleOps` calldata: `24,676 B` (`sig=23,904 B`, `78,475` tokens) |

### Note on Calldata Layout vs. SSTORE2 (ZKNox ADR-007 / ADR-010 & EIP-8037)
Passing the `21,216 B` `expandedPk` in calldata aligns directly with ZKNox's ADR-007 / ADR-010 rationale: avoiding multi-million-gas one-time SSTORE2 code-deposit costs (~4.3M+ gas today, and substantially more under state-creation gas repricings such as EIP-8037) keeps account creation and key rotation affordable. Under EIP-7623 (Pectra, `40 gas/nonzero B`), execution still dominates (`806,100` floor vs. `1,172,992` `validateUserOp` + standard calldata); under EIP-7976 (`64 gas/nonzero B`), L1 tx floors rise to `1,277,160` gas for `handleOps` (while L2 rollups avoid L1 calldata floors via EIP-4844 blobs). Accordingly, we intentionally keep this adapter calldata-backed with zero key-deployment overhead rather than proposing SSTORE2 as a default.

---

## Standalone PR Packaging Notes (Packaged on Fork `mnbvcxzz1375/ETHDILITHIUM@330ef79`)

Packaged cleanly on `mnbvcxzz1375/ETHDILITHIUM` branch `feat/erc7913-mldsa44-adapter` targeting `ZKNoxHQ/ETHDILITHIUM:perf/dot-kernels` with three repo-alignment adjustments:
1. **Interface dependency**: implements `ZKNoxHQ/ETHDILITHIUM`'s bundled `InterfaceVerifier/IVerifier.sol` (`ISigVerifier`, including `setKey(bytes)`) so `ETHDILITHIUM` adds zero new submodules.
2. **Compiler pragma**: uses `pragma solidity ^0.8.25;` matching `ETHDILITHIUM`'s existing contracts.
3. **Standalone test file**: dedicated `test/ERC7913MlDsa44Adapter.t.sol` using `DeployPKContract.flatKey()` with deterministic FIPS 204 signatures (zero Python FFI required), passing 9/9 tests on both default and `FOUNDRY_PROFILE=lite`.

---

## Test Coverage Included

Verified in `test/unit/ERC7913Adapters.t.sol` (13/13 tests passing with `ffi = false`):
- `test_constructors_revertOnZeroCodelessOrEip7702` (rejects `address(0)`, codeless EOA, and 23-byte EIP-7702 `0xef0100 || delegate` while accepting 23-byte non-`0xef` contracts)
- `test_mlDsa44Adapter_computeKeyCommitmentAndLaneBoundaries` (tests canonical commitment, bad lengths, bad/dirty polynomial & `tr` headers, and exhaustive 8-lane boundaries `q - 1` vs `q` / `0x007fffff` / `0x00800000` / `type(uint32).max`)
- `test_mlDsa44Adapter_validSignaturePassesThroughSignatureChecker` (verifies `f1600Helper.codehash` binding, two independent NIST ML-DSA-44 keypairs, direct `verify` and OpenZeppelin `SignatureChecker.isValidSignatureNow`)
- `test_mlDsa44Adapter_rejectsWrongDigestFlippedBitWrongPkHash` (tests wrong digest, single-bit flips in `c~`/`z`/`h`, wrong `pkHash`, all-zero 32-byte key, bit flip inside `expandedPk`, and off-by-one key/sig lengths)
- `test_mlDsa44Adapter_rejectsKeyAliasingAndCatchesInnerReverts` (proves raw `ZKNOX_dilithium.verify` accepts `orig + q` while adapter rejects it in `computeKeyCommitment` and `verify`; covers `t1` `orig + q` alias, `BadPubKeyBlob()`, all-zero blob, `0xffffffff` coeff, and real `ZKNOX_dilithium.BadHelper()` revert via `vm.etch`)
- `test_mlDsa44Adapter_neverRevertsOnMalformedInput` (256-run fuzz on arbitrary `(key, digest, sig)`)
- `test_mlDsa44Adapter_neverRevertsOnMutatedCommittedBlob` (256-run fuzz mutating random bytes inside a valid `21,216 B` blob *with a matching `keccak256` commitment*)
- `test_mlDsa44Adapter_neverRevertsOnMutatedRawSig` (256-run fuzz mutating random bytes inside an exact-length `2,420 B` ML-DSA-44 signature against a valid committed `expandedPk`)
- `test_adapters_catchRevertingAndMalformedReturnVerifiers` (inner custom-error revert, 64 KB revert bomb, arithmetic div-by-zero panic, empty/4B/31B/64B returndata, symmetric 64 KB returnbombs, dirty trailing padding, right-aligned selector, non-canonical bool `2`, `ATTEMPT_SSTORE` `STATICCALL` enforcement verifying `sstoreProbe == 0`, and exact canonical 32-byte success)
