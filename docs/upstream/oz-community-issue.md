# OpenZeppelin `openzeppelin-accounts` Issue Proposal Draft

> **UNAUDITED / RESEARCH PROTOTYPE.** The reference implementation described below is an unaudited research prototype and must **not** be deployed to Ethereum mainnet or used to custody real assets.
> **Target repository:** `OpenZeppelin/openzeppelin-accounts` (GitHub Issue; ERC-7579 modules migrated here from `OpenZeppelin/openzeppelin-community-contracts` per `openzeppelin-community-contracts#308`)
> **Status:** Ready to submit

---

## Issue Title

`[Proposal] Cross-family post-quantum hybrid ERC-7579 validator with per-slot freeze, monotonic policyEpoch, and capped emergency swap`

---

## Motivation & Problem Statement

OpenZeppelin Contracts `v5.7.0` and `@openzeppelin/accounts-contracts` (`OpenZeppelin/openzeppelin-accounts`) already provide strong modular account primitives (`OpenAccount`, `AccountERC7579Hooked`, `SignatureChecker`, `ERC7913P256Verifier`, `ERC7579Multisig`, `ERC7579MultisigWeighted`, and ERC-7579 executors). With the recent shift toward stateless hash-based post-quantum verifiers (e.g., `leanSPHINCS` discussed in `openzeppelin-community-contracts#301`), the next missing piece at the account-module layer is a **crypto-agile hybrid validator** that composes classical and post-quantum ERC-7913 verifiers safely.

Building **crypto-agile post-quantum hybrid accounts** on top of ERC-7579 / ERC-7913 exposes three specific security requirements that threshold multisigs alone do not cover:

1. **Cryptographic Assumption-Class Diversity (not just signer count/weight)**:
   A 2-of-2 `ERC7579Multisig` with two ECDSA signers (or an ECDSA key + a P-256 passkey) still has a single cryptographic point of failure against a CRQC. Hybrid PQ accounts need an invariant enforced at install and on every key rotation: required slots (`2..4`) must span **`>= 2` distinct hardness assumption classes** (`ECC`, `LATTICE`, `HASH`) with **`>= 1` post-quantum class**, unique ERC-7913 signers, non-EOA signers on PQ slots, and an emergency key distinct from every slot signer.
2. **Per-Slot Freeze + Monotonic `policyEpoch` & Irreversible Classical Retirement**:
   When a cryptographic family suffers a break (or on "Q-Day" when retiring classical ECC), accounts need to:
   - Immediately **freeze** a broken slot (halting all daily `validateUserOp` and `isValidSignatureWithSender` calls) via a separate hash-based emergency key without granting that emergency key execution authority.
   - Isolate owner recovery nonces (`ownerNonce`) from emergency nonces (`emergencyNonce`) so a compromised emergency key cannot front-run and invalidate pending owner recovery transactions.
   - Bind ERC-4337, ERC-1271, and control-plane EIP-712 digests to a monotonically increasing **`policyEpoch`** so executing a key swap immediately invalidates all prior off-chain ERC-1271 signatures.
   - Permanently latch **`classicalRetired`** once the last `ECC` slot is replaced (or on pure-PQ initial install), preserving `classicalRetired`, `policyEpoch`, `ownerNonce`, and `emergencyNonce` as **ERC-7201 per-account tombstones** even across `onUninstall` / `onInstall`.
3. **Emergency-Key Takeover Cap (`UNCONFIRMED` State Machine)**:
   A common pitfall in emergency key recovery is that if the emergency key is compromised while the owner is offline for two timelock periods, the attacker can swap Slot 0, wait, swap Slot 1, and drain the account. Capping emergency swaps via an **`UNCONFIRMED` slot status** prevents an emergency-key-only attacker from ever replacing more than 1 slot, defers `classicalRetired` until owner `confirmSwap`, and lets the returning owner call `revertSwap` using the remaining original slots plus the saved `previousSlot`.

---

## Proposed Design (Validated Reference Prototype)

We built and tested a full MIT-licensed reference implementation built directly on OpenZeppelin `v5.7.0` (`AccountERC7579Hooked`, `SignatureChecker`, `ERC7913P256Verifier`, `EIP712`, ERC-7201 storage): https://github.com/mnbvcxzz1375/pq-agile-modules.

### Core Architecture for `@openzeppelin/accounts-contracts`

To keep scope focused and insulated from draft EIP-8141 changes, we propose contributing the **ERC-7579 / ERC-7913 core** as two clean units aligned with `OpenZeppelin/openzeppelin-accounts`'s existing `ERC7579Multisig` + `ERC7579MultisigValidator` split (with optional EIP-8141 `IFrameValidator` support left to downstream extensions):

1. **`HybridPolicyLib`** (`src/modules/HybridPolicyLib.sol`, pure library):
   - Maps `AlgoFamily` (`CLASSICAL_ECC`, `LATTICE_MLDSA`, `LATTICE_FALCON`, `HASH_LEANSPHINCS`, `HASH_SLHDSA`) -> `AssumptionClass` (`ECC`, `LATTICE`, `HASH`).
   - Enforces `2 <= slots <= 4`, valid ERC-7913 signer encoding (`len >= 20`, non-zero leading address), uniqueness (`DuplicateSigner`), `>= 2` distinct classes + `>= 1` PQ class (`InsufficientClassDiversity`), irreversible `classicalRetired` check, `HASH_SLHDSA` emergency family constraint, `EmergencySignerMatchesSlot` separation, and bounded timelocks `[1 hours, 30 days]` (`48 hours` default).
2. **`ERC7579HybridAgile` / `ERC7579HybridAgileValidator`** (derived from `src/modules/HybridAgileValidator.sol`):
     - **Validation (`validateUserOp`, `isValidSignatureWithSender`)**:
       - Requires every installed slot to be `SlotStatus.ACTIVE`, decodes `abi.encode(bytes[] sigs)` via an internal **zero-copy, overflow-safe calldata slicer (`HybridSigLib.trySliceSignatures`)** that rejects malformed ABI and aliasing memory bombs in O(1) without external self-calls, and verifies each slot strictly via `STATICCALL` (`SignatureChecker.isValidSignatureNowCalldata` for 20 B signers; bounded 32-byte assembly `staticcall` for `>20 B` ERC-7913 verifiers, preventing returnbomb DoS).
       - Computes EIP-712 digests binding `chainId`, validator address, `account`, and `policyEpoch` (`UserOpAuth` / `ERC1271Auth`), returning canonical failure sentinels (`1` / `0xffffffff`) on malformed inputs or reverting verifiers.
     - **Direct-Call EIP-712 Control Plane** (callable by any relayer/EOA even while daily validation is frozen, bound to `policyEpoch`, `authKind`, and independent `ownerNonce` / `emergencyNonce`):
       - `freeze(account, slotIndex, auth, sigs)` — Emergency key (`emergencyNonce`) OR all original slots / active-only self-call (`ownerNonce`); `auth` is bound into `actionHashFreeze`.
       - `unfreeze(account, slotIndex, sigs)` — All original slots including frozen slots (rejects emergency key & self-call).
       - `proposeSwap(account, slotIndex, newSlot, auth, sigs)` — Emergency key OR all original slots; `auth` is bound into `actionHashProposeSwap`; blocked if a swap is pending or `UNCONFIRMED`; enforces `PostQuantumEOASignerNotAllowed` and `EmergencySignerMatchesSlot`.
       - `cancelSwap(account, sigs)` — All original slots including frozen slots.
       - `executeSwap(account)` — Permissionless after `executableAfter`; increments `policyEpoch`; emergency swaps transition the slot to `UNCONFIRMED` (saving `previousSlot` and deferring `classicalRetired`); owner swaps preserve `FROZEN` status so mid-timelock freezes cannot be silently lifted.
       - `confirmSwap(account, sigs)` — All current slots (including the newly installed `UNCONFIRMED` slot); activates slot and latches `classicalRetired` if no `ECC` slot remains.
       - `revertSwap(account, sigs)` — Remaining original slots + `unconfirmed.previousSlot`; restores original slot (`ACTIVE`, keeping other frozen slots `FROZEN`) and increments `policyEpoch`.
       - `rotateEmergencyKey` / `setTimelockDelay` / `executeTimelockDelay` — All original slots (rejected while `unconfirmed.active`); lengthening delay applies immediately, shortening waits the current active delay, bounded to `[1 hours, 30 days]`.
       - `setVerifierRegistry(account, registry, sigs)` — All original slots or active-only self-call (rejected while `unconfirmed.active`); enables, updates, or clears (`address(0)`) an optional `IVerifierFamilyRegistry`, immediately attesting all installed slots and `emergencySigner` when non-zero.

---

## Explicit Scope Boundaries & Operational Caveats

- **ERC-7562 Public 4337 Mempool Caveat**: Real post-quantum EVM verifiers (`ZKNOX_dilithium` invoking an external `f1600` helper contract with 23.6 KB signatures; Skale `SLHDSAVerifier` at ~1.86M gas) do **not** comply with ERC-7562 canonical public 4337 mempool rules. Production ERC-4337 deployments with real PQ verifiers require a private bundler, relaxed-rule bundler, or L2 bundler with elevated verification gas limits. Control-plane actions execute as direct L1/L2 transactions and are exempt from ERC-7562.
- **Optional On-Chain `IVerifierFamilyRegistry` Attestation**: By default (`verifierRegistry == address(0)`), the validator rejects codeless and EIP-7702 delegated EOAs (`PostQuantumEOASignerNotAllowed`) on all PQ signers/verifiers (both 20 B and `>20 B` ERC-7913), emergency keys, and PQ custom `frameVerifier`s, and enforces enshrined EIP-8141 protocol verifier matching (`0x81a1` ⇒ `ECC`, `0x81a3` ⇒ `HASH`). Accounts wanting strict on-chain enforcement against mislabeled custom verifiers can opt into an append-only, revocable `VerifierFamilyRegistry` (`src/verifiers/VerifierFamilyRegistry.sol`) via `setVerifierRegistry`.
- **ERC-7739 Host-Account Boundary**: `HybridAgileValidator` intentionally leaves ERC-7739 nested replayable-hash anti-phishing wrapping to the host smart account layer (matching OpenZeppelin's composable `AccountERC7579` / `OpenAccount` architecture).

---

## Measured Benchmarks & Verification Evidence

All measurements use real NIST verifiers on `solc 0.8.30`, `evm_version = "osaka"` (EIP-7951 P-256 `0x100`), `via_ir = true`, split compiler profiles (`src/**` at `optimizer_runs = 200`, upstream PQ verifiers at `optimizer_runs = 1_000_000`), `isolate = true`, `ffi = false`:

| Operation | Cold Exec Gas | Calldata (B) | EIP-7623 Floor | EIP-7976 Tx Floor | Notes |
|---|---:|---:|---:|---:|---|
| `validateUserOp` (`ECDSA + ML-DSA-44`) | 837,952 | 24,708 | 806,100 | 1,277,160 | Real ZKNox `ZKNOX_dilithium` (incl. `< q` canonical check); `handleOps` calldata |
| `validateUserOp` (`P-256 + ML-DSA-44`) | 850,451 | 24,676 | 805,750 | 1,276,600 | OZ `ERC7913P256Verifier` (`0x100`) — only +12,499 gas over ECDSA |
| `validateUserOp` (`ECDSA + SLH-DSA-128s`) | 1,863,884 | 8,932 | 350,500 | 548,200 | Real Skale `SLHDSAVerifier`; `handleOps` calldata |
| `validateUserOp` (`ML-DSA-44 + SLH-DSA-128s`) | 2,699,698 | 32,484 | 1,116,810 | 1,774,296 | Pure-PQ Q-Day bunker; `handleOps` calldata |
| Control `freeze` (`SLH-DSA-128s` emergency) | 1,964,530 | 8,036 | 337,070 | 526,712 | Complete direct call (no 4337 mempool limit) |
| Control `executeSwap` (permissionless) | 243,524 | 36 | 22,080 | 22,728 | Saves `unconfirmed.previousSlot` |
| Control `revertSwap` (`ECDSA + ML-DSA-44`) | 897,565 | 24,036 | 797,310 | 1,263,096 | Complete direct call; rolls back unconfirmed emergency swap |

- **Calldata floor vs. `handleOps` boundary**: The 4337 rows report `validateUserOp` execution gas only (excluding `EntryPoint.handleOps` outer loop and inner `account.execute()` execution gas) alongside full `EntryPoint.handleOps([op], beneficiary)` calldata floors. Under EIP-7976 (`64 gas/nonzero B`), direct ML-DSA control calls (`cancelSwap`, `revertSwap`) are strictly floor-bound (`1,263,144` / `1,263,096` gas), while full `handleOps` transactions depend on inner call gas (and L2 rollups avoid L1 calldata floors via blobs).
- **Bytecode size**: Full dual-target (Type 1 + Type 11 + `setVerifierRegistry`) `HybridAgileValidator` measures **`19,635 B` runtime** (`20,295 B` initcode) under `optimizer_runs = 200` — leaving **`4,941 B` of EIP-170 margin** while keeping upstream PQ verifiers at `1,000,000` runs (`<= +0.09%` runtime gas delta across all real PQ `validateUserOp` benchmarks).
- **Test, Real Multi-Wallet & Invariant suite**: **136/136 Foundry tests** (13 suites via `forge test --list --json`) passing, plus a **live Anvil 3-wallet upstream ERC-7579 interoperability suite** (`./scripts/run_wallet_interop.sh`) installing ONE shared `HybridAgileValidator` on real Rhinestone Safe7579 + Safe v1.4.1, Biconomy Nexus v1.2.1, and OpenZeppelin `AccountERC7579` v5.7 against canonical EntryPoint v0.7.0, plus a Foundry stateful invariant suite (`256 runs × 64 depth = 16,384 calls` across 19 handler selectors, `0` reverts).

---

## Questions for Maintainers

Before opening a trimmed PR, we would appreciate feedback on:
1. Should this follow the repo's abstract-base + concrete-validator split (`packages/contracts/src/modules/ERC7579HybridAgile.sol` + `packages/contracts/src/modules/validators/ERC7579HybridAgileValidator.sol`, alongside `ERC7579Multisig` / `ERC7579MultisigValidator`), with `HybridPolicyLib` exposed as a reusable library?
2. Should the control plane be factored into an optional mixin so accounts that only want static cross-family hybrid validation without the emergency timelock state machine can inherit a minimal base contract?
3. Would you prefer account-innermost storage mappings (aligning with `openzeppelin-accounts#123`/`#125` and `#122` for ERC-7562 associated storage) alongside ERC-7201 storage namespaces and `policyEpoch` EIP-712 typehashes?
