# OpenZeppelin `community-contracts` Issue Proposal Draft

> **Target repository:** `OpenZeppelin/openzeppelin-community-contracts` (GitHub Issue)
> **Status:** Ready to submit (insert final public repository URL where marked `<REPO_URL>`)

---

## Issue Title

`[Proposal] Cross-family post-quantum hybrid ERC-7579 validator with per-slot freeze, monotonic policyEpoch, and capped emergency swap`

---

## Motivation & Problem Statement

OpenZeppelin Contracts `v5.7.0` and `community-contracts` already provide strong modular account primitives (`AccountERC7579Hooked`, `SignatureChecker`, `ERC7913P256Verifier`, `ERC7579Multisig`, `ERC7579MultisigWeighted`, and timelocked executors).

However, building **crypto-agile post-quantum hybrid accounts** on top of ERC-7579 / ERC-7913 exposes three specific security requirements that threshold multisigs alone do not cover:

1. **Cryptographic Assumption-Class Diversity (not just signer count/weight)**:
   A 2-of-2 `ERC7579Multisig` with two ECDSA signers (or an ECDSA key + a P-256 passkey) still has a single cryptographic point of failure against a CRQC. Hybrid PQ accounts need an invariant enforced at install and on every key rotation: required slots (`2..4`) must span **`>= 2` distinct hardness assumption classes** (`ECC`, `LATTICE`, `HASH`) with **`>= 1` post-quantum class**, and with unique ERC-7913 signers.
2. **Per-Slot Freeze + Monotonic `policyEpoch` & Irreversible Classical Retirement**:
   When a cryptographic family suffers a break (or on "Q-Day" when retiring classical ECC), accounts need to:
   - Immediately **freeze** a broken slot (halting all daily `validateUserOp` and `isValidSignatureWithSender` calls) via a separate hash-based emergency key without granting that emergency key execution authority.
   - Bind ERC-4337, ERC-1271, and control-plane EIP-712 digests to a monotonically increasing **`policyEpoch`** so executing a key swap immediately invalidates all prior off-chain ERC-1271 signatures.
   - Permanently latch **`classicalRetired`** once the last `ECC` slot is replaced, preserving `classicalRetired`, `policyEpoch`, and `controlNonce` as **ERC-7201 per-account tombstones** even across `onUninstall` / `onInstall`.
3. **Emergency-Key Takeover Cap (`UNCONFIRMED` State Machine)**:
   A common pitfall in emergency key recovery is that if the emergency key is compromised while the owner is offline for two timelock periods, the attacker can swap Slot 0, wait, swap Slot 1, and drain the account. Capping emergency swaps via an **`UNCONFIRMED` slot status** prevents an emergency-key-only attacker from ever replacing more than 1 slot, defers `classicalRetired` until owner `confirmSwap`, and lets the returning owner call `revertSwap` using the remaining original slots plus the saved `previousSlot`.

---

## Proposed Design (Validated Reference Prototype)

We built and tested a full MIT-licensed reference implementation built directly on OpenZeppelin `v5.7.0` (`AccountERC7579Hooked`, `SignatureChecker`, `ERC7913P256Verifier`, `EIP712`, ERC-7201 storage): `<REPO_URL>`.

### Core Architecture for `community-contracts`

To keep scope focused and insulated from draft EIP-8141 changes, we propose contributing the **ERC-7579 / ERC-7913 core** as two clean units (with optional EIP-8141 `IFrameValidator` support left to downstream extensions):

1. **`HybridPolicyLib`** (`src/modules/HybridPolicyLib.sol`, pure library):
   - Maps `AlgoFamily` (`CLASSICAL_ECC`, `LATTICE_MLDSA`, `LATTICE_FALCON`, `HASH_LEANSPHINCS`, `HASH_SLHDSA`) -> `AssumptionClass` (`ECC`, `LATTICE`, `HASH`).
   - Enforces `2 <= slots <= 4`, valid ERC-7913 signer encoding (`len >= 20`, non-zero leading address), uniqueness (`DuplicateSigner`), `>= 2` distinct classes + `>= 1` PQ class (`InsufficientClassDiversity`), irreversible `classicalRetired` check, `HASH_SLHDSA` emergency family constraint, and `>= 1 hours` timelock floor (`48 hours` default).
2. **`ERC7579HybridAgileValidator`** (derived from `src/modules/HybridAgileValidator.sol`):
   - **Validation (`validateUserOp`, `isValidSignatureWithSender`)**:
     - Requires every installed slot to be `SlotStatus.ACTIVE` and pass `SignatureChecker.isValidSignatureNow(signer, digest, sig)` strictly via `STATICCALL`.
     - Computes EIP-712 digests binding `chainId`, validator address, `account`, and `policyEpoch` (`UserOpAuth` / `ERC1271Auth`).
     - Non-reverting decode (`try this._decodeSignatures`) returning canonical failure sentinels (`1` / `0xffffffff`) on malformed inputs or reverting ERC-7913 verifiers.
   - **Direct-Call EIP-712 Control Plane** (callable by any relayer/EOA even while daily validation is frozen, bound to `policyEpoch` + `controlNonce`):
     - `freeze(account, slotIndex, auth, sigs)` — Emergency key OR all original slots (or active-only account self-call).
     - `unfreeze(account, slotIndex, sigs)` — All original slots including frozen slots (rejects emergency key & self-call).
     - `proposeSwap(account, slotIndex, newSlot, auth, sigs)` — Emergency key OR all original slots; blocked if a swap is pending or `UNCONFIRMED`.
     - `cancelSwap(account, sigs)` — All original slots including frozen slots.
     - `executeSwap(account)` — Permissionless after `executableAfter`; increments `policyEpoch`; emergency swaps transition the slot to `UNCONFIRMED` (saving `previousSlot` and deferring `classicalRetired`); owner swaps preserve `FROZEN` status so mid-timelock freezes cannot be silently lifted.
     - `confirmSwap(account, sigs)` — All current slots (including the newly installed `UNCONFIRMED` slot); activates slot and latches `classicalRetired` if no `ECC` slot remains.
     - `revertSwap(account, sigs)` — Remaining original slots + `unconfirmed.previousSlot`; restores original slot and increments `policyEpoch`.
     - `rotateEmergencyKey` / `setTimelockDelay` / `executeTimelockDelay` — All original slots; lengthening delay applies immediately, shortening waits the current active delay.

---

## Measured Benchmarks & Verification Evidence

All measurements use real NIST verifiers on `solc 0.8.30`, `evm_version = "osaka"` (EIP-7951 P-256 `0x100`), `via_ir = true`, `optimizer_runs = 1_000_000`, `ffi = false`:

| Operation | Cold Exec Gas | Calldata (B) | Notes |
|---|---:|---:|---|
| `validateUserOp` (`ECDSA + ML-DSA-44`) | 822,305 | 24,708 | Real ZKNox `ZKNOX_dilithium` |
| `validateUserOp` (`P-256 + ML-DSA-44`) | 835,041 | 24,676 | OZ `ERC7913P256Verifier` (EIP-7951 `0x100`) — only +12,736 gas over ECDSA |
| `validateUserOp` (`ECDSA + SLH-DSA-128s`) | 1,876,892 | 8,932 | Real Skale `SLHDSAVerifier` |
| `validateUserOp` (`ML-DSA-44 + SLH-DSA-128s`) | 2,703,562 | 32,484 | Pure-PQ Q-Day bunker |
| Control `freeze` (`SLH-DSA-128s` emergency) | 1,843,751 | 8,036 | Direct call (no 4337 mempool limit) |
| Control `executeSwap` (permissionless) | 230,141 | 36 | Saves `unconfirmed.previousSlot` |
| Control `revertSwap` (`ECDSA + ML-DSA-44`) | 879,857 | 24,036 | Rolls back unconfirmed emergency swap |

- **Bytecode size**: Full dual-target `HybridAgileValidator` is `22,942 B` runtime (dropping well below `20 KB` when the EIP-8141 `validateFrame` extension is separated).
- **Test & Invariant suite**: 101/101 tests passing, including multi-wallet compatibility tests installing the exact same deployed validator on both `AccountERC7579Hooked` and an independent ERC-7579 wallet, plus a Foundry stateful invariant suite (`256 runs × 64 depth = 16,384 calls`, `0` reverts) proving an attacker who continuously holds the latest emergency key can never authorize execution or capture `>= 2` slots.

---

## Questions for Maintainers

Before opening a trimmed PR, we would appreciate feedback on:
1. Should this live alongside `ERC7579Multisig` under `contracts/account/modules/` (or as an extension/sibling contract), and should `HybridPolicyLib` be exposed as a reusable library?
2. Should the control plane be exposed as an abstract mixin (e.g., `ERC7579HybridValidator` + `ERC7579HybridControlPlane`) so accounts that only want static cross-family hybrid validation without the emergency timelock state machine can inherit a minimal base contract?
3. Are there preferred naming conventions for ERC-7201 storage namespaces and `policyEpoch` EIP-712 typehashes within `community-contracts`?
