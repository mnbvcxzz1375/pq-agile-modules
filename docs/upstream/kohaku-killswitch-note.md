# Technical Note for EF Kohaku (`ethereum/kohaku`) — Post-Quantum Emergency Killswitch & Capped Single-Slot Migration

> **Target repository:** `ethereum/kohaku` (GitHub Issue complementing `packages/pq-account`, `#131` ERC-7579 PQValidator, `#256` key rotation gap, and `#408` hash-based prototypes)
> **Reference implementation:** https://github.com/mnbvcxzz1375/pq-agile-modules (`src/modules/HybridAgileValidator.sol`, MIT, unaudited research prototype)

---

## 1. Problem: How to Make an Emergency Killswitch & Key Rotation Safe When the Owner Is Offline

In `ethereum/kohaku`, `packages/pq-account` highlights both the promise of hybrid pre-quantum + post-quantum validation and the open gap around safe key rotation (`#256`), ERC-7579 modularity (`#131`), and hash-based fallbacks (`#408`). Post-quantum hybrid smart accounts (requiring e.g. `ECC AND Lattice` or `ECC AND Hash`) solve the single-family break problem for *daily* spending, but immediately raise a harder recovery question: **what happens when one algorithm family breaks — or when the emergency recovery key itself is stolen?**

A naive emergency key design fails in one of two ways:
- **Too weak (freeze-only)**: If the emergency key can only freeze the account, then once a daily family is broken (or a key is lost), the account is permanently bricked unless the compromised family is somehow kept online to sign a migration.
- **Too strong (unbounded timelocked replacement)**: If a dedicated hash-based emergency key (e.g., SLH-DSA-SHA2-128s) can replace *arbitrary* daily slots after a 48-hour timelock, then an attacker who steals the emergency key while the owner is offline for 96+ hours simply replaces Slot 0, waits, replaces Slot 1, and steals 100% of the funds.

We implemented and fuzz-verified a compact **Option-A `UNCONFIRMED` killswitch state machine** inside `HybridAgileValidator` that resolves both failure modes without introducing external social-recovery guardians or weakening dual-lock security.

---

## 2. Core Design Principles

1. **Inline Direct-Call Control Plane with Independent Nonces (Mempool- & Front-Run-Independent)**:
   - The killswitch and key-swap control plane lives in the **same contract** as the ERC-7579 / ERC-8286 validator (`HybridAgileValidator`), backed by per-account ERC-7201 storage.
   - All control actions are direct calls submittable by **any relayer or EOA** paying gas, authorized by EIP-712 signatures bound to `(chainId, validator, account, policyEpoch, authKind, nonce, actionHash)`.
   - **Independent `ownerNonce` vs. `emergencyNonce`**: Emergency actions (`AuthKind.EMERGENCY` `freeze` / `proposeSwap`) consume `emergencyNonce`, whereas owner recovery actions (`cancelSwap`, `unfreeze`, `confirmSwap`, `revertSwap`, `rotateEmergencyKey`, `setTimelockDelay`, `setVerifierRegistry`, and owner `freeze`/`proposeSwap`) consume `ownerNonce`. A compromised emergency key spamming `freeze` can **never** front-run and invalidate pre-signed owner recovery transactions.
   - **Why direct calls matter for PQ**: Once a slot is frozen, daily ERC-4337/EIP-8141 validation intentionally fails — so recovery cannot depend on account-initiated transactions. Direct calls also bypass ERC-7562 4337 mempool restrictions, EIP-8141's 100k `MaxVerifyGas` cap, and EIP-8141's `tx.sender`-only `SLOAD` public mempool rule — letting us use **stateless hash-based NIST FIPS 205 SLH-DSA-SHA2-128s** (~1.96M–2.10M gas) for emergency actions today.
2. **Strict Separation of Authority & Key Custody Boundary**:
   - The dedicated `HASH_SLHDSA` emergency key lives **outside** the required daily slot set (`2..4` slots spanning `>= 2` distinct assumption classes with `>= 1` PQ class). On-chain guards enforce `EmergencySignerMatchesSlot` (rejecting reuse of any slot signer as `emergencySigner`) and `PostQuantumEOASignerNotAllowed` (rejecting codeless or EIP-7702 delegated EOAs on all PQ signers/verifiers, `emergencySigner`, and PQ custom `frameVerifier`s).
   - It can **ONLY** call `freeze(slot, EMERGENCY)` and `proposeSwap(slot, newSlot, EMERGENCY)`.
   - It can **NEVER** authorize asset execution, `unfreeze`, `cancelSwap`, `confirmSwap`, `revertSwap`, `rotateEmergencyKey`, `setTimelockDelay`, or `setVerifierRegistry`.
   - **Explicit simultaneous-compromise boundary**: If an adversary simultaneously compromises **one daily slot key** (in a 2-slot account) **AND the emergency key**, and the owner misses the timelock window, the adversary can swap the remaining slot and satisfy `confirmSwap` with the two keys they control. Keeping `emergencySigner` in physically isolated cold custody separate from all daily slot keys is therefore a mandatory operational invariant.
3. **Option-A `UNCONFIRMED` Single-Slot Cap**:
   - Executing a timelocked swap (`executeSwap`, permissionless after `[1 hours, 30 days]`, default `48h`) initiated by the emergency key:
     1. Saves the replaced slot in `unconfirmed.previousSlot` and sets `unconfirmed.active = true`.
     2. Places the new slot into `SlotStatus.UNCONFIRMED` (NOT `ACTIVE`).
     3. Increments `policyEpoch` (invalidating pre-swap ERC-1271/4337 signatures).
     4. **Defers `classicalRetired`** (does NOT latch irreversible classical retirement yet).
   - While `unconfirmed.active == true`:
     - All daily 4337/1271/8141 transactions fail (because the `UNCONFIRMED` slot is not `ACTIVE`).
     - Any second `proposeSwap` (as well as `unfreeze`, `cancelSwap`, `rotateEmergencyKey`, `setTimelockDelay`, `setVerifierRegistry`, and owner `freeze`) reverts `UnconfirmedSwapExists()`. Therefore an emergency-key attacker can **never replace a second slot**, no matter how long the owner stays offline.
     - Only the owner can exit `UNCONFIRMED`:
       - **Legitimate break recovery (`confirmSwap`)**: Signed by **all current slots** (the remaining untouched owner slot(s) + the newly installed owner slot). Activates the new slot, clears `unconfirmed`, and latches `classicalRetired = true` if no `ECC` slot remains.
       - **Stolen emergency key + missed timelock (`revertSwap`)**: Signed by **all remaining original slots (including frozen ones) + `unconfirmed.previousSlot`**. Restores the original slot to `ACTIVE` (any other slots that were `FROZEN` stay `FROZEN` until explicit `unfreeze`), increments `policyEpoch`, clears `unconfirmed`, and allows subsequent `unfreeze` + `rotateEmergencyKey` — without having suffered a griefed permanent `classicalRetired` lock-out.
4. **Preserving `FROZEN` Across Owner Swaps & Permanent Q-Day Tombstones**:
   - Owner-initiated `executeSwap` preserves slot status (`FROZEN` stays `FROZEN` until explicit `unfreeze`), preventing a pending pre-incident owner swap from silently lifting a mid-timelock emergency freeze.
   - Once `classicalRetired` latches (via pure-PQ `onInstall`, owner `executeSwap`, or `confirmSwap`), `classicalRetired`, `policyEpoch`, `ownerNonce`, and `emergencyNonce` persist across `onUninstall` in ERC-7201 storage so uninstall-and-reinstall cannot downgrade a retired account back to ECC or replay stale signatures.

---

## 3. State-Transition Summary

*(Only `freeze` and `proposeSwap` accept an `authKind` parameter; `authKind` is bound into both `ControlAction` and the `Freeze` / `ProposeSwap` EIP-712 action hashes.)*

| Action | Required Authorization (Nonce) | Effect on State |
|---|---|---|
| `freeze(slot, auth)` | `EMERGENCY` (`emergencyNonce`) OR `ALL_ORIGINAL` / active-only self-call (`ownerNonce`) | Immediate `slots[slot].status = FROZEN`; halts all daily 4337/1271/8141 txs; `ALL_ORIGINAL` rejected if `unconfirmed.active` |
| `unfreeze(slot)` | `ALL_ORIGINAL` explicit incl. frozen slots (`ownerNonce`) | Immediate `slots[slot].status = ACTIVE`; reverts `UnconfirmedSwapExists` if `unconfirmed.active` |
| `proposeSwap(slot, newSlot, auth)` | `EMERGENCY` (`emergencyNonce`) OR `ALL_ORIGINAL` / active-only self-call (`ownerNonce`) | Validates S2/S6/uniqueness/PQ-EOA/`EmergencySignerMatchesSlot`; queues single `pendingSwap` with `timelockDelay` (`[1h, 30d]`, default `48h`); reverts `SwapAlreadyPending` or `UnconfirmedSwapExists` |
| `cancelSwap()` | `ALL_ORIGINAL` explicit incl. frozen slots (`ownerNonce`) | Immediately deletes `pendingSwap`; reverts `UnconfirmedSwapExists` if `unconfirmed.active` |
| `executeSwap()` | Permissionless after `executableAfter` | Re-validates S2/S6/uniqueness/PQ-EOA/emergency-distinctness; increments `policyEpoch`; if `byEmergency`: saves `previousSlot`, sets `UNCONFIRMED`, defers `classicalRetired`; else preserves `ACTIVE`/`FROZEN` and checks `classicalRetired` |
| `confirmSwap()` | All current slots explicit (`ownerNonce`) | Activates swapped slot, clears `unconfirmed`, latches `classicalRetired` if no `ECC` remains |
| `revertSwap()` | Remaining original slots + `unconfirmed.previousSlot` explicit (`ownerNonce`) | Restores `previousSlot` (`ACTIVE`; other frozen slots remain `FROZEN`), increments `policyEpoch`, clears `unconfirmed` |
| `rotateEmergencyKey(newKey, family)` | `ALL_ORIGINAL` or active-only self-call (`ownerNonce`) | Immediately replaces `emergencySigner` (`HASH_SLHDSA`, non-EOA/non-7702, distinct from all slots); reverts `UnconfirmedSwapExists` if `unconfirmed.active` |
| `setTimelockDelay(newDelay)` | `ALL_ORIGINAL` or active-only self-call (`ownerNonce`) | Enforces `[1h, 30d]`; lengthening applies immediately, shortening queues behind current active delay (`executeTimelockDelay`); reverts `UnconfirmedSwapExists` if `unconfirmed.active` |
| `setVerifierRegistry(registry)` | `ALL_ORIGINAL` or active-only self-call (`ownerNonce`) | Enables/updates/clears optional `IVerifierFamilyRegistry`; validates all installed slots + emergency key immediately; reverts `UnconfirmedSwapExists` if `unconfirmed.active` |

---

## 4. Measured Real-Crypto Costs (Osaka / EIP-7951, Cold State)

Measured in `test/bench/GasBenchmarks.t.sol` (`solc 0.8.30`, `via_ir = true`, split compiler profiles: `src/**` at `optimizer_runs = 200`, upstream PQ verifiers at `optimizer_runs = 1_000_000`, `isolate = true`, `ffi = false`) with real NIST FIPS 205 SLH-DSA-SHA2-128s (`skalenetwork/slhdsa-solidity` v0.1.0 — **unaudited; 23 Halmos building-block FIPS 205 equivalence proofs + NIST ACVP vectors, end-to-end composition untested by Halmos**) and real NIST FIPS 204 ML-DSA-44 (`ZKNoxHQ/ETHDILITHIUM` `perf/dot-kernels`):

| Control-Plane Action | Cold Exec Gas | Calldata (B) | EIP-7623 Floor (`21k+10t`) | EIP-7976 Tx Floor (`21k+16t`) |
|---|---:|---:|---:|---:|
| `freeze` (`SLH-DSA-128s` emergency) | 1,964,530 | 8,036 | 337,070 | 526,712 |
| `proposeSwap` (`SLH-DSA-128s` emergency) | 2,103,473 | 8,292 | 340,920 | 532,872 |
| `executeSwap` (permissionless, emergency path) | 243,524 | 36 | 22,080 | 22,728 |
| `confirmSwap` (`ECDSA + SLH-DSA-128s`) | 1,946,277 | 8,260 | 341,170 | 533,272 |
| `cancelSwap` (`ECDSA + ML-DSA-44`) | 818,462 | 24,036 | 797,340 | 1,263,144 |
| `revertSwap` (`ECDSA + ML-DSA-44`) | 839,874 | 24,036 | 797,310 | 1,263,096 |

*Operational takeaway*: Because `freeze` and `proposeSwap` are rare incident-response operations executed as direct calls, ~1.96M–2.10M execution gas (~0.0021–0.0023 ETH effective L1 cost at 1 gwei, ~0.021–0.023 ETH at 10 gwei; negligible on L2) is already practical on Ethereum today without waiting for hash-signature precompiles. (Note that SLH-DSA-128s verification gas varies naturally with the message digest due to WOTS+ chain lengths.)

---

## 5. Verification Evidence

- **Real-crypto end-to-end scenarios**: All 5 threat scenarios (lattice break + emergency swap + old-1271 invalidation; stolen emergency key cancelled in time; stolen emergency key + missed timelock reverted via `revertSwap`; compromised lattice attacker blocked from cancelling; Q-Day permanent classical retirement surviving uninstall) pass on **both** ERC-4337 EntryPoint v0.9 (`test/integration/Scenarios4337.t.sol`, real ML-DSA-44 + real SLH-DSA-128s) and EIP-8141/ERC-8286 (`test/integration/Scenarios8141.t.sol`, `0x81a1 + 0x81a3`), as well as on real **`ethereum/go-ethereum@hegota-devnet-0`** (8/8 Go tests passing, including `EmbeddedHybridFrameAccount` public `framepool` admission with `err == nil` at `27,206` VERIFY gas / `51,606 <= 100,000` prefix) and on live Anvil Osaka across real **Rhinestone Safe7579 + Safe v1.4.1**, **Biconomy Nexus v1.2.1**, and **OpenZeppelin `AccountERC7579` v5.7** (`./scripts/run_wallet_interop.sh`).
- **Stateful invariant fuzzing (`test/invariant/HybridAgileInvariant.t.sol`)**: 256 runs × 64 depth = **16,384 calls** across **19 handler selectors** (`0` reverts, `0` discards) under the strongest `S3` adversary — the fuzzer continuously grants the attacker the *latest* `emergencySigner` even across owner rotations, probes S2/S6/uniqueness/PQ-EOA/frameVerifier-class invalid proposals with exact custom-error selector assertions, and tests emergency freeze front-running against pre-signed owner recovery — verifying that the attacker **never** authorizes a daily 4337/1271/8141 transaction, **never** invalidates owner recovery actions, **never** captures `>= 2` slots, and **never** bypasses `classicalRetired` or `policyEpoch` monotonicity.

---

## 6. Open Directions for Kohaku Discussion

1. **Cross-Chain Synchronized Freeze / Emergency Key Rotation**: Our current control plane binds `chainId` in the EIP-712 domain (preventing cross-chain replay). For multi-chain Kohaku wallets, a cross-chain freeze broadcast (e.g., keystore L1/L2 hub or opt-in `chainId = 0` freeze-only digest) could halt all deployments simultaneously during a cryptographic emergency while keeping `proposeSwap` chain-bound.
2. **EIP-7702 EOA Migration & Sweeper Interplay**: Pairing this validator with an EIP-7702 delegation flow (using an ERC-7201-namespaced, self-only-init account rather than a per-instance factory account) or a legacy EOA sweeper when ECC is broken requires ensuring the legacy ECDSA delegation authority cannot itself reinstall a weaker validator post-Q-Day (pointing toward EIP-7851 / native EIP-8141 accounts).
3. **Emergency Verifier Cost Reduction on Hegotá (PROOF Frame + `HASCLAIM`)**: Under EIP-8141, `LEANSPHINCS_VERIFIER (0x81a3)` is an enshrined protocol verifier executed in a **PROOF frame** (~21,200 gas) whose verified claim is queried via **`HASCLAIM (0xb4)`** — not a direct-call precompile. Supporting an EIP-8141 frame-native control-plane entry point that verifies an emergency `0x81a3` PROOF-frame claim via `HASCLAIM` (or, alternatively, an eventual EVM precompile for hash-based signatures) would bring emergency `freeze` / `proposeSwap` authorization down from ~2M EVM gas to ~21,200 gas + frame overhead while retaining the exact same hash-only security assumption.
