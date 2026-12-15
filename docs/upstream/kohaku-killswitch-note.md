# Technical Note for EF Kohaku — Post-Quantum Emergency Killswitch & Capped Single-Slot Migration

> **Target audience:** Ethereum Foundation Kohaku / post-quantum wallet security working group
> **Reference implementation:** `pq-agile-modules` (`src/modules/HybridAgileValidator.sol`, MIT, unaudited research prototype)

---

## 1. Problem: How to Make an Emergency Killswitch Safe When the Owner Is Offline

Post-quantum hybrid smart accounts (requiring e.g. `ECC AND Lattice` or `ECC AND Hash`) solve the single-family break problem for *daily* spending, but immediately raise a harder recovery question: **what happens when one algorithm family breaks — or when the emergency recovery key itself is stolen?**

A naive emergency key design fails in one of two ways:
- **Too weak (freeze-only)**: If the emergency key can only freeze the account, then once a daily family is broken (or a key is lost), the account is permanently bricked unless the compromised family is somehow kept online to sign a migration.
- **Too strong (unbounded timelocked replacement)**: If a dedicated hash-based emergency key (e.g., SLH-DSA-SHA2-128s) can replace *arbitrary* daily slots after a 48-hour timelock, then an attacker who steals the emergency key while the owner is offline for 96+ hours simply replaces Slot 0, waits, replaces Slot 1, and steals 100% of the funds.

We implemented and fuzz-verified a compact **Option-A `UNCONFIRMED` killswitch state machine** inside `HybridAgileValidator` that resolves both failure modes without introducing external social-recovery guardians or weakening dual-lock security.

---

## 2. Core Design Principles

1. **Inline Direct-Call Control Plane (Mempool-Independent)**:
   - The killswitch and key-swap control plane lives in the **same contract** as the ERC-7579 / ERC-8286 validator (`HybridAgileValidator`), backed by per-account ERC-7201 storage.
   - All control actions are direct calls (`action(account, ..., authKind, signatures)`) submittable by **any relayer or EOA** paying gas, authorized by EIP-712 signatures bound to `(chainId, validator, account, policyEpoch, controlNonce, actionHash)`.
   - **Why this matters for PQ**: Once a slot is frozen, daily ERC-4337/EIP-8141 validation intentionally fails — so recovery cannot depend on account-initiated transactions. Direct calls also bypass ERC-7562 4337 mempool restrictions and EIP-8141's 100k `MAX_VERIFY_GAS` cap, letting us use **stateless hash-based NIST FIPS 205 SLH-DSA-SHA2-128s** (~1.84M–1.97M gas) for emergency actions today.
2. **Strict Separation of Authority**:
   - The dedicated `HASH_SLHDSA` emergency key lives **outside** the required daily slot set (`2..4` slots spanning `>= 2` distinct assumption classes with `>= 1` PQ class).
   - It can **ONLY** call `freeze(slot)` and `proposeSwap(slot, newSlot)`.
   - It can **NEVER** authorize asset execution, `unfreeze`, `cancelSwap`, `confirmSwap`, `revertSwap`, `rotateEmergencyKey`, or `setTimelockDelay`.
3. **Option-A `UNCONFIRMED` Single-Slot Cap**:
   - Executing a timelocked swap (`executeSwap`, permissionless after `>= 1h`, default `48h`) initiated by the emergency key:
     1. Saves the replaced slot in `unconfirmed.previousSlot` and sets `unconfirmed.active = true`.
     2. Places the new slot into `SlotStatus.UNCONFIRMED` (NOT `ACTIVE`).
     3. Increments `policyEpoch` (invalidating pre-swap ERC-1271/4337 signatures).
     4. **Defers `classicalRetired`** (does NOT latch irreversible classical retirement yet).
   - While `unconfirmed.active == true`:
     - All daily 4337/1271/8141 transactions fail (because the `UNCONFIRMED` slot is not `ACTIVE`).
     - Any second `proposeSwap` reverts (`UnconfirmedSwapExists()`). Therefore an emergency-key attacker can **never replace a second slot**, no matter how long the owner stays offline.
     - Only the owner can exit `UNCONFIRMED`:
       - **Legitimate break recovery (`confirmSwap`)**: Signed by **all current slots** (the remaining untouched owner slot(s) + the newly installed owner slot). Activates the new slot, clears `unconfirmed`, and latches `classicalRetired = true` if no `ECC` slot remains.
       - **Stolen emergency key + missed timelock (`revertSwap`)**: Signed by **all remaining original slots (including frozen ones) + `unconfirmed.previousSlot`**. Restores the original slot, increments `policyEpoch`, clears `unconfirmed`, and allows subsequent `unfreeze` + `rotateEmergencyKey` — without having suffered a griefed permanent `classicalRetired` lock-out.
4. **Preserving `FROZEN` Across Owner Swaps & Permanent Q-Day Tombstones**:
   - Owner-initiated `executeSwap` preserves slot status (`FROZEN` stays `FROZEN` until explicit `unfreeze`), preventing a pending pre-incident owner swap from silently lifting a mid-timelock emergency freeze.
   - Once `classicalRetired` latches (via owner `executeSwap` or `confirmSwap`), `classicalRetired`, `policyEpoch`, and `controlNonce` persist across `onUninstall` in ERC-7201 storage so uninstall-and-reinstall cannot downgrade a retired account back to ECC or replay stale signatures.

---

## 3. State-Transition Summary

| Action | Required Authorization | Effect on State |
|---|---|---|
| `freeze(slot)` | `EMERGENCY` (SLH-DSA) OR `ALL_ORIGINAL` (or active-only self-call) | Immediate `slots[slot].status = FROZEN`; halts all daily 4337/1271/8141 txs |
| `unfreeze(slot)` | `ALL_ORIGINAL` explicit (including frozen slots) | Immediate `slots[slot].status = ACTIVE`; rejected if `unconfirmed.active` |
| `proposeSwap(slot, newSlot)` | `EMERGENCY` OR `ALL_ORIGINAL` (or active-only self-call) | Validates S2/S6/uniqueness; queues single `pendingSwap` with `timelockDelay` (`>= 1h`, default `48h`); rejected if `pendingSwap.active` or `unconfirmed.active` |
| `cancelSwap()` | `ALL_ORIGINAL` explicit (including frozen slots) | Immediately deletes `pendingSwap` |
| `executeSwap()` | Permissionless after `executableAfter` | Re-validates S2/S6; increments `policyEpoch`; if `byEmergency`: saves `previousSlot`, sets `UNCONFIRMED`, defers `classicalRetired`; else preserves `ACTIVE`/`FROZEN` and checks `classicalRetired` |
| `confirmSwap()` | All current slots explicit (remaining + new `UNCONFIRMED` slot) | Activates swapped slot, clears `unconfirmed`, latches `classicalRetired` if no `ECC` remains |
| `revertSwap()` | Remaining original slots + `unconfirmed.previousSlot` explicit | Restores `previousSlot` (`ACTIVE`), increments `policyEpoch`, clears `unconfirmed` |
| `rotateEmergencyKey(newKey)` | `ALL_ORIGINAL` (or active-only self-call) | Immediately replaces `emergencySigner` (`HASH_SLHDSA`) |
| `setTimelockDelay(newDelay)` | `ALL_ORIGINAL` (or active-only self-call) | Lengthening applies immediately; shortening queues behind current active delay (`executeTimelockDelay`) |

---

## 4. Measured Real-Crypto Costs (Osaka / EIP-7951, Cold State)

Measured in `test/bench/GasBenchmarks.t.sol` with real NIST FIPS 205 SLH-DSA-SHA2-128s (`skalenetwork/slhdsa-solidity` v0.1.0, formally verified) and real NIST FIPS 204 ML-DSA-44 (`ZKNoxHQ/ETHDILITHIUM` `perf/dot-kernels`), `ffi = false`:

| Control-Plane Action | Cold Exec Gas | Calldata (B) | EIP-7623 Floor (`21k+10t`) | EIP-7976 Tx Floor (`21k+16t`) |
|---|---:|---:|---:|---:|
| `freeze` (`SLH-DSA-128s` emergency) | 1,843,751 | 8,036 | 337,010 | 526,616 |
| `proposeSwap` (`SLH-DSA-128s` emergency) | 1,974,254 | 8,292 | 341,580 | 533,928 |
| `executeSwap` (permissionless, emergency path) | 230,141 | 36 | 22,080 | 22,728 |
| `confirmSwap` (`ECDSA + SLH-DSA-128s`) | 1,940,029 | 8,260 | 341,200 | 533,320 |
| `cancelSwap` (`ECDSA + ML-DSA-44`) | 860,928 | 24,036 | 797,220 | 1,262,952 |
| `revertSwap` (`ECDSA + ML-DSA-44`) | 879,857 | 24,036 | 797,130 | 1,262,808 |

*Operational takeaway*: Because `freeze` and `proposeSwap` are rare incident-response operations executed as direct calls, ~1.84M–1.97M gas (~0.002 ETH at 1 gwei, ~0.02 ETH at 10 gwei on L1; negligible on L2) is already practical on Ethereum today without waiting for hash-signature precompiles.

---

## 5. Verification Evidence

- **Real-crypto end-to-end scenarios**: All 5 threat scenarios (lattice break + emergency swap + old-1271 invalidation; stolen emergency key cancelled in time; stolen emergency key + missed timelock reverted via `revertSwap`; compromised lattice attacker blocked from cancelling; Q-Day permanent classical retirement surviving uninstall) pass on **both** ERC-4337 EntryPoint v0.9 (`test/integration/Scenarios4337.t.sol`, real ML-DSA-44 + real SLH-DSA-128s) and EIP-8141/ERC-8286 (`test/integration/Scenarios8141.t.sol`, `0x81a1 + 0x81a3`).
- **Stateful invariant fuzzing (`test/invariant/HybridAgileInvariant.t.sol`)**: 256 runs × 64 depth = **16,384 calls** (`0` reverts, `0` discards) under the strongest `S3` adversary — the fuzzer continuously grants the attacker the *latest* `emergencySigner` even across owner rotations — verifying that the attacker **never** authorizes a daily 4337/1271/8141 transaction, **never** captures `>= 2` slots, and **never** bypasses `classicalRetired` or `policyEpoch` monotonicity.

---

## 6. Open Directions for Kohaku Discussion

1. **Cross-Chain Synchronized Freeze / Emergency Key Rotation**: Our current control plane binds `chainId` in the EIP-712 domain (preventing cross-chain replay). For multi-chain Kohaku wallets, a cross-chain freeze broadcast (e.g., keystore L1/L2 hub or opt-in `chainId = 0` freeze-only digest) could halt all deployments simultaneously during a cryptographic emergency while keeping `proposeSwap` chain-bound.
2. **EIP-7702 EOA Migration & Sweeper Interplay**: Pairing this validator with an atomic EIP-7702 delegation + `initialize()` flow (or a legacy EOA sweeper when ECC is broken) requires ensuring the legacy ECDSA delegation authority cannot itself reinstall a weaker validator post-Q-Day (pointing toward EIP-7851 / native EIP-8141 accounts).
3. **Emergency Verifier Cost Reduction**: Once EIP-8141's `LEANSPHINCS_VERIFIER (0x81a3)` or a dedicated hash-signature precompile is available for direct calls (or inside VERIFY frames), the emergency key can achieve the same hash-only security assumption at ~21,200 gas instead of ~1.85M EVM gas.
