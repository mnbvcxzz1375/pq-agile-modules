# Threat Model & Security Analysis

> **UNAUDITED / RESEARCH ONLY.** This repository is a clean-room research prototype and reference implementation. It has **not** undergone an independent security audit and must **not** be deployed to Ethereum mainnet or used to custody real funds.

---

## 1. System Overview & Trust Boundaries

`pq-agile-modules` provides a single wallet-agnostic validator contract, [`HybridAgileValidator`](../src/modules/HybridAgileValidator.sol), that simultaneously implements:

- **ERC-7579 Type 1 (`MODULE_TYPE_VALIDATOR`)** for today's ERC-4337 smart accounts (`validateUserOp`) and ERC-1271 off-chain signatures (`isValidSignatureWithSender`).
- **ERC-8286 Type 11 (`MODULE_TYPE_FRAME_VALIDATOR`)** for EIP-8141 frame transactions (`validateFrame`), paired with a minimal contract-dispatched reference account [`ReferenceFrameAccount`](../src/reference/ReferenceFrameAccount.sol) and an isolated frame-opcode abstraction ([`FrameEnvLib`](../src/frame/FrameEnvLib.sol), [`FrameEnvReal.yul`](../src/frame/FrameEnvReal.yul)).
- **An inline EIP-712 Crypto-Agility Control Plane** living inside `HybridAgileValidator` with per-account ERC-7201 namespaced storage (`pq.agile.storage.HybridAgileValidator`). Placing the control plane in the same contract avoids cross-contract authorization surfaces and allows direct signed calls (`action(account, ..., signatures)`) submitted by any relayer or EOA even while daily account validation is frozen.

Each initialized account configures:

1. **Required Slot Set (`2 <= slotCount <= 4`)**: Every slot holds an ERC-7913 `signer` (`20 B` EOA/ERC-1271 address or `verifier (20 B) || key`), an optional EIP-8141 `(frameVerifier, frameKey)` pair, an `AlgoFamily`, and a `SlotStatus` (`ACTIVE`, `FROZEN`, or `UNCONFIRMED`). Every daily transaction requires **ALL** slots to be `ACTIVE` and to produce valid signatures/claims.
2. **Hardness Assumption Classes**: Algorithm families map via [`HybridPolicyLib.assumptionClass`](../src/modules/HybridPolicyLib.sol#L33-L54) into three classes:
   - `ECC`: `CLASSICAL_ECC` (secp256k1, P-256)
   - `LATTICE`: `LATTICE_MLDSA` (FIPS 204), `LATTICE_FALCON`
   - `HASH`: `HASH_LEANSPHINCS` (EIP-8141 `0x81a3`), `HASH_SLHDSA` (FIPS 205)
3. **Dedicated Emergency Key (`emergencySigner`)**: A stateless hash-based `HASH_SLHDSA` (SLH-DSA-SHA2-128s) key stored outside the required slot set. It can **never** authorize asset execution or unfreeze/cancel actions.
4. **Permanent Account Tombstones**: `classicalRetired`, `policyEpoch`, and `controlNonce` persist in per-account ERC-7201 storage even after full module uninstallation.

---

## 2. Adversary Model

### In-Scope Adversaries (Defended Against)

| Adversary | Capabilities | Defense Mechanism |
|---|---|---|
| **A1. Single Cryptographic Family Break** | Complete forgery of one assumption class (e.g., CRQC breaks `ECC`, or a cryptanalytic break defeats `LATTICE` / ML-DSA). | Every daily transaction requires all slots across `>= 2` distinct assumption classes including `>= 1` PQ class (`S1`, `S2`). The attacker cannot move funds, cannot `cancelSwap` or `unfreeze` (`S5`), and the owner can immediately `freeze` and migrate via the SLH-DSA emergency key (`S3`, `S4`). |
| **A2. Compromised Emergency Key (Owner Online)** | Attacker possesses `emergencySigner` and submits `freeze` and `proposeSwap` to substitute an attacker-controlled key. | Attacker cannot move funds (`S1`, `S3`). During the timelock (`>= 1h`, default `48h`), the owner uses all original slots (including frozen slots) to `cancelSwap`, `unfreeze`, and `rotateEmergencyKey` (`S4`, `S5`). |
| **A3. Compromised Emergency Key (Owner Offline Past Timelock)** | Attacker freezes slots, proposes swapping one slot to an attacker key, waits out the full timelock, and executes `executeSwap`. | Option-A `UNCONFIRMED` cap (`S3`): the swapped slot enters `UNCONFIRMED`, daily txs stay halted (`S1`), a second emergency `proposeSwap` reverts (`UnconfirmedSwapExists`), and `classicalRetired` does **not** latch prematurely. Upon return, the owner invokes `revertSwap` using remaining original slots + stored `previousSlot`, then `unfreeze` and `rotateEmergencyKey`. |
| **A4. Malicious Relayer / Bundler / Frame Spoofer** | Submits malformed ABI signatures, cross-chain/cross-account/stale-epoch replays, `0xaa` caller spoofing in DEFAULT frames, non-self `SENDER` frames, unsupported atomic batch modes, or third-party `STATICCALL` probes to `validateFrame`. | EIP-712 domain & epoch/nonce binding (`S8`), non-reverting decode/verifier wrappers (`S9`), strict `FRAMEPARAM` / `TXPARAM` / `SENDER`-target / atomic-mode enforcement (`S7`). |
| **A5. Malicious / Buggy External Verifier** | External ERC-7913 verifier or ERC-8286 frame validator reverts (e.g. `BadPubKeyBlob()`), returns dirty/truncated bytes, or attempts `SSTORE` state mutation. | All external verification calls execute via `STATICCALL` (`S10`) with strict canonical returndata validation and revert catching (`S9`). |
| **A6. Third-Party Account Initialization Hijack** | Unauthenticated caller attempts to call `ReferenceFrameAccount.initialize()` on a freshly deployed or already-bootstrapped account. | `initialize()` restricts callers to `_DEPLOYER` or `address(this)` and seals `_initialized = true` permanently on either `initialize()` or any `_installModule()` call ([`ReferenceFrameAccount.sol`](../src/reference/ReferenceFrameAccount.sol#L110-L123), [`L312-L315`](../src/reference/ReferenceFrameAccount.sol#L312-L315)). |

### Explicitly Out-of-Scope Adversaries

1. **Simultaneous Multi-Family Break**: If an attacker simultaneously breaks `>= 2` assumption classes covering every required slot before mitigation occurs, they can forge valid hybrid signatures and drain the account.
2. **Simultaneous Daily-Slot + Emergency-Key Compromise**: If an attacker holds both one daily slot key (in a 2-slot account) and `emergencySigner`, and the owner misses the timelock window, the attacker can swap the *other* slot and then satisfy `confirmSwap` with the two slots they control. Keeping `emergencySigner` operationally isolated from all daily slots is therefore mandatory (Section 6.2).
3. **Host Account Bypass Validator**: If the host ERC-7579 / ERC-8286 smart account installs an additional weaker validator (e.g., single-ECDSA Type 1 or Type 11 validator) or permissive executor/fallback module, transactions routed through that module bypass `HybridAgileValidator` completely. Account-level module governance is the host account's responsibility (Section 6.4).
4. **Compromised `IFrameEnv` Deployment**: `HybridAgileValidator` and `ReferenceFrameAccount` pin `FRAME_ENV` immutably at construction (`FrameEnvReal.yul` on Hegotá, `MockFrameEnv` in tests). Deploying a malicious `IFrameEnv` breaks `S7` and `S10` (because `FrameEnvLib.approve` executes `DELEGATECALL` when `USE_DELEGATE_APPROVE == true`).
5. **Phishing / ERC-7739 Nested Wrapping**: `HybridAgileValidator` intentionally leaves ERC-7739 replayable-hash anti-phishing wrapping to the host account layer.

---

## 3. Security Invariants Traceability Matrix (`S1`–`S10`)

Every security rule defined in the [design specification](./superpowers/specs/2026-12-15-pq-agile-modules-design.md) is mapped below to its exact enforcement code and automated test coverage across unit, end-to-end integration, and stateful invariant suites.

| ID | Security Rule | Contract Enforcement (Exact Lines) | Automated Verification (Exact Test Functions) |
|---|---|---|---|
| **S1** | **Strict Hybrid AND + Active-Only Daily Execution**: Daily 4337, 1271, and 8141 validations require ALL required slots to be `ACTIVE` and valid. Any `FROZEN` or `UNCONFIRMED` slot halts all daily execution. | [`HybridAgileValidator.sol`](../src/modules/HybridAgileValidator.sol#L205-L242) (`validateUserOp`, `isValidSignatureWithSender`), [`L288-L301`](../src/modules/HybridAgileValidator.sol#L288-L301) (`validateFrame`), [`L319-L345`](../src/modules/HybridAgileValidator.sol#L319-L345) (`freeze`), [`L440-L449`](../src/modules/HybridAgileValidator.sol#L440-L449) (`executeSwap` status rules), [`L708-L716`](../src/modules/HybridAgileValidator.sol#L708-L716) (`_allSlotsActive`), [`L803-L831`](../src/modules/HybridAgileValidator.sol#L803-L831) (`_verifySlots`) | **Unit:** `HybridAgileValidator4337.t.sol::test_validateUserOp_requiresAllSlotsActiveAndValid`, `test_isValidSignatureWithSender_validInvalidAndNeverReverts`, `test_20ByteContractSigner_andFourSlotValidation`; `ControlPlane.t.sol::test_freezeAndUnfreeze_authRulesAndBlocksDailyTx`, `test_ownerSwapFlow_timelockEpochAndOld1271Invalidated`; `ReferenceFrameAccount.t.sol::test_verify_revertsIfEitherClaimMissingOrSlotFrozen`<br>**Integration:** `Scenarios4337.t.sol::test_scenario1_latticeCompromised_freezeSwapConfirmAndOld1271Invalidated`; `Scenarios8141.t.sol::test_8141_scenario1_hashSwapAndApproveFlow`<br>**Invariant:** `HybridAgileInvariant.t.sol::invariant_S1_noDailyTxWhenFrozenOrUnconfirmed` |
| **S2** | **Cross-Assumption-Class PQ Diversity**: Required set has `2..4` unique slots covering `>= 2` distinct `AssumptionClass` values (`ECC`, `LATTICE`, `HASH`) and `>= 1` PQ class (`LATTICE` or `HASH`), enforced on install, `proposeSwap`, and `executeSwap`. | [`HybridPolicyLib.sol`](../src/modules/HybridPolicyLib.sol#L12-L59) (`MIN_SLOTS`, `MAX_SLOTS`, `assumptionClass`, `isPostQuantum`), [`L62-L88`](../src/modules/HybridPolicyLib.sol#L62-L88) (`validateSlotConfig`, `validateEmergencyConfig`), [`L98-L152`](../src/modules/HybridPolicyLib.sol#L98-L152) (`validateSlotSet`); [`HybridAgileValidator.sol`](../src/modules/HybridAgileValidator.sol#L147-L150) (`onInstall`), [`L381`](../src/modules/HybridAgileValidator.sol#L381) (`proposeSwap`), [`L438`](../src/modules/HybridAgileValidator.sol#L438) (`executeSwap`), [`L740-L750`](../src/modules/HybridAgileValidator.sol#L740-L750) (`_buildCandidateAndValidate`) | **Unit:** `HybridPolicyLib.t.sol::test_assumptionClassMapping`, `test_validateSlotSet_acceptsValidHybridPairs`, `test_validateSlotSet_rejectsSameAssumptionClass`, `test_validateSlotSet_rejectsInvalidBoundsAndMalformedSlot`, `test_validateSlotSet_rejectsDuplicateSignerOrFrameKey`, `test_validateEmergencyConfig_requiresHashSlhDsaAndValidSigner`; `HybridAgileValidator4337.t.sol::test_onInstall_enforcesPolicyValidation`; `ControlPlane.t.sol::test_proposeSwap_policyValidationAndExecuteSwapRevalidation`<br>**Invariant:** `HybridAgileInvariant.t.sol::invariant_S2_installedSlotsAlwaysCrossClassAndPQ` |
| **S3** | **Capped Emergency Authority (`UNCONFIRMED` Single-Slot Cap)**: Emergency key (`HASH_SLHDSA`) can only `freeze` and `proposeSwap` (never execute funds, `unfreeze`, `cancelSwap`, `confirmSwap`, `revertSwap`, `rotateEmergencyKey`, or `setTimelockDelay`). An executed emergency swap enters `UNCONFIRMED`, blocking further swaps until owner `confirmSwap` or `revertSwap`. | [`HybridAgileValidator.sol`](../src/modules/HybridAgileValidator.sol#L331-L341) (`freeze`), [`L348-L362`](../src/modules/HybridAgileValidator.sol#L348-L362) (`unfreeze`), [`L373-L399`](../src/modules/HybridAgileValidator.sol#L373-L399) (`proposeSwap`), [`L404-L418`](../src/modules/HybridAgileValidator.sol#L404-L418) (`cancelSwap`), [`L440-L447`](../src/modules/HybridAgileValidator.sol#L440-L447) (`executeSwap`), [`L462-L496`](../src/modules/HybridAgileValidator.sol#L462-L496) (`confirmSwap`, `revertSwap`), [`L835-L858`](../src/modules/HybridAgileValidator.sol#L835-L858) (`_authorizeControl`) | **Unit:** `ControlPlane.t.sol::test_emergencySwapFlow_requiresConfirmAndBlocksSecondEmergencySwap`, `test_stolenEmergencyKey_missedTimelock_classicalNotPrematurelyRetired_ownerReverts`, `test_cancelSwap_rejectsEmergencyAndSingleFamily`<br>**Integration:** `Scenarios4337.t.sol::test_scenario2_stolenEmergencyKey_ownerRespondsInTime`, `test_scenario3_stolenEmergencyKey_ownerMissesTimelock_revertsSwap`; `Scenarios8141.t.sol::test_8141_scenario2_stolenEmergencyKey_ownerCancels`, `test_8141_scenario3_stolenEmergencyKey_missedTimelock_ownerReverts`<br>**Invariant:** `HybridAgileInvariant.t.sol::invariant_S3_emergencyKeyAloneNeverAuthorizesExecution` |
| **S4** | **Mandatory Timelock & Monotonic Epoch Invalidation**: Every swap waits `timelockDelay` (`>= 1 hours`, default `48 hours`) and is cancellable. Execution increments `policyEpoch`, immediately invalidating prior ERC-1271/4337 signatures. Shortening `timelockDelay` waits the currently active delay. | [`HybridPolicyLib.sol`](../src/modules/HybridPolicyLib.sol#L18-L21), [`L166-L180`](../src/modules/HybridPolicyLib.sol#L166-L180); [`HybridAgileValidator.sol`](../src/modules/HybridAgileValidator.sol#L382) (`proposeSwap`), [`L431`](../src/modules/HybridAgileValidator.sol#L431) & [`L451`](../src/modules/HybridAgileValidator.sol#L451) (`executeSwap`), [`L492`](../src/modules/HybridAgileValidator.sol#L492) (`revertSwap`), [`L525-L566`](../src/modules/HybridAgileValidator.sol#L525-L566) (`setTimelockDelay`, `executeTimelockDelay`), [`L718-L738`](../src/modules/HybridAgileValidator.sol#L718-L738) (`_checkedExecutableAfter`, `_requireTimelockExpired`) | **Unit:** `HybridPolicyLib.t.sol::test_timelockDelay_validationAndResolution`, `testFuzz_validateTimelockDelay`; `ControlPlane.t.sol::test_ownerSwapFlow_timelockEpochAndOld1271Invalidated`, `test_timelockDelay_lengthenImmediate_shortenDelayed_belowMinReverts`, `test_timelockOverflow_revertsCleanly`<br>**Integration:** `Scenarios4337.t.sol::test_scenario1_latticeCompromised_freezeSwapConfirmAndOld1271Invalidated`<br>**Invariant:** `HybridAgileInvariant.t.sol::invariant_policyEpochNeverDecreases` |
| **S5** | **All-Original-Slots (Including Frozen) Recovery Auth**: `unfreeze`, `cancelSwap`, `confirmSwap`, and `revertSwap` require explicit signatures from all relevant slots (including `FROZEN` slots), defeating single-family cancellation and emergency-key lockouts. Empty-signature account self-calls are rejected whenever any slot is non-`ACTIVE` or on explicit-only actions. | [`HybridAgileValidator.sol`](../src/modules/HybridAgileValidator.sol#L32-L35) (`AUTH_MODE_*`), [`L358`](../src/modules/HybridAgileValidator.sol#L358) (`unfreeze`), [`L413`](../src/modules/HybridAgileValidator.sol#L413) (`cancelSwap`), [`L468`](../src/modules/HybridAgileValidator.sol#L468) (`confirmSwap`), [`L487`](../src/modules/HybridAgileValidator.sol#L487) (`revertSwap`), [`L803-L855`](../src/modules/HybridAgileValidator.sol#L803-L855) (`_verifySlots`, `_authorizeControl`) | **Unit:** `ControlPlane.t.sol::test_freezeAndUnfreeze_authRulesAndBlocksDailyTx`, `test_cancelSwap_rejectsEmergencyAndSingleFamily`, `test_accountSelfCall_allowedOnlyWhenAllSlotsActive`, `test_ownerSwapFlow_timelockEpochAndOld1271Invalidated`<br>**Integration:** `Scenarios4337.t.sol::test_scenario2_stolenEmergencyKey_ownerRespondsInTime`, `test_scenario4_compromisedLatticeAttackerCannotCancelLegitimateSwap`; `Scenarios8141.t.sol::test_8141_scenario2_stolenEmergencyKey_ownerCancels`, `test_8141_scenario4_singleCompromisedFamilyCannotCancel` |
| **S6** | **Irreversible Classical Retirement & Uninstall Tombstones**: Removing the last `ECC` slot permanently latches `classicalRetired = true` (on owner `executeSwap` or emergency `confirmSwap`). `classicalRetired`, `policyEpoch`, and `controlNonce` persist across `onUninstall` and are re-enforced on `onInstall`. | [`HybridPolicyLib.sol`](../src/modules/HybridPolicyLib.sol#L113-L118), [`L155-L163`](../src/modules/HybridPolicyLib.sol#L155-L163); [`HybridAgileValidator.sol`](../src/modules/HybridAgileValidator.sol#L148) (`onInstall`), [`L186-L195`](../src/modules/HybridAgileValidator.sol#L186-L195) (`onUninstall`), [`L454-L456`](../src/modules/HybridAgileValidator.sol#L454-L456) (`executeSwap`), [`L475`](../src/modules/HybridAgileValidator.sol#L475) (`confirmSwap`), [`L752-L764`](../src/modules/HybridAgileValidator.sol#L752-L764) (`_maybeRetireClassical`) | **Unit:** `HybridPolicyLib.t.sol::test_validateSlotSet_rejectsClassicalWhenRetired`; `HybridAgileValidator4337.t.sol::test_tombstones_persistClassicalRetiredEpochAndControlNonceAcrossUninstall`; `ControlPlane.t.sol::test_stolenEmergencyKey_missedTimelock_classicalNotPrematurelyRetired_ownerReverts`, `test_classicalRetirement_latchesOnOwnerSwapOrConfirmSwap_survivesUninstallReinstall`, `test_onUninstall_clearsPendingSwapUnconfirmedAndPendingDelay_preservesTombstones`<br>**Integration:** `Scenarios4337.t.sol::test_scenario5_qDayRetireClassical_blocksReAddingEccEvenAfterUninstall`; `Scenarios8141.t.sol::test_8141_scenario5_qDayRetireClassical_twoPqFrameClaims`<br>**Invariant:** `HybridAgileInvariant.t.sol::invariant_S6_classicalRetiredIsPermanentEvenAcrossUninstall` |
| **S7** | **EIP-8141 / ERC-8286 Frame Safety**: Enforce active frame is `VERIFY` and `resolvedTarget == txSender == account`. Never treat `msg.sender == 0xaa` as authorization. Clear execution approval bit (`bit 1`) if any `SENDER` frame targets non-self or uses an unsupported ERC-8286 execution mode. | [`HybridAgileValidator.sol`](../src/modules/HybridAgileValidator.sol#L261-L312) (`validateFrame`); [`ReferenceFrameAccount.sol`](../src/reference/ReferenceFrameAccount.sol#L94-L96) (`entryPoint != 0xaa`), [`L213-L300`](../src/reference/ReferenceFrameAccount.sol#L213-L300) (`verify`) | **Unit:** `ReferenceFrameAccount.t.sol::test_S7_defaultFrameSpoofing0xaaCallerRevertsOnVerifyAndExecute`, `test_S7_nonSelfSenderFrameClearsExecutionBit`, `test_S7_unsupportedSenderFrameExecutionModeClearsExecutionBit`, `test_S7_thirdPartyStaticcallToValidateFrameReturnsZero`, `test_verify_approvesExecutionAndPayment_whenBothClaimsHold`, `test_verify_respectsAllowedScopeAndPaymasterMode`; `MockFrameEnv.t.sol::test_hasClaim_requiresExactMsgMatch`, `test_approve_enforcesScopeTargetAndSingleExecution`<br>**Integration:** `Scenarios8141.t.sol` (Scenarios 1–5) |
| **S8** | **Domain Separation & Replay Binding**: EIP-712 domain binds `chainId` and validator address; digests bind `account`, `policyEpoch`, and `controlNonce` (for control actions). EIP-8141 binds exact `TXPARAM(0x08)` `sig_hash` into `HASCLAIM`. | [`HybridAgileValidator.sol`](../src/modules/HybridAgileValidator.sol#L41-L64) (typehashes), [`L110`](../src/modules/HybridAgileValidator.sol#L110) (`EIP712`), [`L287`](../src/modules/HybridAgileValidator.sol#L287) & [`L298`](../src/modules/HybridAgileValidator.sol#L298) (`TXPARAM_SIG_HASH`), [`L573-L590`](../src/modules/HybridAgileValidator.sol#L573-L590), [`L630-L686`](../src/modules/HybridAgileValidator.sol#L630-L686), [`L766-L786`](../src/modules/HybridAgileValidator.sol#L766-L786), [`L857`](../src/modules/HybridAgileValidator.sol#L857) (`++acct.controlNonce`) | **Unit:** `HybridAgileValidator4337.t.sol::test_validateUserOp_bindsChainIdAccountAndPolicyEpoch`, `test_isValidSignatureWithSender_validInvalidAndNeverReverts`, `test_digestsAndActionHashes_matchCanonicalEIP712Formulas`; `ControlPlane.t.sol::test_controlNoncePreventsReplay`, `test_actionHashHelpers_matchCanonicalFormulas`; `MockFrameEnv.t.sol::test_hasClaim_requiresExactMsgMatch`<br>**Integration:** `WalletCompat.t.sol::test_freezeAndSwapOnWalletA_hasZeroEffectOnWalletB` |
| **S9** | **Non-Reverting Validation on Malformed Inputs / Reverting Verifiers**: `validateUserOp`, `isValidSignatureWithSender`, `validateFrame`, and ERC-7913 adapters return canonical failure sentinels (`1`, `0xffffffff`, `0x0`) rather than reverting on invalid ABI, truncated/dirty returndata, or inner verifier reverts (e.g., `BadPubKeyBlob`). | [`HybridAgileValidator.sol`](../src/modules/HybridAgileValidator.sol#L205-L251), [`L261-L312`](../src/modules/HybridAgileValidator.sol#L261-L312), [`L789-L798`](../src/modules/HybridAgileValidator.sol#L789-L798); [`ERC7913MlDsa44Adapter.sol`](../src/verifiers/ERC7913MlDsa44Adapter.sol#L47-L72); [`ERC7913SlhDsa128sAdapter.sol`](../src/verifiers/ERC7913SlhDsa128sAdapter.sol#L40-L55) | **Unit:** `ERC7913Adapters.t.sol::test_mlDsa44Adapter_catchesInnerBadPubKeyBlobRevert`, `test_mlDsa44Adapter_neverRevertsOnMalformedInput`, `test_mlDsa44Adapter_neverRevertsOnMutatedCommittedBlob`, `test_slhDsa128sAdapter_neverRevertsOnMalformedInput`, `test_adapters_catchRevertingAndMalformedReturnVerifiers`; `HybridAgileValidator4337.t.sol::test_validateUserOp_neverRevertsOnMalformedSignatureOrRevertingVerifier`, `test_validateUserOp_adversarialAbiPayloadsNeverRevert`, `test_validateUserOp_rejectsMalformedVerifierReturndata`, `test_isValidSignatureWithSender_validInvalidAndNeverReverts`; `ControlPlane.t.sol::test_malformedSignaturesAndRevertingVerifier_revertCleanly` |
| **S10** | **Strict `STATICCALL` Isolation (Zero Verifier `DELEGATECALL`)**: All external ERC-7913 verifiers, `IFrameValidator.validateFrame`, and read-only `IFrameEnv` queries execute exclusively via `STATICCALL`. | [`HybridAgileValidator.sol`](../src/modules/HybridAgileValidator.sol#L205-L312), [`L803-L831`](../src/modules/HybridAgileValidator.sol#L803-L831); [`ERC7913MlDsa44Adapter.sol`](../src/verifiers/ERC7913MlDsa44Adapter.sol#L60-L61); [`ERC7913SlhDsa128sAdapter.sol`](../src/verifiers/ERC7913SlhDsa128sAdapter.sol#L45-L47); [`ReferenceFrameAccount.sol`](../src/reference/ReferenceFrameAccount.sol#L240); [`FrameEnvLib.sol`](../src/frame/FrameEnvLib.sol#L19-L35) | **Unit:** `HybridAgileValidator4337.t.sol::test_validateUserOp_neverRevertsOnMalformedSignatureOrRevertingVerifier` (`sstoreProbe`), `test_isValidSignatureWithSender_validInvalidAndNeverReverts` (`sstoreProbe`); `ReferenceFrameAccount.t.sol::test_S10_verifyCallsValidateFrameViaStaticcall` |

---

## 4. Option-A `UNCONFIRMED` State-Machine Security Argument

A central design hazard in any emergency-recovery system is the **"stolen emergency key + offline owner"** scenario: if an emergency key can replace arbitrary slots after a timelock, an attacker who steals the emergency key while the owner is offline for two timelock intervals could sequentially replace Slot 0 and then Slot 1, gaining full signing authority over the account.

`HybridAgileValidator` eliminates this attack structurally via the **Option-A `UNCONFIRMED` state machine**:

### 4.1 Why an Emergency Key Alone Can Never Capture `>= 2` Slots

Let the account start with $n \in \{2, 3, 4\}$ owner-controlled required slots (`S2`). Consider an adversary holding **only** `emergencySigner`:

1. **Single pending proposal cap**: `proposeSwap` reverts with `SwapAlreadyPending()` whenever `pendingSwap.active == true` ([`HybridAgileValidator.sol#L373-L375`](../src/modules/HybridAgileValidator.sol#L373-L375)).
2. **Mandatory `UNCONFIRMED` quarantine on emergency execution**: When `executeSwap` executes a proposal with `byEmergency == true` ([`L440-L447`](../src/modules/HybridAgileValidator.sol#L440-L447)), the contract:
   - Saves the replaced slot in `acct.unconfirmed.previousSlot` and sets `acct.unconfirmed.active = true`.
   - Sets `acct.slots[idx].status = SlotStatus.UNCONFIRMED`.
   - Overwrites `acct.slots[idx].config` and increments `policyEpoch`.
3. **Total freeze on daily execution**: Because `slots[idx].status == UNCONFIRMED != ACTIVE`, all three validation entry points (`validateUserOp`, `isValidSignatureWithSender`, `validateFrame`) return failure (`S1`). Even if the attacker somehow obtained signatures for other slots, the `UNCONFIRMED` slot itself blocks execution.
4. **Hard cap against a second swap**: While `acct.unconfirmed.active == true`, `proposeSwap` unconditionally reverts with `UnconfirmedSwapExists()` ([`L376-L378`](../src/modules/HybridAgileValidator.sol#L376-L378)) for **all** slots and **all** `AuthKind`s. The attacker therefore can **never** replace any of the remaining $n - 1 \ge 1$ owner slots.
5. **Unforgeable exit from `UNCONFIRMED`**: Only two transitions can clear `acct.unconfirmed.active`:
   - `confirmSwap`: requires `AUTH_MODE_ALL_EXPLICIT` signatures from **all $n$ current slots** ([`L468`](../src/modules/HybridAgileValidator.sol#L468)), which includes the $n - 1 \ge 1$ untouched owner slots (even if frozen). The attacker lacks those keys and cannot confirm.
   - `revertSwap`: requires `AUTH_MODE_REVERT_EXPLICIT` signatures from the $n - 1$ remaining owner slots **plus** `acct.unconfirmed.previousSlot` ([`L487`](../src/modules/HybridAgileValidator.sol#L487), [`L820-L828`](../src/modules/HybridAgileValidator.sol#L820-L828)). Upon return, the owner restores the exact pre-attack slot, increments `policyEpoch`, clears `unconfirmed`, unfreezes any frozen slots, and rotates the compromised emergency key.

Thus, by induction over reachable states, an emergency-key-only adversary can control **at most $1$ slot**, which is strictly less than the $n \ge 2$ active slots required for any fund-moving transaction — regardless of how long the owner remains offline.

### 4.2 Why `classicalRetired` Defers Until `confirmSwap`

Suppose an account holds `[ECDSA, ML-DSA]` and an attacker with a stolen emergency key swaps Slot 0 (`ECDSA`) to an attacker `SLH-DSA` key while the owner is offline past the timelock.

- If `executeSwap` latched `classicalRetired = true` immediately on emergency execution, the owner's subsequent `revertSwap` (or post-recovery restoration of their classical slot) would leave the account permanently unable to restore or reinstall an `ECC` slot — allowing a stolen emergency key to perform a permanent **cryptographic griefing attack** on classical retirement.
- Therefore, [`executeSwap`](../src/modules/HybridAgileValidator.sol#L454-L456) calls `_maybeRetireClassical` **only** when `!byEmergency`. For emergency-initiated swaps, `_maybeRetireClassical` executes inside [`confirmSwap`](../src/modules/HybridAgileValidator.sol#L475) only after the owner explicitly confirms the new slot with all current slots.

### 4.3 Why Owner `executeSwap` Preserves `FROZEN` Status

For owner-initiated swaps (`byEmergency == false`), [`executeSwap`](../src/modules/HybridAgileValidator.sol#L440-L449) intentionally **does not** reset `acct.slots[idx].status` to `ACTIVE`:
- An `ACTIVE` slot remains `ACTIVE`.
- A `FROZEN` slot (whether frozen before `proposeSwap` or frozen mid-timelock by the emergency key in response to an active incident) remains `FROZEN` after `executeSwap` until the owner calls `unfreeze` with all current slots (`S1`, `S5`).

This prevents a pending pre-incident owner swap from silently lifting an emergency freeze when its timelock expires.

---

## 5. Uninstall / Reinstall Nuance & Persistent Tombstones

A natural question is: *can an account bypass the swap timelock by calling `uninstallModule` and immediately calling `installModule` with new slots?*

**Yes — by deliberate design, dual-lock uninstall is NOT blocked:**

1. Calling `account.uninstallModule(...)` on an ERC-7579/ERC-8286 account requires passing the account's active daily execution path, which requires **all required slots to be `ACTIVE` and signing** (or the host account's own privileged governance).
2. Any party capable of signing with all active slots across `>= 2` cryptographic families can already transfer 100% of the account's ETH and tokens immediately. Blocking uninstall would add zero security against single-family or emergency-key adversaries while creating severe lock-out risk if a user legitimately migrates to a new validator contract.
3. Conversely, whenever any slot is `FROZEN` or `UNCONFIRMED`, daily transactions fail (`S1`), so neither an emergency-key attacker nor a single-family attacker can invoke `uninstallModule`.

**What DOES persist across full uninstallation (`installCount` reaching `0`):**

In [`HybridAgileValidator.onUninstall`](../src/modules/HybridAgileValidator.sol#L171-L196):
- Active slots, `emergencySigner`, `timelockDelay`, `pendingSwap`, `unconfirmed`, and `pendingDelay` are cleared.
- **`classicalRetired`** is **preserved permanently**. Reinstalling `HybridAgileValidator` on the same account with any `CLASSICAL_ECC` slot reverts `ClassicalRetired()` (`S6`).
- **`policyEpoch`** is **preserved and incremented (`++acct.policyEpoch`)**, permanently invalidating all pre-uninstall ERC-1271 and ERC-4337 signatures even if identical slot keys are reinstalled (`S4`, `S8`).
- **`controlNonce`** is **preserved**, preventing cross-lifecycle replay of previously signed control-plane authorizations (`S8`).
- **Dual-type reference counting**: When installed as both Type 1 and Type 11 (`installCount == 2`), uninstalling only Type 11 decrements `installCount` to `1` without wiping slots or advancing `policyEpoch`, keeping Type 1 validation uninterrupted.

---

## 6. Operational, Mempool & Integration Caveats

### 6.1 ERC-7562 Public 4337 Mempool Non-Compliance & EIP-8141 `MAX_VERIFY_GAS`

- **ERC-4337 (today)**: Real post-quantum EVM verifiers are **not compliant** with ERC-7562 canonical public 4337 mempool rules. ZKNox `ZKNOX_dilithium` (~822k cold `validateUserOp` gas) invokes an external Keccak-f[1600] helper contract (`f1600_170.hex`) and carries 23.6 KB signature envelopes; Skale `SLHDSAVerifier` consumes ~1.88M gas per validation. Deploying `HybridAgileValidator` on ERC-4337 today requires a **private bundler**, a **relaxed-rule bundler**, or an **L2 bundler** configured with elevated verification gas limits.
- **EIP-8141 (Hegotá)**: Public frame-transaction mempools enforce a `100,000` gas validation cap (`MAX_VERIFY_GAS`) and pure/restricted VERIFY-frame context. Accordingly, [`HybridAgileValidator.validateFrame`](../src/modules/HybridAgileValidator.sol#L293-L300) **only** validates slots carrying protocol-verified PROOF claims (`frameVerifier != address(0) && frameKey != bytes32(0)`, e.g., `0x81a1` secp256k1 + `0x81a3` leanSPHINCS) and returns `APPROVE_NONE (0x0)` for 4337-only EVM verifier slots such as ML-DSA-44.
- **Control plane**: Because control-plane operations (`freeze`, `proposeSwap`, `cancelSwap`, `confirmSwap`, `revertSwap`) execute as direct L1/L2 contract calls from any EOA/relayer rather than inside 4337/8141 validation frames, they are completely exempt from ERC-7562 and `MAX_VERIFY_GAS` limits — allowing full 1.84M–1.97M gas SLH-DSA-128s emergency signatures on-chain.

### 6.2 Emergency Key Separation & Post-Compromise Algorithm Selection

- **Independent emergency key custody**: `emergencySigner` (`HASH_SLHDSA`) **MUST** be distinct from every daily slot signer and isolated in separate cold custody/hardware. While `HybridPolicyLib` prevents duplicate signers among required slots, it does not forbid reusing an SLH-DSA slot key as `emergencySigner`; doing so would collapse the `S3` separation between daily and emergency authority.
- **Algorithm break vs. key loss during swaps**: `HybridPolicyLib.validateSlotSet` permits swapping a slot to a new key of the **same** algorithm family (e.g., `LATTICE_MLDSA` -> `LATTICE_MLDSA`) because recovering from a lost hardware key without changing algorithms is a legitimate operational workflow, and on-chain logic cannot distinguish key loss from cryptanalysis. **When responding to a broken cryptographic algorithm, operators MUST select a replacement from a different `AssumptionClass`** (for example, migrating `LATTICE_MLDSA` -> `HASH_SLHDSA` on 4337, or `LATTICE` -> `HASH_LEANSPHINCS` on 8141).

### 6.3 `ReferenceFrameAccount` Deployment & EIP-7702 Atomic Initialization

[`ReferenceFrameAccount.initialize()`](../src/reference/ReferenceFrameAccount.sol#L110-L123) enforces `msg.sender == _DEPLOYER || msg.sender == address(this)` and permanently seals `_initialized = true` upon either `initialize()` or any `_installModule()` call. However:
- Standard smart-account deployments MUST execute deployment and `initialize()` **atomically in a single transaction** (e.g., via a factory or ERC-4337 `initCode`) so no uninitialized window exists.
- If `ReferenceFrameAccount` (or a derivative) is used as an **EIP-7702 delegation target** for an EOA, note that `_DEPLOYER` is the singleton implementation's deployer address; therefore EIP-7702 authorization and self-initialization (`address(this).initialize(...)` or `installModule(...)`) **MUST** occur atomically in the very first delegation transaction (and production 7702 accounts should remove the `_DEPLOYER` branch in favor of `msg.sender == address(this)` only).

### 6.4 Account-Level Validator Isolation

`HybridAgileValidator` enforces hybrid AND validation only for calls routed to it by the host smart account. If a host account installs a second Type 1 or Type 11 validator (e.g., a single-key ECDSA module), an attacker who compromises that single key can bypass `HybridAgileValidator` entirely. Production host accounts should either allow only a single active validator or attach an ERC-7579 Hook blocking unauthorized module installations.

---

## 7. Stateful Invariant Fuzzing Verification

Beyond unit and end-to-end scenario tests, [`test/invariant/HybridAgileInvariant.t.sol`](../test/invariant/HybridAgileInvariant.t.sol) exercises the full `HybridAgileValidator` + `ReferenceFrameAccount` + `MockFrameEnv` state machine across **17 bounded handler selectors** (9 owner actions including dual-type uninstall/reinstall, 3 permissionless time/execution actions, and 5 adversarial actions) under the strongest `S3` adversary model (the attacker continuously holds the *latest* `emergencySigner`, even immediately after `rotateEmergencyKey`).

All 5 invariants pass across **256 runs × 64 depth = 16,384 calls** (`0` reverts, `0` discards), asserting both **safety** (blocked daily execution when frozen/unconfirmed; emergency key never authorizes daily tx, frame tx, or >1 slot swap; `classicalRetired` never clears even across uninstall/reinstall; monotonic `policyEpoch`) and **positive liveness** (all 4 daily validation paths succeed whenever all slots are `ACTIVE`):

- `invariant_S1_noDailyTxWhenFrozenOrUnconfirmed`
- `invariant_S2_installedSlotsAlwaysCrossClassAndPQ`
- `invariant_S3_emergencyKeyAloneNeverAuthorizesExecution`
- `invariant_S6_classicalRetiredIsPermanentEvenAcrossUninstall`
- `invariant_policyEpochNeverDecreases`

Reproduce locally:

```bash
forge test --match-path test/invariant/HybridAgileInvariant.t.sol -vv
```
