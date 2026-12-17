# Ethereum Magicians Post Draft — ERC-8286 Reference Implementation & Spec Observations

> **Target venue:** Ethereum Magicians — ERC-8286 (*Modular Accounts for Frame Transactions*) discussion thread: https://ethereum-magicians.org/t/erc-8286-modular-accounts-for-frame-transactions/28695
> **Status:** Ready to post

---

## Title / Subject

**Clean-room MIT reference implementation of ERC-8286 (`ReferenceFrameAccount` + dual Type 1 / Type 11 `HybridAgileValidator`) + S7 attack suite & 5 spec implementation observations**

---

## Post Body

Hi everyone,

We built and tested a clean-room, MIT-licensed reference implementation of **ERC-8286** (`executionRoute() == 0x01`, contract-dispatched) paired with a dual-target **Type 1 (`MODULE_TYPE_VALIDATOR`) + Type 11 (`MODULE_TYPE_FRAME_VALIDATOR`)** post-quantum hybrid validator (`HybridAgileValidator`), plus a Foundry EIP-8141 emulator (`MockFrameEnv`) and a 190-byte standalone Yul opcode adapter (`FrameEnvReal.yul`):

- **Repository:** https://github.com/mnbvcxzz1375/pq-agile-modules (`pq-agile-modules`, MIT, unaudited research prototype)
- **Pinned spec commits:**
  - EIP-8141: `ethereum/EIPs@2a8d5a46622e01fe04eb602965c33fdd1cc6d57f` (2026-12-11)
  - ERC-8286: `ethereum/ERCs@30bfdf9cd3c6c31eb180dded09c2e162a2c248e2` (2026-09-13)

### What Is Implemented

1. **`ReferenceFrameAccount` (`src/reference/ReferenceFrameAccount.sol`, 11,389 B runtime)**:
   - Built on OpenZeppelin `v5.7.0` `AccountERC7579Hooked`, scoped strictly as a **per-instance factory-deployed account** (not a shared EIP-7702 singleton delegate).
   - Implements `IERC8286FrameAccount`: `executionRoute() == 0x01`, `supportsApprovalMode(0x1..0x3)`, Type 11 (`MODULE_TYPE_FRAME_VALIDATOR = 11`) install/uninstall lifecycle with ERC-7579 Type-4 hook support, and `supportsExecutionMode` for `FRAME_MODE_SINGLE` (`0x0201`), `FRAME_MODE_SINGLE_ATOMIC` (`0x0200`), `FRAME_MODE_BATCH` (`0x0301`), and `FRAME_MODE_BATCH_ATOMIC` (`0x0300`).
   - `verify(bytes calldata data)` verifies `FRAMEPARAM(cur, MODE) == VERIFY` and `RESOLVED_TARGET == address(this)`, resolves the installed Type 11 validator from `data[:20]`, invokes `IFrameValidator(validator).validateFrame(data[20:])` strictly via `STATICCALL`, masks with `allowedScope`, inspects all `SENDER` frames for self-target and execution-mode compliance (clearing bit 1 on violation), reverts without calling `APPROVE` if the resulting mode is `0x0` or unsupported, and invokes `APPROVE`.
2. **`HybridAgileValidator` (`src/modules/HybridAgileValidator.sol`, 19,635 B runtime, 4,941 B EIP-170 margin)**:
   - Single deployed contract serving both ERC-4337/ERC-1271 (Type 1) and EIP-8141/ERC-8286 (Type 11), with on-chain assumption-class matching for EIP-8141's enshrined protocol verifiers (`0x81a1` ⇒ `ECC`, `0x81a3` ⇒ `HASH`, `FrameVerifierFamilyMismatch`) and optional per-account `IVerifierFamilyRegistry` attestation (`setVerifierRegistry`).
   - In `validateFrame(bytes calldata data)`, rejects invalid 1-byte narrowing scopes before touching storage or `FRAME_ENV`, enforces `TXPARAM(SENDER) == msg.sender`, `FRAMEPARAM(cur, MODE) == VERIFY`, `FRAMEPARAM(cur, RESOLVED_TARGET) == msg.sender`, checks all required slots are `ACTIVE`, and verifies `HASCLAIM(frameVerifier, frameKey, TXPARAM(0x08))` across cross-family slots (e.g., `SECP256K1_VERIFIER 0x81a1` + `LEANSPHINCS_VERIFIER 0x81a3`). Slots without a native `frameVerifier` (such as EVM ML-DSA-44) return `APPROVE_NONE (0x0)` so public mempool `MaxVerifyGas` constraints are never violated.
3. **`EmbeddedHybridFrameAccount` (`src/reference/EmbeddedHybridFrameAccount.sol`, 23,656 B runtime)**:
   - Public-mempool-compatible companion account embedding the exact same S1–S10 policy inside packed ERC-7201 storage owned by `tx.sender` so `verify()` performs zero foreign `SLOAD`s and passes real `go-ethereum@hegota-devnet-0` `framepool.Add` with `err == nil`.
4. **Isolated Frame Opcode Layer (`src/frame/`)**:
   - `FrameConstants.sol` pins all `TXPARAM` IDs (`0x00..0x04, 0x07..0x0B`; `0x05` and `0x06` are unassigned in EIP-8141@2a8d5a46622e), `FRAMEPARAM` (`0x00..0x0B`), frame modes, and approval masks.
   - `FrameEnvReal.yul` (190 B runtime / 206 B initcode, compiles cleanly via `solc 0.8.30 --strict-assembly --evm-version osaka --optimize --bin --asm`) wraps `TXPARAM (0xb0)`, `FRAMEPARAM (0xb3)`, `HASCLAIM (0xb4)`, and `APPROVE (0xaa)` (dispatched via `DELEGATECALL` so `ADDRESS == resolved_target`, and protected by an embedded `setimmutable(0, "self", address())` guard so direct calls to `FrameEnvReal.approve` always revert, mirroring EIP-8141's `CanonicalPaymasterPay.yul`).
   - `MockFrameEnv` (`test/mocks/MockFrameEnv.sol`) mirrors EIP-8141's exact preconditions in Foundry without copying any external unlicensed emulator code.
   - **Real Hegotá Client Verification:** `FrameEnvReal.yul`, `ReferenceFrameAccount`, `HybridAgileValidator`, and `EmbeddedHybridFrameAccount` are tested end-to-end against pinned **`ethereum/go-ethereum@hegota-devnet-0` (`7ef6550909252655cb12c437712302d7884c2861`)** in `interop/hegota/hegota_interop_test.go` (`./scripts/run_hegota_interop.sh`, **8/8 Go tests passing**, including real secp256k1 `0x81a1`, real leanSPHINCS `0x81a3`, canonical `EXPIRY` + multi-`SENDER` frames, and real `core/txpool/framepool`).

### Adversarial & End-to-End Test Coverage

All **136/136 Foundry tests** (13 suites via `forge test --list --json`, `ffi = false`, `isolate = true`) AND **8/8 real Hegotá Go interop tests** pass. Specifically for ERC-8286 / S7 security:

- `test/unit/ReferenceFrameAccount.t.sol` & `test/unit/EmbeddedHybridFrameAccount.t.sol`:
  - `test_S7_defaultFrameSpoofing0xaaCallerRevertsOnVerifyAndExecute`: confirms `msg.sender == 0xaa` carries zero authorization in a `DEFAULT` frame (both `verify()` and `execute()` revert; constructor also rejects `entryPoint_ == 0xaa` and codeless or EIP-7702 `frameEnv_`).
  - `test_S7_nonSelfSenderFrameClearsExecutionBit`: confirms any `SENDER` frame targeting a non-self contract clears bit 1 (`APPROVE_EXECUTION`), reverting when `allowedScope == 0x2` or when `senderApproved == false`.
  - `test_S7_unsupportedSenderFrameExecutionModeClearsExecutionBit`: confirms `NoBatchAtomicFrameAccount` and `NoSingleAtomicFrameAccount` clear bit 1 on unsupported atomic batch topologies, including predecessor-flagged `DEFAULT -> SENDER` chains.
  - `test_S7_thirdPartyStaticcallToValidateFrameReturnsZero`: confirms an uninitialized attacker, an initialized attacker sharing identical `(frameVerifier, frameKey)` slots, and a paymaster VERIFY frame all receive `0x0` from `validateFrame`.
  - `test_S10_verifyCallsValidateFrameViaStaticcall`: confirms a stateful `IFrameValidator` attempting `SSTORE` reverts under `STATICCALL`.
  - `test_moduleLifecycle_type11InstallUninstallLeavesType1Intact`: proves independent Type 11 uninstall leaves Type 1 state intact.
  - `test_type4Hook_firesOnType11LifecycleAndExecute_skipsVerify_andBlocksWhenReverting`: confirms a real ERC-7579 Type-4 `IERC7579Hook` fires once on Type-11 install/uninstall and SENDER `execute()`, zero times on `verify()`, and revert-blocks Type-11 install/uninstall when reverting.
- `interop/hegota/hegota_interop_test.go` (real `ethereum/go-ethereum@hegota-devnet-0`):
  - `TestHegota_E2E_HybridSecp256k1AndLeanSphincsFrameTx`: real `0x81a1` (`3,100` gas) + real `0x81a3` (`21,300` gas) + `ReferenceFrameAccount.verify` (`41,225` gas, total prefix `65,625 <= 100,000`) -> `MockTarget.setValue(42)`.
  - `TestHegota_FrameEnvRealDirectApproveReverts`: proves `FrameEnvReal.yul`'s immutable `self` guard reverts direct `approve(3)` on real Hegotá EVM.
  - `TestHegota_FramePoolPublicMempoolBaseline_ExternalSingletonRejected`: empirically confirms real `framepool.Add` rejects external singleton `HybridAgileValidator` with `ErrTraceViolation: foreign storage read`.
  - `TestHegota_EmbeddedAccount_PublicFramePoolAdmitted_And_E2E`: empirically confirms real `framepool.Add` **admits `EmbeddedHybridFrameAccount` with `err == nil` (`TxStatusPending`)** (`VERIFY = 27,206` gas, total prefix `51,606 <= 100,000`) and executes `MockTarget.setValue(8141)` end-to-end!
  - `TestHegota_EmbeddedAccount_PublicFramePool_ExpiryAndMultiSenderFrames`: empirically confirms real `framepool.Add` admits canonical `EXPIRY` (`3,051` gas) + 1-byte narrowing `verify(0x03)` (`29,246` gas) + 2 `SENDER` frames (`56,697 <= 100,000` prefix) and commits both SENDER calls!
- `test/integration/Scenarios8141.t.sol`: end-to-end 5-scenario crypto-agility flows (`0x81a1 + 0x81a3` freeze, timelocked swap, stolen emergency key cancel/revert, Q-Day classical retirement to two PQ frame verifiers).
- `test/invariant/HybridAgileInvariant.t.sol`: 256 runs × 64 depth (`16,384` calls across 19 handler selectors, `0` reverts) asserting `validateFrame` and `ReferenceFrameAccount.verify` safety + liveness across arbitrary control-plane and uninstall/reinstall sequences.

**Measured VERIFY-frame gas (real `go-ethereum@hegota-devnet-0` vs. cold `MockFrameEnv`):**
- Real Hegotá `EmbeddedHybridFrameAccount.verify` (`0x81a1 + 0x81a3`): **`27,206` gas** (prefix `51,606 <= 100,000`, **public `framepool` admitted**; `56,697` prefix with canonical `EXPIRY` + 2 `SENDER` frames).
- Real Hegotá `ReferenceFrameAccount.verify` + `HybridAgileValidator` (`0x81a1 + 0x81a3`): **`41,225` gas** (prefix `65,625 <= 100,000`, consensus-valid; rejected by strict `framepool` for foreign `SLOAD`).
- Foundry `MockFrameEnv` upper-bound estimate (`test/bench/GasBenchmarks.t.sol`): `HybridAgileValidator.validateFrame` `50,931` gas; `ReferenceFrameAccount.verify` `108,702` gas.
- Preceding PROOF frames add `3,100` (`0x81a1`) + `21,300` (`0x81a3`) = `24,400` gas (counted inside `framepool.MaxVerifyGas = 100,000`) and `129 + 5,746 = 5,875 B` PROOF-frame calldata.

---

### Five Concrete Implementation Observations for ERC-8286

Implementing ERC-8286 end-to-end surfaced five subtleties that may be worth clarifying explicitly in the ERC text:

#### 1. Dual Type-1 + Type-11 Installation Lifecycle (Ref-Counting Ambiguity)
Many production validators will implement **both** ERC-7579 Type 1 (`MODULE_TYPE_VALIDATOR`) for ERC-4337/ERC-1271 and ERC-8286 Type 11 (`MODULE_TYPE_FRAME_VALIDATOR`) for EIP-8141 in a single contract. However, ERC-7579's `IERC7579Module.onInstall(bytes)` and `onUninstall(bytes)` do **not** receive `moduleTypeId`. When an account installs the same validator under Type 1 and then Type 11:
- A naive validator reverts on the second `onInstall` (already initialized) or silently wipes Type 1 state when only Type 11 is uninstalled.
- **Our pattern (`HybridAgileValidator.sol#L139-L211`)**: maintain a per-account `installCount` reference counter capped at `2` (the two supported module types); require non-empty `InitConfig` on first install (`installCount == 0`), require empty `data` on the second install (`installCount == 1`), reject a third `onInstall`, and only wipe active slots when `installCount` drops to `0`.
- **Suggestion for ERC-8286**: add a brief *Dual-Type Module Lifecycle* note recommending bounded reference counting (and documenting that accounts should pass empty `initData` on secondary type installs) so Type 1 + Type 11 validators interoperate cleanly across ERC-7579 accounts.

#### 2. `HASCLAIM (0xb4)` Requires Explicit `TXPARAM(0x08)` (Unlike PROOF Frame `msg == 0`)
In EIP-8141 (`@2a8d5a46622e`), a PROOF frame accepts `msg = bytes32(0)` as shorthand to verify a signature over the transaction's `sig_hash`. By contrast, the `HASCLAIM` opcode checks exact equality on the `(verifier, key, msg)` tuple and does **not** alias `bytes32(0)` to `sig_hash`. A validator that passes `bytes32(0)` to `HASCLAIM` will silently return `false`.
- **Suggestion for ERC-8286**: explicitly note in the `IFrameValidator` section that validators MUST query `TXPARAM(0x08)` (`TXPARAM_SIG_HASH`) and pass that exact word to `HASCLAIM`.

#### 3. Atomic-Batch Detection Must Check Both Frame `i` AND Predecessor Frame `i - 1`
In EIP-8141, `FRAMEPARAM(i, ATOMIC_BATCH)` (`0x07`, derived from bit 2 of `frame.flags`) indicates that frame `i` is atomically linked with frame `i + 1`. As a result, the **last** frame of an atomic batch has `FRAMEPARAM(i, 0x07) == 0` even though it executes inside the atomic batch! Furthermore, a single `SENDER` frame at index `i` preceded by a `DEFAULT` frame at `i - 1` with `ATOMIC_BATCH != 0` is actually executing in `FRAME_MODE_SINGLE_ATOMIC (0x0200)`, not `FRAME_MODE_SINGLE (0x0201)`.
- In `ReferenceFrameAccount.verify` (`src/reference/ReferenceFrameAccount.sol#L274-L280`), we classify a `SENDER` frame `i` as atomic iff:
  ```solidity
  bool inAtomicBatch = FrameEnvLib.frameParam(frameEnv, i, FrameConstants.FRAMEPARAM_ATOMIC_BATCH) != 0
      || (i > 0 && FrameEnvLib.frameParam(frameEnv, i - 1, FrameConstants.FRAMEPARAM_ATOMIC_BATCH) != 0);
  ```
- **Suggestion for ERC-8286**: spell out the predecessor `i - 1` check when mapping `SENDER` frames to `0x0200` / `0x0300` vs. `0x0201` / `0x0301` in `verify()`, as checking only `FRAMEPARAM(i, 0x07)` misses single-trailing and final-batch `SENDER` frames.

#### 4. `APPROVE_PAYMENT (0x1)` + `senderApproved` Interaction After Clearing Bit 1
ERC-8286 directs contract-dispatched accounts to clear the execution bit (`approvalMode &= 0x1`) when a `SENDER` frame targets non-self or uses an unsupported execution mode. Consider a VERIFY frame with `allowedScope == 0x3` (`APPROVE_EXECUTION_AND_PAYMENT`):
- Clearing bit 1 leaves `approvalMode == 0x1` (`APPROVE_PAYMENT`).
- Under EIP-8141, executing `APPROVE(0x1)` **succeeds** if an earlier VERIFY frame already set `sender_approved = true`, **but reverts at the protocol opcode level (`SenderNotApproved`)** if `sender_approved == false` — and EIP-8141 currently exposes no `TXPARAM` to query whether `sender_approved` is already set.
- Because `verify()` cannot distinguish those two cases before calling `APPROVE(0x1)`, letting `APPROVE(0x1)` fail at the opcode level is safe (neither execution nor payment is approved), while a prior-approved paymaster/second-verify frame still succeeds with payment-only approval (both branches are explicitly tested in `test_S7_nonSelfSenderFrameClearsExecutionBit`).
- **Suggestion for ERC-8286**: clarify in the Security Considerations or `verify()` steps that when bit 1 is cleared from `0x3` down to `0x1`, calling `APPROVE(0x1)` relies on EIP-8141's `sender_approved` precondition to reject payment-only approval if no prior frame approved execution.

#### 5. External Stateful Type-11 Validators vs. EIP-8141's `tx.sender`-Only `SLOAD` Public Mempool Rule
Under EIP-8141's default public mempool rules (`ethereum/EIPs@2a8d5a46622e`, `eip-8141.md:1053,1090`), VERIFY-frame execution restricts `SLOAD` strictly to storage owned by **`tx.sender`** (to prevent cross-account invalidation vectors in the shared mempool). However, ERC-8286's Type-11 `IFrameValidator` architecture follows ERC-7579's external singleton module pattern, where `ReferenceFrameAccount.verify()` makes an external `STATICCALL` to `IFrameValidator(validator).validateFrame(...)` and the validator reads per-account key configuration from **the validator contract's own ERC-7201 storage** (not `tx.sender`'s storage):
- While completely **consensus-valid** under EIP-8141 and faithful to ERC-8286, any stateful external Type-11 validator will be **rejected by strict EIP-8141 public mempool nodes** under the current `tx.sender`-only `SLOAD` trace rule (limiting propagation to relaxed/private builders or L2 sequencers).
- **Suggestion for ERC-8286**: explicitly surface this interaction in ERC-8286's Security / Mempool Considerations — either coordinating an ERC-7562-style associated-storage exemption (`mapping(address => ...)` keyed by `tx.sender`) with EIP-8141 mempool rules, or documenting stateless/account-storage-backed validator alternatives (e.g., passing authenticated validator state or using an account-owned validator mixin) for public-mempool compatibility.

Happy to iterate on `ReferenceFrameAccount` or open a companion PR with test vectors as ERC-8286 moves forward!
