# pq-agile-modules Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build `pq-agile-modules`, an MIT-licensed Foundry Solidity module library delivering a hybrid (classical AND post-quantum) validator with a timelocked, emergency-key-capped crypto-agility control plane, dual-targeting ERC-7579 (ERC-4337 today) and ERC-8286 (EIP-8141 frame transactions, Hegotá 2027), together with an ERC-8286 reference account, Foundry frame emulator, invariant tests, gas benchmarks, and upstream contribution drafts.

**Architecture:** One stateful validator contract (`HybridAgileValidator`, ERC-7201 per-account storage) implements both ERC-7579 Type 1 (`IERC7579Validator`) and ERC-8286 Type 11 (`IFrameValidator`) plus an EIP-712 signed control plane (`freeze`, `unfreeze`, `proposeSwap`, `cancelSwap`, `executeSwap`, `confirmSwap`, `revertSwap`, `rotateEmergencyKey`, `setTimelockDelay`). Cryptographic verification stays pure and delegated via `STATICCALL` to non-reverting ERC-7913 adapters (wrapping ZKNox NIST ML-DSA-44 and Skale FIPS 205 SLH-DSA-SHA2-128s) on the 4337 path, and via an isolated `IFrameEnv` opcode abstraction (`HASCLAIM`/`TXPARAM`/`FRAMEPARAM`/`APPROVE`) on the 8141 path, paired with a minimal contract-dispatched `ReferenceFrameAccount` over OpenZeppelin `AccountERC7579Hooked`.

**Tech Stack:** Foundry (`forge`/`cast`/`anvil`), Solidity `0.8.30`, `evm_version = "osaka"`, `via_ir = true`, OpenZeppelin Contracts `v5.7.0`, ZKNox `ETHDILITHIUM` (`perf/dot-kernels`), Skale `slhdsa-solidity`, `eth-infinitism/account-abstraction` `v0.9.0` (test-only), Python 3.12 + Node 22 (`@noble/post-quantum`) for offline fixture generation only.

**Spec:** [pq_agile_modules_design.md](file:///home/antigravity/.gemini/jetski/brain/v1/default/jetski_remote_agents_3p_devbox/bd59bf3a-ece3-44bd-b40e-129a01de196b/pq_agile_modules_design.md) (copied verbatim to `docs/superpowers/specs/2026-12-15-pq-agile-modules-design.md` in Task 1).

---

## Global Constraints

- **License & Clean-Room Rule:** Repo is MIT. Library code (`src/`) may only import MIT dependencies: `OpenZeppelin/openzeppelin-contracts@v5.7.0` (`cab19933c33c2ad1d4c7a84864a3601dddfd16f3`), `ZKNoxHQ/ETHDILITHIUM@3c8a728c0fa795678397f1c81fbd8204ca49aae8`, `skalenetwork/slhdsa-solidity@30b9d8bdeb2cf28a6fb7f8885b83f14b07049dc6` (+ its MIT `pq-verifier-interface`). `eth-infinitism/account-abstraction` (GPL-3.0) is **test-only** and MUST NOT be imported by `src/`. Never copy code from `ethlabs-org/PQAI-Accounts` or `RivaLabs-Core/Post-Quantum-AA-Infra`.
- **Pinned Spec Commits:** EIP-8141 pinned at `ethereum/EIPs@2a8d5a46622e01fe04eb602965c33fdd1cc6d57f` (2026-12-11); ERC-8286 pinned at `ethereum/ERCs@30bfdf9cd3c6c31eb180dded09c2e162a2c248e2` (2026-09-13). Record both in `README.md` and `FrameConstants.sol`.
- **Toolchain & Determinism:** `solc = "0.8.30"`, `evm_version = "osaka"`, `via_ir = true`, `optimizer = true`, `optimizer_runs = 1000000`, `ffi = false`. CI tests MUST NOT spawn Python/Node or use FFI; all NIST PQ vectors live in `test/fixtures/*.json`.
- **Algorithm Versions:** NIST-standard ML-DSA-44 (FIPS 204) and pure SLH-DSA-SHA2-128s (FIPS 205, empty context). Never use ZKNox's Keccak `ETHDilithium` variant. Falcon-512 is optional and omitted from MVP unless time remains.
- **No UI / No Full Wallet / Unaudited:** Pure Solidity modules + tests + docs only. Never claim production readiness.
- **Security Invariants S1–S10:** All ten rules in Spec §4 are binding across every task; every rule keeps its exact identifier (`S1`–`S10`) in tests and docs.
- **Two Paths, Same Contract Code, Distinct Slot Configs:** 4337 tests use ECDSA/P-256 + ML-DSA-44/SLH-DSA-128s; 8141 tests use `SECP256K1_VERIFIER (0x81a1)` + `LEANSPHINCS_VERIFIER (0x81a3)`. One slot holds one algorithm's key. ERC-7562 compliance is not required in MVP.

## Review Focus

1. **Duplicate signers / frame keys gaming S2 or slot bounds:** Passing two slots with the same `signer` (or same non-zero `(frameVerifier, frameKey)`), or `< 2` / `> 4` slots, or `AlgoFamily.NONE`, or malformed half-populated frame config must revert in both `onInstall` and `proposeSwap`. *(Pinned in Task 4: `HybridPolicyLib.t.sol`)*
2. **Stolen emergency key replacing classical slot must not prematurely latch `classicalRetired` (S3 × S6 interaction):** If an emergency-key proposal replaces the sole `CLASSICAL_ECC` slot and executes after 48h while the owner is offline, `classicalRetired` MUST stay `false` while the slot is `UNCONFIRMED`, latch permanently to `true` only on `confirmSwap()`, and cleanly restore the original classical slot on `revertSwap()` (even if the attacker also froze the remaining original slot). *(Pinned in Task 6: `ControlPlane.t.sol`)*
3. **Dual-type ERC-7579 (Type 1) + ERC-8286 (Type 11) install/uninstall ref-counting & tombstone persistence:** Installing the same `HybridAgileValidator` instance as Type 1 (`onInstall(initData)`) and Type 11 (`onInstall("")`), then uninstalling Type 11 must leave Type 1 slots intact; uninstalling the final reference clears slots and increments `policyEpoch` while preserving `classicalRetired`, `policyEpoch`, and `controlNonce` permanently against uninstall/reinstall downgrade or replay. *(Pinned in Task 5: `HybridAgileValidator4337.t.sol`)*
4. **ERC-8286 `validateFrame` cross-contract `STATICCALL` spoofing & atomic-batch mode inspection (S7):** Any contract calling `validator.validateFrame()` when `msg.sender != TXPARAM(0x02)` or `msg.sender != FRAMEPARAM(cur, RESOLVED_TARGET)` or `MODE != VERIFY` must receive `APPROVE_NONE (0)`; `ReferenceFrameAccount.verify()` must detect atomic-batch membership from both `FRAMEPARAM(i, 0x07)` and `FRAMEPARAM(i-1, 0x07)` and clear bit 1 if any SENDER frame targets non-self or presents an unsupported mode. *(Pinned in Task 7: `ReferenceFrameAccount.t.sol`)*
5. **Non-reverting malformed inputs in `validateUserOp` / `isValidSignatureWithSender` (S9), timelock shortening queue, and `msg.sender == account` self-call boundary:** Garbage/truncated/wrong-length `userOp.signature` or `signature` bytes (where naive `abi.decode` would revert) MUST return `SIG_VALIDATION_FAILED (1)` / `0xffffffff`; shortening `timelockDelay` MUST wait the existing delay before taking effect; `msg.sender == account` self-call MUST revert on `unfreeze`, `cancelSwap`, `revertSwap`, or any action while any slot is non-`ACTIVE`. *(Pinned in Tasks 3, 5, 6: `ERC7913Adapters.t.sol`, `HybridAgileValidator4337.t.sol`, `ControlPlane.t.sol`)*

---

## File Map

| File | Responsibility |
|---|---|
| `foundry.toml`, `LICENSE`, `LICENSES.md`, `README.md` | Build config, pinned commits/licenses, project docs |
| `src/frame/FrameConstants.sol` | EIP-8141 & ERC-8286 constants and spec pin comment |
| `src/interfaces/IERC8286FrameAccount.sol` | Exact ERC-8286 `IFrameValidator` & `IERC8286FrameAccount` interfaces |
| `src/interfaces/IFrameEnv.sol`, `src/frame/FrameEnvLib.sol`, `src/frame/FrameEnvReal.yul` | Isolated EIP-8141 opcode abstraction + real `verbatim` Yul helper |
| `src/verifiers/ERC7913MlDsa44Adapter.sol` | Commitment-based (`keccak256(expandedPk)`) non-reverting ERC-7913 adapter for ZKNox `ZKNOX_dilithium` |
| `src/verifiers/ERC7913SlhDsa128sAdapter.sol` | Non-reverting ERC-7913 adapter for Skale `SLHDSAVerifier` (SHA2-128s) |
| `src/interfaces/IHybridAgileValidator.sol` | Shared enums, structs, errors, events, external API |
| `src/modules/HybridPolicyLib.sol` | Pure S2 diversity, S6 retirement, duplicate & bounds checks |
| `src/modules/HybridAgileValidator.sol` | ERC-7579 Type 1 + ERC-8286 Type 11 validator + EIP-712 control plane |
| `src/reference/ReferenceFrameAccount.sol` | Minimal contract-dispatched ERC-8286 reference account over OZ `AccountERC7579Hooked` |
| `scripts/gen_fixtures.py` + `test/fixtures/*.json` | Offline NIST ML-DSA-44 & SLH-DSA-128s test vectors (deterministic addresses) |
| `test/mocks/*`, `test/helpers/PQFixtureHelper.sol` | `MockFrameEnv`, `MockERC7913Verifier`, `MockERC7579Wallet`, `MockTarget`, no-FFI fixture loader |
| `test/unit/*`, `test/integration/*`, `test/invariant/*`, `test/bench/*` | Unit, E2E Scenarios 1–5 (4337 + 8141), multi-wallet compat, stateful invariant fuzzing, gas benchmarks |
| `docs/threat-model.md`, `docs/gas-benchmarks.md`, `docs/upstream/*.md` | Threat model, measured gas tables, 4 upstream contribution drafts |

---

### Task 1: Repository Setup, Foundry Toolchain, Pinned Dependencies & Docs Skeleton

**Files:**
- Create: `/home/antigravity/pq-agile-modules/foundry.toml`
- Create: `/home/antigravity/pq-agile-modules/LICENSE`
- Create: `/home/antigravity/pq-agile-modules/LICENSES.md`
- Create: `/home/antigravity/pq-agile-modules/docs/superpowers/specs/2026-12-15-pq-agile-modules-design.md`
- Create: `/home/antigravity/pq-agile-modules/docs/superpowers/plans/2026-12-15-pq-agile-modules.md`
- Create: `/home/antigravity/pq-agile-modules/.gitignore`

**Interfaces:**
- Consumes: Approved design doc and this plan.
- Produces: Compilable Foundry workspace at `/home/antigravity/pq-agile-modules` with exact pinned submodules under `lib/` and remappings:
  - `@openzeppelin/contracts/=lib/openzeppelin-contracts/contracts/`
  - `ethdilithium/=lib/ethdilithium/src/`
  - `InterfaceVerifier/=lib/ethdilithium/lib/ETHFALCON/src/` (or exact remapping from `lib/ethdilithium/remappings.txt`)
  - `slhdsa-solidity/=lib/slhdsa-solidity/src/`
  - `pq-verifier-interface/=lib/slhdsa-solidity/lib/pq-verifier-interface/src/`
  - `account-abstraction/=lib/account-abstraction/contracts/` (test-only)
  - `forge-std/=lib/forge-std/src/`

- [ ] **Step 1: Install Foundry (`forge`, `cast`, `anvil`) if not on PATH**

Run: `which forge || (curl -L https://foundry.paradigm.xyz | bash && ~/.foundry/bin/foundryup)`
Verify `forge --version` outputs Foundry v1.x (supporting `solc 0.8.30` and `osaka`).

- [ ] **Step 2: Initialize repo and copy spec + plan**

Initialize git repo at `/home/antigravity/pq-agile-modules`, set `MIT` `LICENSE`, create `.gitignore` (`out/`, `cache/`, `broadcast/`, `scripts/node_modules/`), and copy the approved design doc and this plan into `docs/superpowers/specs/` and `docs/superpowers/plans/`.

- [ ] **Step 3: Clone and pin exact dependency commits**

Clone each dependency into `lib/` at its exact pinned commit (with submodules needed for `ethdilithium` and `slhdsa-solidity`), verify `LICENSE` file in every dependency:
- `forge-std` (MIT/Apache-2.0)
- `OpenZeppelin/openzeppelin-contracts` at `cab19933c33c2ad1d4c7a84864a3601dddfd16f3` (`v5.7.0`, MIT)
- `ZKNoxHQ/ETHDILITHIUM` at `3c8a728c0fa795678397f1c81fbd8204ca49aae8` (`perf/dot-kernels`, MIT)
- `skalenetwork/slhdsa-solidity` at `30b9d8bdeb2cf28a6fb7f8885b83f14b07049dc6` (MIT)
- `eth-infinitism/account-abstraction` at `v0.9.0` tag (GPL-3.0, test-only)

- [ ] **Step 4: Write `foundry.toml` and `LICENSES.md`**

Configure `foundry.toml` with `solc = "0.8.30"`, `evm_version = "osaka"`, `via_ir = true`, `optimizer = true`, `optimizer_runs = 1000000`, `ffi = false`, `gas_limit = 9223372036854775807`, `memory_limit = 4294967296`, `fs_permissions = [{ access = "read", path = "./test/fixtures" }, { access = "read", path = "./lib/ethdilithium/test/f1600_170.hex" }]`, and exact remappings. Document every dependency's repo URL, commit SHA, license, scope (`src` vs `test-only`), and explicit non-use of `PQAI-Accounts`/`Post-Quantum-AA-Infra` in `LICENSES.md`.

- [ ] **Step 5: Verify clean baseline build**

Run: `forge build`
Expected: PASS (exit code 0, zero errors).

- [ ] **Step 6: Commit**

```bash
git add .
git commit -m "chore: initialize pq-agile-modules repo with pinned MIT dependencies and docs"
```

---

### Task 2: EIP-8141 / ERC-8286 Constants, Interfaces, `FrameEnv` & `MockFrameEnv`

**Files:**
- Create: `src/frame/FrameConstants.sol`
- Create: `src/interfaces/IERC8286FrameAccount.sol`
- Create: `src/interfaces/IFrameEnv.sol`
- Create: `src/frame/FrameEnvLib.sol`
- Create: `src/frame/FrameEnvReal.yul`
- Create: `test/mocks/MockFrameEnv.sol`
- Test: `test/unit/MockFrameEnv.t.sol`

**Interfaces:**
- Consumes: `@openzeppelin/contracts/interfaces/draft-IERC7579.sol`.
- Produces:
  - `FrameConstants`: `ENTRY_POINT = address(0xaa)`, `SECP256K1_VERIFIER = address(0x81a1)`, `LEANSPHINCS_VERIFIER = address(0x81a3)`, `FRAME_MODE_DEFAULT = 0`, `FRAME_MODE_VERIFY = 1`, `FRAME_MODE_SENDER = 2`, `FRAME_MODE_PROOF = 3`, `APPROVE_NONE = 0x0`, `APPROVE_PAYMENT = 0x1`, `APPROVE_EXECUTION = 0x2`, `APPROVE_EXECUTION_AND_PAYMENT = 0x3`, `APPROVE_SCOPE_MASK = 0x3`, `ATOMIC_BATCH_FLAG = 0x4`, `MODULE_TYPE_FRAME_VALIDATOR = 11`, `EXECUTION_ROUTE_PROTOCOL = 0x00`, `EXECUTION_ROUTE_CONTRACT = 0x01`, `FRAME_MODE_SINGLE`..`FRAME_MODE_BATCH_ATOMIC` (`bytes32`), `TXPARAM_*` (`0x00`..`0x0A`), `FRAMEPARAM_*` (`0x00`..`0x0B`).
  - `IFrameValidator`: `function validateFrame(bytes calldata data) external view returns (uint8 approvalMode);`
  - `IERC8286FrameAccount is IERC7579AccountConfig, IERC7579ModuleConfig`: `verify(bytes calldata data) external returns (uint8 approvalMode)`, `supportsApprovalMode(uint8 approvalMode) external view returns (bool)`, `executionRoute() external view returns (uint8)`.
  - `IFrameEnv`:
    - `function txParam(uint256 param) external view returns (uint256);`
    - `function frameParam(uint256 frameIndex, uint256 param) external view returns (uint256);`
    - `function hasClaim(address verifier, bytes32 key, bytes32 msgHash) external view returns (bool);`
    - `function approve(uint8 scope) external;`
  - `FrameEnvLib`: staticcall wrappers for `txParam`, `frameParam`, `hasClaim`, plus `approve(address env, bool useDelegate, uint8 scope)` — when `useDelegate == false` (Foundry `MockFrameEnv`), invokes `IFrameEnv(env).approve(scope)` via normal `CALL` so `MockFrameEnv` keeps its own storage and checks `msg.sender == resolvedTarget`; when `useDelegate == true` (real Hegotá `FrameEnvReal.yul`), invokes `env` via `DELEGATECALL` so `ADDRESS == resolved_target` holds for opcode `0xaa`.
  - `MockFrameEnv`: test setup API `setTxContext(address sender, bytes32 sigHash, uint256 currentFrameIndex)`, `setFrames(FrameDesc[] calldata frames)`, `addClaim(address verifier, bytes32 key, bytes32 msgHash)`, `clearClaims()`, plus inspection `senderApproved()`, `payer()`, `lastApprovedScope()`.

- [ ] **Step 1: Write failing emulator tests in `test/unit/MockFrameEnv.t.sol`**

Tests to write:
- `test_txParamAndFrameParam_returnConfiguredValues()` — verifies `TXPARAM_SENDER (0x02)`, `TXPARAM_SIG_HASH (0x08)`, `TXPARAM_FRAME_COUNT (0x09)`, `TXPARAM_CURRENT_FRAME_INDEX (0x0A)`, and `FRAMEPARAM_RESOLVED_TARGET (0x00)`, `MODE (0x02)`, `FLAGS (0x03)`, `ALLOWED_SCOPE (0x06)`, `ATOMIC_BATCH (0x07)` (including `target == address(0)` resolving to `txSender`).
- `test_hasClaim_requiresExactMsgMatch()` — asserts `addClaim(SECP256K1_VERIFIER, key, sigHash)` makes `hasClaim(..., sigHash) == true` AND `hasClaim(..., bytes32(0)) == false` (per EIP-8141 `HASCLAIM` spec!).
- `test_approve_enforcesScopeTargetAndSingleExecution()` — asserts `approve(0)` reverts; `approve` outside `allowedScope` reverts; `approve` when `msg.sender != resolvedTarget` reverts; `approve(APPROVE_EXECUTION)` when `resolvedTarget != txSender` reverts; calling `approve(APPROVE_EXECUTION)` twice reverts; valid `approve(APPROVE_EXECUTION_AND_PAYMENT)` sets `senderApproved == true` and `payer == resolvedTarget`.

- [ ] **Step 2: Run test to verify it fails**

Run: `forge test --match-path test/unit/MockFrameEnv.t.sol`
Expected: FAIL (missing source files).

- [ ] **Step 3: Implement `FrameConstants.sol`, `IERC8286FrameAccount.sol`, `IFrameEnv.sol`, `FrameEnvLib.sol`, `FrameEnvReal.yul`, and `MockFrameEnv.sol`**

- Pin `EIP-8141@2a8d5a46622e` and `ERC-8286@30bfdf9cd3c6` in `FrameConstants.sol`.
- In `FrameConstants.sol`, encode ERC-8286 frame execution modes per ERC-7579 layout (`bytes32(bytes2(0x0201))` for `FRAME_MODE_SINGLE`, `0x0200` for `FRAME_MODE_SINGLE_ATOMIC`, `0x0301` for `FRAME_MODE_BATCH`, `0x0300` for `FRAME_MODE_BATCH_ATOMIC`, left-aligned in `bytes32`).
- In `FrameEnvReal.yul`, implement minimal dispatch using Yul `verbatim_1i_1o` / `verbatim_2i_1o` / `verbatim_3i_1o` / `verbatim_3i_0o` for `0xb0` (`TXPARAM`), `0xb3` (`FRAMEPARAM`), `0xb4` (`HASCLAIM`), and `0xaa` (`APPROVE`, storing `scope` return word in memory `[0, 32)` before invoking `0xaa`).
- In `MockFrameEnv.sol`, enforce all EIP-8141 `APPROVE` preconditions using `msg.sender` as the calling account (so tests mirror `ADDRESS == resolved_target`).

- [ ] **Step 4: Run test to verify it passes**

Run: `forge test --match-path test/unit/MockFrameEnv.t.sol -vv`
Expected: PASS (all tests green).

- [ ] **Step 5: Commit**

```bash
git add src/frame src/interfaces/IERC8286FrameAccount.sol src/interfaces/IFrameEnv.sol test/mocks/MockFrameEnv.sol test/unit/MockFrameEnv.t.sol
git commit -m "feat(frame): add EIP-8141/ERC-8286 interfaces, FrameEnv abstraction, and MockFrameEnv"
```

---

### Task 3: Offline NIST PQ Fixtures & Non-Reverting ERC-7913 Verifier Adapters

**Files:**
- Create: `scripts/gen_fixtures.py`
- Create: `scripts/package.json` (dev-only `@noble/post-quantum` pin for regenerating SLH-DSA fixtures offline; never used in CI)
- Create: `test/fixtures/mldsa44_vectors.json`
- Create: `test/fixtures/slhdsa128s_vectors.json`
- Create: `test/helpers/PQFixtureHelper.sol`
- Create: `src/verifiers/ERC7913MlDsa44Adapter.sol`
- Create: `src/verifiers/ERC7913SlhDsa128sAdapter.sol`
- Test: `test/unit/ERC7913Adapters.t.sol`

**Interfaces:**
- Consumes:
  - `@openzeppelin/contracts/interfaces/IERC7913.sol` (`IERC7913SignatureVerifier`, selector `0x024ad318`)
  - `@openzeppelin/contracts/utils/cryptography/SignatureChecker.sol`
  - `ethdilithium/ZKNOX_dilithium.sol` (`ZKNOX_dilithium(address helper)`, `verify(bytes,bytes32,bytes) returns (bytes4)`)
  - `slhdsa-solidity/SLHDSAVerifier.sol` & `pq-verifier-interface/IPQVerifier.sol`, `PQAlgorithms.sol` (`SLH_DSA_SHA2_128S = 0x0201`)
- Produces:
  - `ERC7913MlDsa44Adapter`:
    - `constructor(address dilithiumVerifier_)` (reverts if `dilithiumVerifier_ == address(0)` or `code.length == 0`)
    - `uint256 public constant EXPANDED_PK_LEN = 21216;`
    - `uint256 public constant RAW_SIG_LEN = 2420;`
    - `function verify(bytes calldata key, bytes32 hash, bytes calldata signature) external view returns (bytes4)` — expects `key.length == 32` (`keccak256(expandedPk)`) and `signature.length == 23636` (`expandedPk || rawSig`); checks hash match, `staticcall`s `ZKNOX_dilithium.verify(expandedPk, hash, rawSig)`, returns `0x024ad318` on exact magic return, else `0xffffffff` (never reverts, S9).
  - `ERC7913SlhDsa128sAdapter`:
    - `constructor(address slhVerifier_)` (reverts if zero or no code)
    - `uint256 public constant PK_LEN = 32;`
    - `uint256 public constant SIG_LEN = 7856;`
    - `function verify(bytes calldata key, bytes32 hash, bytes calldata signature) external view returns (bytes4)` — checks lengths, `staticcall`s `IPQVerifier(slhVerifier).verify(0x0201, key, abi.encodePacked(hash), signature)`, returns `0x024ad318` iff call succeeds and returns `true`, else `0xffffffff` (never reverts, S9).
  - `PQFixtureHelper`: `deployF1600Helper() returns (address)`, `loadMlDsaVector(string memory name)`, `loadSlhDsaVector(string memory name)`.

- [ ] **Step 1: Build offline fixture generator (`scripts/gen_fixtures.py`) and generate unit vectors**

Generate deterministic NIST FIPS 204 ML-DSA-44 vectors (using `lib/ethdilithium/pythonref/` flat expanded-key packer + NIST SHAKE256 signer; include 2 distinct keypairs so swap scenarios have key A and key B) and NIST FIPS 205 SLH-DSA-SHA2-128s vectors (using Node `@noble/post-quantum` pure mode, empty context; include 3 distinct keypairs: `emergency1`, `emergency2`, `slotHashPQ`). Store unit test digests (`keccak256("pq-agile-unit-digest-1")`, `keccak256("pq-agile-unit-digest-2")`) plus placeholder hook to append deterministic Scenario 1–5 digests in Task 8. Commit only JSON outputs (`test/fixtures/*.json`), not `node_modules/`.

- [ ] **Step 2: Write failing adapter tests in `test/unit/ERC7913Adapters.t.sol`**

Tests to write:
- `test_mlDsa44Adapter_validSignaturePassesThroughSignatureChecker()` — deploys `F1600Helper` via `PQFixtureHelper` (asserting exact ZKNox `F1600_CODEHASH`), `ZKNOX_dilithium`, `ERC7913MlDsa44Adapter`; builds ERC-7913 signer `abi.encodePacked(address(adapter), pkHash)` and sig `abi.encodePacked(expandedPk, rawSig)`; asserts `SignatureChecker.isValidSignatureNow(signer, digest, sig) == true`.
- `test_mlDsa44Adapter_rejectsWrongDigestFlippedBitWrongPkHash()` — asserts `0xffffffff` for wrong digest, 1-bit flipped sig, and mismatched `pkHash`.
- `test_mlDsa44Adapter_neverRevertsOnMalformedInput(bytes key, bytes32 digest, bytes sig)` — fuzz test (S9, **Review Focus #5**) including corrupted `expandedPk` that would trigger `ZKNOX_dilithium.BadPubKeyBlob` revert when called directly; asserts adapter returns `0xffffffff` without reverting.
- `test_slhDsa128sAdapter_validSignaturePassesThroughSignatureChecker()` — deploys Skale `SLHDSAVerifier`, `ERC7913SlhDsa128sAdapter`; asserts `SignatureChecker.isValidSignatureNow(abi.encodePacked(address(adapter), pk), digest, rawSig) == true`.
- `test_slhDsa128sAdapter_rejectsWrongDigestAndFlippedBit()` — asserts `0xffffffff`.
- `test_slhDsa128sAdapter_neverRevertsOnMalformedInput(bytes key, bytes32 digest, bytes sig)` — fuzz test (S9) asserting `0xffffffff` and zero reverts.

- [ ] **Step 3: Run test to verify it fails**

Run: `forge test --match-path test/unit/ERC7913Adapters.t.sol`
Expected: FAIL (missing adapters).

- [ ] **Step 4: Implement `PQFixtureHelper.sol`, `ERC7913MlDsa44Adapter.sol`, and `ERC7913SlhDsa128sAdapter.sol`**

In both adapters, use low-level `staticcall` (not bare external call) so even an inner revert or out-of-bounds panic in the underlying verifier converts to `bytes4(0xffffffff)` (S9, S10).

- [ ] **Step 5: Run test to verify it passes**

Run: `forge test --match-path test/unit/ERC7913Adapters.t.sol -vv`
Expected: PASS (real NIST ML-DSA-44 and SLH-DSA-128s signatures verified on-chain with zero FFI!).

- [ ] **Step 6: Commit**

```bash
git add scripts/gen_fixtures.py scripts/package.json test/fixtures test/helpers/PQFixtureHelper.sol src/verifiers test/unit/ERC7913Adapters.t.sol
git commit -m "feat(verifiers): add non-reverting ERC-7913 adapters for NIST ML-DSA-44 and SLH-DSA-128s"
```

---

### Task 4: Policy Data Model (`IHybridAgileValidator`) & `HybridPolicyLib` (S2, S6, Duplicates)

**Files:**
- Create: `src/interfaces/IHybridAgileValidator.sol`
- Create: `src/modules/HybridPolicyLib.sol`
- Test: `test/unit/HybridPolicyLib.t.sol`

**Interfaces:**
- Consumes: none (pure Solidity types + errors/events).
- Produces:
  - `IHybridAgileValidator` types:
    - `enum AlgoFamily { NONE, CLASSICAL_ECC, LATTICE_MLDSA, LATTICE_FALCON, HASH_LEANSPHINCS, HASH_SLHDSA }`
    - `enum AssumptionClass { NONE, ECC, LATTICE, HASH }`
    - `enum SlotStatus { EMPTY, ACTIVE, FROZEN, UNCONFIRMED }`
    - `enum AuthKind { EMERGENCY, ALL_ORIGINAL }`
    - `struct SlotConfig { bytes signer; address frameVerifier; bytes32 frameKey; AlgoFamily family; }`
    - `struct SlotState { SlotConfig config; SlotStatus status; }`
    - `struct InitConfig { SlotConfig[] slots; bytes emergencySigner; AlgoFamily emergencyFamily; uint64 timelockDelay; }`
    - `struct SwapProposal { uint8 slotIndex; SlotConfig newSlot; uint64 executableAfter; bool byEmergency; bool active; }`
    - `struct UnconfirmedSwap { uint8 slotIndex; SlotConfig previousSlot; bool active; }`
    - `struct PendingDelayChange { uint64 newDelay; uint64 executableAfter; bool active; }`
  - `HybridPolicyLib`:
    - `uint256 internal constant MIN_SLOTS = 2;`
    - `uint256 internal constant MAX_SLOTS = 4;`
    - `uint64 internal constant DEFAULT_TIMELOCK_DELAY = 48 hours;`
    - `uint64 internal constant MIN_TIMELOCK_DELAY = 1 hours;`
    - `function assumptionClass(AlgoFamily family) internal pure returns (AssumptionClass)`
    - `function isPostQuantum(AssumptionClass cls) internal pure returns (bool)`
    - `function validateSlotConfig(SlotConfig memory slot) internal pure`
    - `function validateEmergencyConfig(bytes memory emergencySigner, AlgoFamily family) internal pure`
    - `function validateSlotSet(SlotConfig[] memory slots, bool classicalRetired) internal pure`
    - `function hasClassicalSlot(SlotConfig[] memory slots) internal pure returns (bool)`

- [ ] **Step 1: Write failing policy tests in `test/unit/HybridPolicyLib.t.sol`**

Tests to write:
- `test_assumptionClassMapping()` — ECC→ECC, MLDSA/FALCON→LATTICE, LEANSPHINCS/SLHDSA→HASH, NONE→NONE.
- `test_validateSlotSet_acceptsValidHybridPairs()` — ECC+MLDSA, ECC+SLHDSA, MLDSA+SLHDSA (with `classicalRetired=true`), 4-slot ECC+MLDSA+SLHDSA+FALCON.
- `test_validateSlotSet_rejectsSameAssumptionClass()` — 2×ECC reverts (S2); MLDSA+FALCON reverts because both are `LATTICE` (S2); SLHDSA+LEANSPHINCS reverts because both are `HASH` (S2).
- `test_validateSlotSet_rejectsClassicalWhenRetired()` — ECC+MLDSA with `classicalRetired=true` reverts (S6).
- `test_validateSlotSet_rejectsInvalidBoundsAndMalformedSlot()` — 0, 1, 5 slots revert; `AlgoFamily.NONE` reverts; `signer.length < 20` reverts; half-populated frame config (`frameVerifier != 0 && frameKey == 0` or vice versa) reverts (**Review Focus #1**).
- `test_validateSlotSet_rejectsDuplicateSignerOrFrameKey()` — two slots with identical `signer` revert; two slots with identical non-zero `(frameVerifier, frameKey)` revert (**Review Focus #1**); two slots both with empty `(address(0), bytes32(0))` are allowed (e.g. 4337-only ML-DSA + SLH-DSA).
- `test_validateEmergencyConfig_requiresHashSlhDsaAndValidSigner()` — rejects ECC/LATTICE families and `length < 20`; accepts `HASH_SLHDSA` with 52-byte ERC-7913 signer.

- [ ] **Step 2: Run test to verify it fails**

Run: `forge test --match-path test/unit/HybridPolicyLib.t.sol`
Expected: FAIL.

- [ ] **Step 3: Implement `IHybridAgileValidator.sol` and `HybridPolicyLib.sol`**

Map `AlgoFamily` to `AssumptionClass` via a pure switch; enforce `validateSlotSet` with O(n²) uniqueness check over `n <= 4` (max 6 comparisons, cheap and simple) and a 3-bit `classMask` checking at least 2 bits set and at least one PQ bit (`LATTICE` or `HASH`) set.

- [ ] **Step 4: Run test to verify it passes**

Run: `forge test --match-path test/unit/HybridPolicyLib.t.sol -vv`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add src/interfaces/IHybridAgileValidator.sol src/modules/HybridPolicyLib.sol test/unit/HybridPolicyLib.t.sol
git commit -m "feat(policy): add IHybridAgileValidator types and HybridPolicyLib enforcing S2/S6"
```

---

### Task 5: `HybridAgileValidator` — ERC-7579 Lifecycle, ERC-7201 Storage, `validateUserOp` & ERC-1271 (S1, S8, S9, S10)

**Files:**
- Create: `src/modules/HybridAgileValidator.sol`
- Create: `test/mocks/MockERC7913Verifier.sol`
- Test: `test/unit/HybridAgileValidator4337.t.sol`

**Interfaces:**
- Consumes: `IHybridAgileValidator`, `HybridPolicyLib`, `IFrameValidator`, `FrameConstants`, `FrameEnvLib`, OZ `IERC7579Validator`, `EIP712`, `SignatureChecker`, `ERC4337Utils`.
- Produces:
  - `HybridAgileValidator(address frameEnv_)` (`EIP712("HybridAgileValidator", "1")`, ERC-7201 storage slot `keccak256(abi.encode(uint256(keccak256("pq.agile.storage.HybridAgileValidator")) - 1)) & ~bytes32(uint256(0xff))`).
  - `isModuleType(uint256 moduleTypeId) external pure returns (bool)` (`true` for `1` and `11`).
  - `onInstall(bytes calldata data)` / `onUninstall(bytes calldata data)` with `installCount` ref-counting and permanent per-account tombstones (`classicalRetired`, `policyEpoch`, `controlNonce`).
  - `validateUserOp(PackedUserOperation calldata userOp, bytes32 userOpHash) external view returns (uint256)` — signs `userOpDigest(account, policyEpoch, userOpHash)` (EIP-712 typehash `UserOpAuth(address account,uint64 policyEpoch,bytes32 userOpHash)`), returns `0` or `1`, never reverts.
  - `isValidSignatureWithSender(address sender, bytes32 hash, bytes calldata signature) external view returns (bytes4)` — signs `erc1271Digest(account, policyEpoch, sender, hash)` (EIP-712 typehash `ERC1271Auth(address account,uint64 policyEpoch,address sender,bytes32 hash)`), returns `0x1626ba7e` or `0xffffffff`, never reverts.
  - Digest helper views: `userOpDigest(address account, bytes32 userOpHash) external view returns (bytes32)`, `erc1271Digest(address account, address sender, bytes32 hash) external view returns (bytes32)`, `domainSeparator() external view returns (bytes32)`.
  - View getters: `getPolicy(address account)`, `getSlot(address account, uint8 index)`, `isInitialized(address account)`.
  - Note: stub `validateFrame(bytes calldata)` returning `0` until Task 7.

- [ ] **Step 1: Write `test/mocks/MockERC7913Verifier.sol` and failing tests in `test/unit/HybridAgileValidator4337.t.sol`**

`MockERC7913Verifier` verifies ECDSA signatures where `key` is `abi.encodePacked(address)` (20 B) or arbitrary 32-byte tag bound to an ECDSA address, plus a configurable `shouldRevert` flag to test S9!
Tests to write:
- `test_isModuleType_supportsType1AndType11Only()` — asserts `1` and `11` true, `2`/`3`/`4`/`0` false.
- `test_installAndDualTypeRefCountLifecycle()` — calls `onInstall(initData)` (`installCount == 1`), then `onInstall("")` (`installCount == 2`), then `onUninstall("")` (`installCount == 1`, slots still active & `validateUserOp` still succeeds!), then `onUninstall("")` (`installCount == 0`, slots cleared, `policyEpoch` incremented by 1, `validateUserOp` returns `1`) (**Review Focus #3**).
- `test_onInstall_revertsOnDoubleInitWithDataOrEmptyFirstInit()`.
- `test_validateUserOp_requiresAllSlotsActiveAndValid()` — 2 valid sigs returns `0`; missing/wrong classical OR wrong PQ returns `1` (S1); swapped sig order returns `1`.
- `test_validateUserOp_bindsChainIdAccountAndPolicyEpoch()` — changing `vm.chainId`, calling from another account, or using stale `policyEpoch` returns `1` (S8).
- `test_validateUserOp_neverRevertsOnMalformedSignatureOrRevertingVerifier(bytes garbage)` — fuzz test passing arbitrary bytes (non-ABI-decodable) and a `MockERC7913Verifier` set to revert; asserts return value is `1` and zero reverts (**Review Focus #5**, S9).
- `test_isValidSignatureWithSender_validInvalidAndNeverReverts(bytes garbage)` — valid returns `0x1626ba7e`, wrong sender/epoch/sig/garbage returns `0xffffffff` with zero reverts (S8, S9).

- [ ] **Step 2: Run test to verify it fails**

Run: `forge test --match-path test/unit/HybridAgileValidator4337.t.sol`
Expected: FAIL.

- [ ] **Step 3: Implement `HybridAgileValidator.sol` (storage, lifecycle, 4337/1271 validation)**

To guarantee zero reverts on arbitrary `bytes calldata` decoding (S9), decode `bytes[] memory sigs` inside an external `this._decodeSignatures(signature)` helper called via `try this._decodeSignatures(...)` (staticcall to self, cheap and completely safe against malformed ABI offsets/lengths!). Verify every slot via `SignatureChecker.isValidSignatureNow` (STATICCALL only, S10). Default `timelockDelay == 0` in `InitConfig` to `48 hours`; revert if `0 < timelockDelay < 1 hours`.

- [ ] **Step 4: Run test to verify it passes**

Run: `forge test --match-path test/unit/HybridAgileValidator4337.t.sol -vv`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add src/modules/HybridAgileValidator.sol test/mocks/MockERC7913Verifier.sol test/unit/HybridAgileValidator4337.t.sol
git commit -m "feat(validator): implement HybridAgileValidator ERC-7579 lifecycle and 4337/1271 validation"
```

---

### Task 6: `HybridAgileValidator` — Crypto-Agility Control Plane State Machine (S3, S4, S5, S6)

**Files:**
- Modify: `src/modules/HybridAgileValidator.sol`
- Test: `test/unit/ControlPlane.t.sol`

**Interfaces:**
- Consumes: `HybridAgileValidator` ERC-7201 storage, `HybridPolicyLib`, `SignatureChecker`, `EIP712`.
- Produces (exact control-plane signatures on `HybridAgileValidator`, declared in `IHybridAgileValidator`):
  - `function controlDigest(address account, bytes32 actionHash) external view returns (bytes32)` — EIP-712 `ControlAction(address account,uint64 policyEpoch,uint64 controlNonce,bytes32 actionHash)` using current `policyEpoch` & `controlNonce`.
  - `function freeze(address account, uint8 slotIndex, AuthKind auth, bytes calldata signatures) external`
  - `function unfreeze(address account, uint8 slotIndex, bytes calldata signatures) external`
  - `function proposeSwap(address account, uint8 slotIndex, SlotConfig calldata newSlot, AuthKind auth, bytes calldata signatures) external`
  - `function cancelSwap(address account, bytes calldata signatures) external`
  - `function executeSwap(address account) external`
  - `function confirmSwap(address account, bytes calldata signatures) external`
  - `function revertSwap(address account, bytes calldata signatures) external`
  - `function rotateEmergencyKey(address account, bytes calldata newEmergencySigner, AlgoFamily family, bytes calldata signatures) external`
  - `function setTimelockDelay(address account, uint64 newDelay, bytes calldata signatures) external`
  - `function executeTimelockDelay(address account) external`

- [ ] **Step 1: Write failing control-plane tests in `test/unit/ControlPlane.t.sol`**

Tests to write:
- `test_freezeAndUnfreeze_authRulesAndBlocksDailyTx()` — emergency key freezes slot immediately; `validateUserOp` & `isValidSignatureWithSender` immediately fail (S1); emergency key cannot unfreeze (S3); single-family sig cannot unfreeze (S5); all original slots (including the frozen slot!) unfreeze successfully and restore daily tx.
- `test_ownerSwapFlow_timelockEpochAndOld1271Invalidated()` — owner proposes swap → `executeSwap` reverts before `48 hours` → succeeds after `48 hours` → slot immediately `ACTIVE` (not `UNCONFIRMED`), `policyEpoch` increments (S4), old ERC-1271 signature fails (S8), new hybrid signature passes.
- `test_emergencySwapFlow_requiresConfirmAndBlocksSecondEmergencySwap()` — emergency key proposes swap → `executeSwap` after 48h sets slot `UNCONFIRMED` → `validateUserOp` returns `1` (S1) → emergency key attempting a 2nd `proposeSwap` (on either slot) reverts (S3) → `confirmSwap` with current all slots sets slot `ACTIVE` and re-enables daily tx & future emergency swaps.
- `test_stolenEmergencyKey_missedTimelock_classicalNotPrematurelyRetired_ownerReverts()` — (**Review Focus #2**) account has `[ECDSA, ML-DSA]`; attacker with emergency key freezes Slot 1 AND proposes swapping Slot 0 (ECDSA) → attacker's SLH-DSA; 48h pass; `executeSwap()` runs; asserts `classicalRetired` is STILL `false`, attacker cannot execute daily tx, attacker cannot propose a 2nd swap; owner calls `revertSwap` with `(remaining original frozen Slot 1 + replaced original ECDSA Slot 0)` → Slot 0 restored to original ECDSA, `policyEpoch` incremented, `unconfirmed` cleared; owner unfreezes Slot 1 and rotates emergency key.
- `test_cancelSwap_rejectsEmergencyAndSingleFamily()` — emergency key cannot cancel (S3); attacker with only compromised PQ key cannot cancel (S5); all original slots (even when frozen) cancel cleanly.
- `test_classicalRetirement_latchesOnOwnerSwapOrConfirmSwap_survivesUninstallReinstall()` — owner swaps ECDSA→SLHDSA (or emergency swap + `confirmSwap`) sets `classicalRetired = true`; subsequent `proposeSwap` back to ECC reverts (S6); `onUninstall` + `onInstall` with ECC reverts (S6); `onInstall` with ML-DSA+SLH-DSA succeeds and keeps `classicalRetired == true` and monotonic `policyEpoch`.
- `test_timelockDelay_lengthenImmediate_shortenDelayed_belowMinReverts()` — (**Review Focus #5**) `< 1 hours` reverts; `48h -> 72h` applies immediately; `72h -> 24h` creates `pendingDelay` requiring `72h` wait before `executeTimelockDelay()` applies `24h`.
- `test_accountSelfCall_allowedOnlyWhenAllSlotsActive()` — (**Review Focus #5**) `vm.prank(account)` with empty signatures (`AuthKind.ALL_ORIGINAL` where applicable) succeeds for `freeze`, `proposeSwap`, `rotateEmergencyKey`, `setTimelockDelay` when all slots `ACTIVE`, and reverts for `AuthKind.EMERGENCY` with empty signatures, `unfreeze`, `cancelSwap`, `revertSwap`, or any action once a slot is `FROZEN` or `UNCONFIRMED`.
- `test_controlNoncePreventsReplay()` — replaying any control-plane signature reverts.

- [ ] **Step 2: Run test to verify it fails**

Run: `forge test --match-path test/unit/ControlPlane.t.sol`
Expected: FAIL.

- [ ] **Step 3: Implement the control-plane functions in `src/modules/HybridAgileValidator.sol`**

Pin exact `actionHash` encodings for each of the 9 actions (e.g., `keccak256(abi.encode("FREEZE", slotIndex))`, `keccak256(abi.encode("PROPOSE_SWAP", slotIndex, newSlot))`, etc.) and expose them or document them on `IHybridAgileValidator` so off-chain signers and tests compute identical digests. Ensure `proposeSwap` rejects when `pendingSwap.active || unconfirmed.active`, and `executeSwap` re-validates `validateSlotSet` before mutating state. On `revertSwap`, restore `slots[idx] = SlotState(unconfirmed.previousSlot, SlotStatus.ACTIVE)`, clear `unconfirmed`, increment `policyEpoch`.

- [ ] **Step 4: Run test to verify it passes**

Run: `forge test --match-path test/unit/ControlPlane.t.sol -vv`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add src/interfaces/IHybridAgileValidator.sol src/modules/HybridAgileValidator.sol test/unit/ControlPlane.t.sol
git commit -m "feat(control-plane): implement freeze, timelocked swap, confirm/revert, and retirement state machine"
```

---

### Task 7: EIP-8141 / ERC-8286 Validation Path (`validateFrame` & `ReferenceFrameAccount`, S7)

**Files:**
- Modify: `src/modules/HybridAgileValidator.sol` (implement `validateFrame`)
- Create: `src/reference/ReferenceFrameAccount.sol`
- Create: `test/mocks/MockTarget.sol`
- Test: `test/unit/ReferenceFrameAccount.t.sol`

**Interfaces:**
- Consumes: `IERC8286FrameAccount`, `IFrameValidator`, `FrameConstants`, `FrameEnvLib`, OZ `AccountERC7579Hooked`, `HybridAgileValidator`.
- Produces:
  - `HybridAgileValidator.validateFrame(bytes calldata data) external view returns (uint8 approvalMode)`:
    - Reads `frameIndex = txParam(0x0A)`, `txSender = address(uint160(txParam(0x02)))`, `sigHash = bytes32(txParam(0x08))`, `mode = frameParam(frameIndex, 0x02)`, `resolvedTarget = address(uint160(frameParam(frameIndex, 0x00)))`, `allowedScope = uint8(frameParam(frameIndex, 0x06))`.
    - Returns `0` if `mode != FRAME_MODE_VERIFY`, or `msg.sender != txSender`, or `msg.sender != resolvedTarget` (**Review Focus #4**), or account not initialized, or any slot status != `ACTIVE` (S1), or any slot has `frameVerifier == address(0)` or `frameKey == bytes32(0)`, or any slot fails `hasClaim(frameVerifier, frameKey, sigHash)`.
    - Optional requested mode: if `data.length == 0`, returns `allowedScope & APPROVE_SCOPE_MASK`; if `data.length == 1`, returns `uint8(data[0]) & allowedScope & APPROVE_SCOPE_MASK`; otherwise returns `0`.
  - `ReferenceFrameAccount is AccountERC7579Hooked, IERC8286FrameAccount`:
    - `constructor(address frameEnv_, bool useDelegateApprove_, address entryPoint_)` (allows overriding `entryPoint()` for tests while defaulting to OZ `ENTRYPOINT_V09` if `entryPoint_ == address(0)`).
    - `function initialize(address validator, bytes calldata validatorInitData) external` (one-time init installing `validator` as Type 1 and Type 11, or `installModule` via self-call).
    - `executionRoute() -> EXECUTION_ROUTE_CONTRACT (0x01)`.
    - `supportsApprovalMode(uint8 mode) -> mode >= 0x01 && mode <= 0x03`.
    - `supportsExecutionMode(bytes32 mode)` -> supports OZ ERC-7579 modes + all 4 ERC-8286 `FRAME_MODE_*` constants (plus virtual override hook `_supportsFrameMode` so tests can verify unsupported frame modes clear bit 1).
    - `verify(bytes calldata data) external returns (uint8 approvalMode)` following ERC-8286 steps 1–7 verbatim.

- [ ] **Step 1: Write failing ERC-8286 & S7 security tests in `test/unit/ReferenceFrameAccount.t.sol`**

Tests to write:
- `test_verify_approvesExecutionAndPayment_whenBothClaimsHold()` — `secp256k1 (0x81a1)` + `leanSPHINCS (0x81a3)` claims present for `sigHash`, single SENDER frame targeting `address(account)` → `verify()` calls `APPROVE(0x3)` and returns `0x3`; subsequent simulated SENDER self-call to `account.execute()` succeeds on `MockTarget`.
- `test_verify_respectsAllowedScopeAndPaymasterMode()` — `allowedScope = 0x2` (execution only, paymaster pays) → returns `0x2` and `payer` remains `address(0)`.
- `test_verify_revertsIfEitherClaimMissingOrSlotFrozen()` — missing leanSPHINCS claim OR missing secp256k1 claim OR frozen slot → reverts without calling `APPROVE` (S1).
- `test_verify_revertsForSlotWithoutFrameVerifier()` — account configured with ML-DSA slot (`frameVerifier == address(0)`) → `validateFrame` returns `0` → `verify()` reverts.
- `test_S7_defaultFrameSpoofing0xaaCallerRevertsOnVerifyAndExecute()` — `vm.prank(address(0xaa))` in `FRAME_MODE_DEFAULT` calling `account.verify(...)` reverts; calling `account.execute(...)` reverts.
- `test_S7_nonSelfSenderFrameClearsExecutionBit()` — tx has SENDER frame targeting `address(account)` AND SENDER frame targeting `address(mockTarget)`:
  - When `allowedScope == 0x3`: clears bit 1 and approves only `0x1` (`APPROVE_PAYMENT`).
  - When `allowedScope == 0x2`: clears bit 1 → `0x0` → reverts without calling `APPROVE`!
- `test_S7_unsupportedSenderFrameExecutionModeClearsExecutionBit()` — (**Review Focus #4**) uses a test subclass of `ReferenceFrameAccount` that rejects `FRAME_MODE_BATCH_ATOMIC` (`0x0300`), constructs a 2-SENDER-frame atomic batch (where frame 0 has `ATOMIC_BATCH_FLAG = 1` and frame 1 has `0`, so frame 1 is still in the batch via predecessor!), asserts bit 1 is cleared.
- `test_S7_thirdPartyStaticcallToValidateFrameReturnsZero()` — (**Review Focus #4**) valid claims exist for `account`, but an untrusted contract `attacker` calls `validator.validateFrame("")` → returns `0`.
- `test_verify_revertsOnUninstalledValidatorOrShortData()`.

- [ ] **Step 2: Run test to verify it fails**

Run: `forge test --match-path test/unit/ReferenceFrameAccount.t.sol`
Expected: FAIL.

- [ ] **Step 3: Implement `validateFrame` in `HybridAgileValidator.sol` and create `ReferenceFrameAccount.sol` & `MockTarget.sol`**

In `ReferenceFrameAccount.verify()`, check `FRAMEPARAM(frameIndex, MODE) == FRAME_MODE_VERIFY`, `data.length >= 20`, `isModuleInstalled(11, validator, "")`, call `IFrameValidator(validator).validateFrame(data[20:])` (view function → Solidity emits `STATICCALL`, S10), mask with `allowedScope`, inspect ALL frames in `0..frameCount-1` for `MODE == FRAME_MODE_SENDER` checking both ERC-8286 execution modes and `resolvedTarget == address(this)`, check `approvalMode != 0 && supportsApprovalMode(approvalMode)`, then call `FrameEnvLib.approve(FRAME_ENV, USE_DELEGATE_APPROVE, approvalMode)`.

- [ ] **Step 4: Run test to verify it passes**

Run: `forge test --match-path test/unit/ReferenceFrameAccount.t.sol -vv`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add src/modules/HybridAgileValidator.sol src/reference/ReferenceFrameAccount.sol test/mocks/MockTarget.sol test/unit/ReferenceFrameAccount.t.sol
git commit -m "feat(erc8286): implement validateFrame and contract-dispatched ReferenceFrameAccount"
```

---

### Task 8: End-to-End Scenarios 1–5 (4337 Real PQ Crypto + 8141 Frame Flow) & Multi-Wallet Compatibility

**Files:**
- Modify: `scripts/gen_fixtures.py` (append deterministic Scenario 1–5 real ML-DSA-44 + SLH-DSA-128s signatures using fixed `CREATE` deployer addresses)
- Modify: `test/fixtures/mldsa44_vectors.json` & `test/fixtures/slhdsa128s_vectors.json`
- Create: `test/integration/Scenarios4337.t.sol`
- Create: `test/integration/Scenarios8141.t.sol`
- Create: `test/mocks/MockERC7579Wallet.sol`
- Create: `test/integration/WalletCompat.t.sol`

**Interfaces:**
- Consumes: `HybridAgileValidator`, `ERC7913MlDsa44Adapter`, `ERC7913SlhDsa128sAdapter`, `ReferenceFrameAccount`, `MockFrameEnv`, `PQFixtureHelper`, `account-abstraction/core/EntryPoint.sol` (test-only!).
- Produces: Deterministic `CREATE` address table (`FIXED_DEPLOYER = 0x1111111111111111111111111111111111111111`, nonces 0..5 for EntryPoint, Validator, Account, MlDsaAdapter, SlhDsaAdapter, MockTarget) shared between `scripts/gen_fixtures.py` and `Scenarios4337.t.sol`, plus full E2E and multi-wallet tests.

- [ ] **Step 1: Extend `scripts/gen_fixtures.py` for Scenarios 1–5 real NIST signatures & regenerate JSON fixtures**

Compute exact EIP-712 `ControlAction`, `UserOpAuth`, and `ERC1271Auth` digests for Scenarios 1–5 on `chainId = 31337` with the fixed `CREATE` addresses of `HybridAgileValidator`, `ReferenceFrameAccount`, and `EntryPoint` (v0.9). Sign every ML-DSA-44 and SLH-DSA-SHA2-128s digest offline and save to `test/fixtures/*.json`.

- [ ] **Step 2: Write `test/integration/Scenarios4337.t.sol` (real EntryPoint v0.9 + real ML-DSA-44 + real SLH-DSA-128s)**

Tests to write (5 full scenarios matching Spec §5.4 verbatim):
- `test_scenario1_latticeCompromised_freezeSwapConfirmAndOld1271Invalidated()` — real `EntryPoint.handleOps` fails with ML-DSA only → real SLH-DSA `freeze(1)` → real SLH-DSA `proposeSwap(1, slhDsaSlot)` → warp 48h → `executeSwap()` → `confirmSwap` (ECDSA + new SLH-DSA) → real `EntryPoint.handleOps` succeeds; pre-swap ERC-1271 signature fails.
- `test_scenario2_stolenEmergencyKey_ownerRespondsInTime()` — real SLH-DSA attacker freezes & proposes swap → owner (ECDSA + real ML-DSA) cancels, unfreezes, rotates emergency key to `emergency2` → old emergency key rejected.
- `test_scenario3_stolenEmergencyKey_ownerMissesTimelock_revertsSwap()` — real SLH-DSA attacker proposes swap → 48h pass → `executeSwap()` → attacker's `handleOps` fails AND attacker's 2nd `proposeSwap` reverts (S3) → owner calls `revertSwap` (ECDSA + original real ML-DSA) and rotates emergency key → normal `handleOps` succeeds.
- `test_scenario4_compromisedLatticeAttackerCannotCancelLegitimateSwap()` — real ML-DSA attacker tries `cancelSwap` with bogus ECDSA sig → reverts (S5).
- `test_scenario5_qDayRetireClassical_blocksReAddingEccEvenAfterUninstall()` — owner swaps ECDSA → real SLH-DSA (`[ML-DSA-44, SLH-DSA-128s]` post-Q-Day bunker!) → real `handleOps` succeeds with ML-DSA + SLH-DSA → attempting to swap back to ECDSA reverts; uninstall + reinstall with ECDSA reverts (S6).

- [ ] **Step 3: Write `test/integration/Scenarios8141.t.sol` (`secp256k1 0x81a1` + `leanSPHINCS 0x81a3`)**

Tests to write:
- `test_8141_scenario1_hashSwapAndApproveFlow()` — `ReferenceFrameAccount` with `[SECP256K1_VERIFIER, LEANSPHINCS_VERIFIER]`; missing claim fails `verify()`; SLH-DSA emergency freezes → swaps Slot 1 to new leanSPHINCS key → 48h → `executeSwap()` → `confirmSwap()` → `verify()` succeeds with new claim & `APPROVE(0x3)` → `execute()` updates `MockTarget`.
- `test_8141_scenario2_stolenEmergencyKey_ownerCancels()`
- `test_8141_scenario3_stolenEmergencyKey_missedTimelock_ownerReverts()`
- `test_8141_scenario4_singleCompromisedFamilyCannotCancel()`
- `test_8141_scenario5_qDayRetireClassical_twoPqFrameClaims()` — replaces `SECP256K1_VERIFIER` with a second PQ class verifier (e.g. a mock contract verifier `LATTICE_MLDSA` + `HASH_LEANSPHINCS`), sets `classicalRetired = true`, verifies 8141 frame tx succeeds and re-adding ECC fails.

- [ ] **Step 4: Write `test/mocks/MockERC7579Wallet.sol` & `test/integration/WalletCompat.t.sol`**

`MockERC7579Wallet` is a clean standalone minimal ERC-7579 wallet (different validator routing: fixed single validator slot instead of OZ's nonce-encoded routing, modeling Kernel/Safe7579 differences). `WalletCompat.t.sol` installs the **same deployed `HybridAgileValidator` instance** on both OZ `AccountERC7579Hooked` and `MockERC7579Wallet` simultaneously, asserting both validate UserOps & ERC-1271 independently and freezing/swapping on Wallet A has zero effect on Wallet B.

- [ ] **Step 5: Run all integration & compatibility tests**

Run: `forge test --match-path "test/integration/*.t.sol" -vv`
Expected: PASS (all 10 scenario tests + compatibility tests green, zero FFI).

- [ ] **Step 6: Commit**

```bash
git add scripts/gen_fixtures.py test/fixtures test/integration test/mocks/MockERC7579Wallet.sol
git commit -m "test(integration): add real-crypto 4337 scenarios, 8141 frame scenarios, and multi-wallet compat tests"
```

---

### Task 9: Stateful Invariant Fuzzing Suite & Reproducible Gas Benchmarks

**Files:**
- Create: `test/invariant/HybridAgileInvariant.t.sol`
- Create: `test/bench/GasBenchmarks.t.sol`

**Interfaces:**
- Consumes: `HybridAgileValidator`, `ReferenceFrameAccount`, `ERC7913MlDsa44Adapter`, `ERC7913SlhDsa128sAdapter`, `MockERC7913Verifier`, `MockFrameEnv`, `PQFixtureHelper`.
- Produces: Stateful fuzz invariants verifying S1, S2, S3 (attacker with emergency key only), S6 (across uninstall/reinstall), and monotonic `policyEpoch`, plus reproducible gas measurement output.

- [ ] **Step 1: Write `test/invariant/HybridAgileInvariant.t.sol`**

Build a `HybridAgileHandler` exposing bounded actions:
- Owner actions: `ownerFreeze`, `ownerUnfreeze`, `ownerProposeSwap`, `ownerCancelSwap`, `ownerConfirmSwap`, `ownerRevertSwap`, `ownerRotateEmergency`, `ownerSetTimelockDelay`, `ownerUninstallAndReinstall`.
- Permissionless actions: `warpTime`, `executeSwap`, `executeTimelockDelay`.
- Adversarial actor (holding **ONLY** `emergencyKey`, NEVER any owner keys!): `attackerFreeze`, `attackerProposeSwapWithOwnKey`, `attackerTryDailyTx`, `attackerTryValidateFrame`, `attackerTryCancelOrUnfreeze`.
- Track ghost variables: `ghostClassicalRetired`, `ghostMaxEpoch`, `ghostAttackerEverAuthorizedDailyTx`, `ghostAttackerEverAuthorizedFrame`, `ghostOwnerSlotsStillPresent`.
Invariants to assert (`runs = 256`, `depth = 64`):
- `invariant_S1_noDailyTxWhenFrozenOrUnconfirmed()`
- `invariant_S2_installedSlotsAlwaysCrossClassAndPQ()`
- `invariant_S3_emergencyKeyAloneNeverAuthorizesExecution()` (`!ghostAttackerEverAuthorizedDailyTx && !ghostAttackerEverAuthorizedFrame`)
- `invariant_S6_classicalRetiredIsPermanentEvenAcrossUninstall()`
- `invariant_policyEpochNeverDecreases()`

- [ ] **Step 2: Run invariant suite**

Run: `forge test --match-path test/invariant/HybridAgileInvariant.t.sol -vv`
Expected: PASS (256 runs, 0 failures, non-zero calls across every handler action).

- [ ] **Step 3: Write `test/bench/GasBenchmarks.t.sol`**

Measure and log exact `gasleft()` deltas + calldata byte lengths + EIP-7623 (40 gas/B) and EIP-7976 (64 gas/B) floors for:
1. `validateUserOp` (4337):
   - `ECDSA + ML-DSA-44` (real ZKNox)
   - `P-256 (OZ ERC7913P256Verifier) + ML-DSA-44`
   - `ECDSA + SLH-DSA-128s` (real Skale)
   - `ML-DSA-44 + SLH-DSA-128s` (Q-Day bunker)
2. Control-plane actions: `freeze` (real SLH-DSA), `proposeSwap` (real SLH-DSA), `executeSwap`, `confirmSwap` (ECDSA + SLH-DSA), `cancelSwap` (ECDSA + ML-DSA-44), `revertSwap` (ECDSA + ML-DSA-44).
3. 8141 `ReferenceFrameAccount.verify()` + `HybridAgileValidator.validateFrame()` (2 slots: `0x81a1` + `0x81a3`, explicitly labeled "estimated under `MockFrameEnv`, excluding native protocol verifier gas `3,000 + 21,200`").

- [ ] **Step 4: Run benchmark suite and capture exact numbers**

Run: `forge test --match-path test/bench/GasBenchmarks.t.sol -vv`
Expected: PASS with full console benchmark table printed.

- [ ] **Step 5: Commit**

```bash
git add test/invariant/HybridAgileInvariant.t.sol test/bench/GasBenchmarks.t.sol
git commit -m "test(security,bench): add stateful invariant fuzz suite and reproducible PQ gas benchmarks"
```

---

### Task 10: Threat Model, Gas Report, README, Upstream Drafts & Final Verification

**Files:**
- Create: `docs/threat-model.md`
- Create: `docs/gas-benchmarks.md`
- Create: `README.md`
- Create: `docs/upstream/erc-8286-reference-post.md`
- Create: `docs/upstream/oz-community-issue.md`
- Create: `docs/upstream/zknox-erc7913-pr.md`
- Create: `docs/upstream/kohaku-killswitch-note.md`

**Interfaces:**
- Consumes: All implemented contracts, test names, and actual gas measurements from Task 9.
- Produces: Complete public documentation and 4 self-contained upstream contribution drafts.

- [ ] **Step 1: Write `docs/threat-model.md`**

Cover:
- In-scope vs out-of-scope adversaries (single family break, stolen emergency key with missed timelock; explicitly out-of-scope: dual-family simultaneous break, account installing bypass validator).
- Traceability table mapping `S1`–`S10` to exact contract lines and test function names.
- Option-A `UNCONFIRMED` state-machine argument (why emergency key alone can never capture ≥ 2 slots and why `classicalRetired` defers until `confirmSwap`).
- Uninstall/reinstall analysis (why dual-lock uninstall is not blocked while `classicalRetired` and `policyEpoch` tombstones persist).
- ERC-7562 public 4337 mempool caveat & EIP-8141 100k `MAX_VERIFY_GAS` / pure-context note.
- Operational reminder: when swapping due to a broken algorithm (not lost key), choose a different assumption class.

- [ ] **Step 2: Write `docs/gas-benchmarks.md`**

Insert exact measured numbers from Task 9's `forge test` run (execution gas, calldata bytes, EIP-7623 40 gas/B floor, EIP-7976 64 gas/B floor, L1 vs L2 comparison notes, and clear label on 8141 `MockFrameEnv` estimates + reproduction command).

- [ ] **Step 3: Write `README.md` and the 4 upstream contribution drafts under `docs/upstream/`**

- `README.md`: plain-English + concise overview, architecture diagram, quickstart (`forge test`), pinned EIP-8141/ERC-8286 commits, dependency & license table pointer, prominent unaudited/research disclaimer.
- `docs/upstream/erc-8286-reference-post.md`: Ethereum Magicians reply for ERC-8286 thread presenting `ReferenceFrameAccount` + `HybridAgileValidator` + S7 attack tests + spec feedback (e.g., dual Type-1/Type-11 `onInstall` lifecycle note, `HASCLAIM` `TXPARAM(0x08)` note).
- `docs/upstream/oz-community-issue.md`: OpenZeppelin `community-contracts` issue proposing cross-family hybrid validation + freeze/epoch extension on top of `ERC7579Multisig`.
- `docs/upstream/zknox-erc7913-pr.md`: ZKNox `ETHDILITHIUM` PR pitch for `ERC7913MlDsa44Adapter` (32-byte commitment key avoiding 21 KB storage + strict non-reverting ERC-7913 compliance).
- `docs/upstream/kohaku-killswitch-note.md`: EF Kohaku note sharing the emergency-key freeze + capped single-slot timelocked swap + revert design.

- [ ] **Step 4: Run full verification suite (evidence before completion)**

Run:
1. `forge build --sizes` (verify all deployable contracts < 24,576 B EIP-170 limit)
2. `forge test -vv` (verify every unit, integration, invariant, and benchmark test passes with `ffi = false`)
3. `git status` and check `src/` has zero imports from `account-abstraction/` (`rg "account-abstraction" src/` returns empty)

Expected: All commands succeed with 0 failures and 0 `account-abstraction` imports in `src/`.

- [ ] **Step 5: Commit**

```bash
git add README.md docs/
git commit -m "docs: add threat model, gas benchmarks, README, and upstream contribution drafts"
```
