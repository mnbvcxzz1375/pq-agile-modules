# Gas & Calldata Floor Benchmarks

> **UNAUDITED / RESEARCH ONLY.** All Foundry execution gas and calldata measurements below are directly reproduced from [`test/bench/GasBenchmarks.t.sol`](../test/bench/GasBenchmarks.t.sol) with real NIST post-quantum verifiers and `ffi = false`. Real Hegotá EVM & public `framepool` measurements are directly reproduced from [`interop/hegota/hegota_interop_test.go`](../interop/hegota/hegota_interop_test.go) on pinned `ethereum/go-ethereum@hegota-devnet-0`.

---

## 1. Benchmark Environment & Methodology

### Toolchain & Split Compiler Profiles (`foundry.toml`)

| Parameter | Value |
|---|---|
| Foundry (`forge`) | `1.10.1` (`7c15a1dd0ca75f2b4d6d7961ac55aacbe5cf6378`) |
| Solidity (`solc`) | `0.8.30` |
| EVM Version | `osaka` (enables EIP-7951 P-256 precompile at `0x100`) |
| Default Profile (`src/**`) | `via_ir = true`, `optimizer = true`, `optimizer_runs = 200`, `isolate = true` |
| PQ Verifier Profile (`lib/ethdilithium/src/**`, `lib/slhdsa-solidity/src/**`) | `via_ir = true`, `optimizer = true`, `optimizer_runs = 1_000_000` (pinned via `additional_compiler_profiles` + `compilation_restrictions`) |
| Determinism | `ffi = false` (committed NIST vectors in `test/fixtures/`) |
| Real Hegotá Reference Client | `ethereum/go-ethereum@hegota-devnet-0` (`7ef6550909252655cb12c437712302d7884c2861`, EIP-8141 + EIP-8037) |

Using Foundry's per-path compiler profiles keeps `ZKNOX_dilithium` and `SLHDSAVerifier` hot cryptographic loops at `optimizer_runs = 1_000_000` while compiling `src/**` at `optimizer_runs = 200`, increasing `HybridAgileValidator`'s EIP-170 size margin from `587 B` to **`4,941 B`** (even after adding `setVerifierRegistry` and full EIP-7702 / PQ-EOA guards) with `<= +0.09%` runtime gas delta across all real PQ `validateUserOp` benchmarks (`+0.021%` to `+0.084%`).

### Real Cryptographic Implementations Benchmarked

- **NIST FIPS 204 ML-DSA-44**: Real ZKNox [`ZKNOX_dilithium`](../lib/ethdilithium/src/ZKNOX_dilithium.sol) (`perf/dot-kernels` @ `3c8a728`) + Keccak-f[1600] helper bytecode (`f1600_170.hex`), wrapped by [`ERC7913MlDsa44Adapter`](../src/verifiers/ERC7913MlDsa44Adapter.sol) (`key` = 32 B `keccak256(expandedPk)`, `signature` = `21,216 B` `expandedPk || 2,420 B` raw sig = `23,636 B`).
- **NIST FIPS 205 SLH-DSA-SHA2-128s**: Real Skale [`SLHDSAVerifier`](../lib/slhdsa-solidity/src/SLHDSAVerifier.sol) (`v0.1.0` @ `30b9d8b`), wrapped by [`ERC7913SlhDsa128sAdapter`](../src/verifiers/ERC7913SlhDsa128sAdapter.sol) (`key` = 32 B, `signature` = `7,856 B`).
- **P-256 (secp256r1)**: OpenZeppelin `v5.7.0` `ERC7913P256Verifier` executing the Osaka EIP-7951 precompile at `0x100` (verified explicitly via `P256.verifyNative`).
- **secp256k1 ECDSA**: Native `ecrecover` precompile (`0x01`).
- **EIP-8141 / ERC-8286 Frame Path**: Benchmarked **both** on real `ethereum/go-ethereum@hegota-devnet-0` (`FrameEnvReal.yul` + native `0x81a1` secp256k1 + native `0x81a3` leanSPHINCS, Section 3) **and** in Foundry via [`MockFrameEnv`](../test/mocks/MockFrameEnv.sol) (Section 2).

### `GasMeter` Cold-State Isolation Methodology

`foundry.toml` pins `isolate = true`, which wraps mutable top-level calls in an isolated EVM transaction (adding 21,000 base tx gas + 4/16 calldata gas) while executing `view` (`STATICCALL`) calls without transaction intrinsic overhead.

To ensure **uniform cold-state measurements** across both `view` (`validateUserOp`, `validateFrame`) and mutable (`freeze`, `proposeSwap`, `executeSwap`, `confirmSwap`, `cancelSwap`, `revertSwap`, `verify`) operations, every benchmark executes through [`GasMeter.measureCall` / `GasMeter.measureStaticCall`](../test/bench/GasBenchmarks.t.sol#L42-L85):

1. Calling `gasMeter` starts a fresh isolated EVM transaction so every verifier contract, helper bytecode, and account storage slot starts **cold** per EIP-2929.
2. Inside `GasMeter`, `bytes memory data = callData;` is copied into memory **before** reading `g0 = gasleft()`, the inner `call` / `staticcall` executes directly via inline assembly, and `returndatacopy` happens **after** computing `execGas = g0 - gasleft()`.
3. Every standalone `test_bench_*` test matches `test_bench_printFullBenchmarkTable` to the exact single gas unit, and every benchmark asserts successful validation/state transition.

### Calldata & Floor Formulas

For each benchmark's representative L1 transaction calldata (`zeroBytes` = $z$, `nonzeroBytes` = $nz$):

- **Calldata tokens**: $t = z + 4 \cdot nz$
- **Standard calldata gas** (pre-floor): $4t = 4z + 16nz$
- **EIP-7623 tx floor** (Pectra, active on Ethereum L1 — `10 gas/zero B`, `40 gas/nonzero B`):
  $$\text{EIP-7623 Tx Floor} = 21{,}000 + 10t$$
- **EIP-7976 data floor & tx floor** (Glamsterdam proposal — `16 gas/zero B`, `64 gas/nonzero B`):
  $$\text{EIP-7976 Data Floor} = 16t, \qquad \text{EIP-7976 Tx Floor} = 21{,}000 + 16t$$
- **Effective L1 transaction gas**: $\max(21{,}000 + 4t + \text{ExecGas},\ \text{Tx Floor})$.

---

## 2. Foundry Measured Gas & Calldata Floor Table (Osaka / EIP-7951)

Exact verbatim output from `forge test --match-path test/bench/GasBenchmarks.t.sol -vv`:

| Operation | Exec Gas (cold) | Calldata (B) | Zero B | Nonzero B | Tokens ($t$) | EIP-7623 Floor (`21k+10t`) | EIP-7976 Data (`16t`) | EIP-7976 Tx Floor (`21k+16t`) | Notes |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---|
| 4337 `validateUserOp` (ECDSA + ML-DSA-44) | 837,952 | 24,708 | 6,774 | 17,934 | 78,510 | 806,100 | 1,256,160 | 1,277,160 | real ZKNox ML-DSA-44 (incl. `< q` canonical check); `handleOps` calldata (`sig=23936 B`) |
| 4337 `validateUserOp` (P-256 + ML-DSA-44) | 850,451 | 24,676 | 6,743 | 17,933 | 78,475 | 805,750 | 1,255,600 | 1,276,600 | OZ `ERC7913P256Verifier` (EIP-7951 `0x100`) + ZKNox ML-DSA-44; `handleOps` calldata (`sig=23904 B`) |
| 4337 `validateUserOp` (ECDSA + SLH-DSA-128s) | 1,863,884 | 8,932 | 926 | 8,006 | 32,950 | 350,500 | 527,200 | 548,200 | real Skale SLH-DSA-128s; `handleOps` calldata (`sig=8160 B`) |
| 4337 `validateUserOp` (ML-DSA-44 + SLH-DSA-128s) | 2,699,698 | 32,484 | 6,785 | 25,699 | 109,581 | 1,116,810 | 1,753,296 | 1,774,296 | Q-Day bunker (real Skale + real ZKNox); `handleOps` calldata (`sig=31712 B`) |
| Control: `freeze` (SLH-DSA-128s emergency) | 1,964,530 | 8,036 | 179 | 7,857 | 31,607 | 337,070 | 505,712 | 526,712 | real Skale SLH-DSA-128s direct call |
| Control: `proposeSwap` (SLH-DSA-128s emergency) | 2,103,473 | 8,292 | 392 | 7,900 | 31,992 | 340,920 | 511,872 | 532,872 | real Skale SLH-DSA-128s direct call |
| Control: `executeSwap` (permissionless) | 243,524 | 36 | 12 | 24 | 108 | 22,080 | 1,728 | 22,728 | emergency swap path (writes `unconfirmed.previousSlot`) |
| Control: `confirmSwap` (ECDSA + SLH-DSA-128s) | 1,946,277 | 8,260 | 341 | 7,919 | 32,017 | 341,170 | 512,272 | 533,272 | real ECDSA + real Skale SLH-DSA-128s |
| Control: `cancelSwap` (ECDSA + ML-DSA-44) | 876,153 | 24,036 | 6,170 | 17,866 | 77,634 | 797,340 | 1,242,144 | 1,263,144 | real ECDSA + real ZKNox ML-DSA-44 |
| Control: `revertSwap` (ECDSA + ML-DSA-44) | 897,565 | 24,036 | 6,171 | 17,865 | 77,631 | 797,310 | 1,242,096 | 1,263,096 | real ECDSA + real ZKNox ML-DSA-44 |
| 8141 `HybridAgileValidator.validateFrame` (`MockFrameEnv`)\* | 50,931 | 68 | 63 | 5 | 83 | 21,830 | 1,328 | 22,328 | Foundry `MockFrameEnv` upper-bound estimate; see Section 3 for real Hegotá numbers |
| 8141 `ReferenceFrameAccount.verify` (`MockFrameEnv`)\* | 108,702 | 100 | 75 | 25 | 175 | 22,750 | 2,800 | 23,800 | Foundry `MockFrameEnv` upper-bound estimate; see Section 3 for real Hegotá numbers |

\* Foundry `MockFrameEnv` rows measure VERIFY-frame execution under Solidity emulation (which bills extra `STATICCALL` + `SLOAD` overhead compared to real native Hegotá opcodes) and count only VERIFY-frame calldata (excluding preceding PROOF frames). See Section 3 for live `go-ethereum@hegota-devnet-0` measurements. Also note that SLH-DSA-SHA2-128s execution gas varies naturally with the message digest (typically ~1.8M–2.1M gas) because WOTS+ hash-chain iteration counts depend on the signed digest bytes.

### Standalone ERC-7913 Adapter Reference (Unit-Test `gasleft()`)

Measured directly inside [`test/unit/ERC7913Adapters.t.sol`](../test/unit/ERC7913Adapters.t.sol):

| Adapter Call | Unit-Test `gasleft()` Delta | Notes |
|---|---:|---|
| `ERC7913MlDsa44Adapter.verify` | 807,801 | First call: cold warming (`mlDsaAdapter` + `f1600Helper`) + `keccak256(21,216 B)` commitment + SWAR `< q` canonical check (all 5,120 coefficients) + bounded 32 B `staticcall` to `ZKNOX_dilithium` |
| `SignatureChecker.isValidSignatureNow` (ML-DSA-44) | 800,966 | Warm second call via OpenZeppelin `SignatureChecker` |
| `ERC7913SlhDsa128sAdapter.verify` | 1,849,916 | Bounded 32 B `staticcall` to Skale `SLHDSAVerifier` (`IPQVerifier`, alg `0x0201`) |
| `SignatureChecker.isValidSignatureNow` (SLH-DSA-128s) | 1,850,719 | +803 gas OpenZeppelin `SignatureChecker` wrapper overhead (warm) |

---

## 3. Real `go-ethereum@hegota-devnet-0` EIP-8141 Measurements (Live Hegotá EVM & Public `framepool`)

Reproduced directly via `./scripts/run_hegota_interop.sh` (all 8 Go tests passing) against pinned `ethereum/go-ethereum@7ef6550909252655cb12c437712302d7884c2861` (`hegota-devnet-0`) running real compiled `FrameEnvReal.yul` (`0xb0`/`0xb3`/`0xb4`/`0xaa`), real secp256k1 (`0x81a1`), and real leanSPHINCS (`0x81a3`, 36 B pk + 5,646 B sig):

| Account Architecture & Frame Topology | `PROOF(0x81a1)` Gas | `PROOF(0x81a3)` Gas | `EXPIRY` Gas | `VERIFY` Exec Gas | Total Prefix Gas (`<= 100k` cap) | `SENDER` Exec + State Gas (EIP-8037) | Consensus Valid? | Real `framepool.Add` Result |
|---|---:|---:|---:|---:|---:|---:|---|---|
| `ReferenceFrameAccount` + external `HybridAgileValidator` (2 PROOF + 1 SENDER) | 3,100 | 21,300 | — | **41,225** | **65,625** (`34,375` margin) | 47,735 exec + 293,760 state | **YES** | Rejected: `ErrTraceViolation: foreign storage read` |
| `EmbeddedHybridFrameAccount` (packed ERC-7201 storage; 2 PROOF + 1 SENDER) | 3,100 | 21,300 | — | **27,206** | **51,606** (`48,394` margin) | 45,939 exec + 293,760 state | **YES** | **ADMITTED (`err == nil`, `TxStatusPending`)** |
| `EmbeddedHybridFrameAccount` (2 PROOF + canonical `EXPIRY` + `verify(0x03)` + 2 SENDER) | 3,100 | 21,300 | 3,051 | **29,246** | **56,697** (`43,303` margin) | 2 SENDER frames (`setValue(111)` + `setValue(222)`) | **YES** | **ADMITTED (`err == nil`, `TxStatusPending`)** |

Key real-client takeaways:
1. **Native Hegotá opcodes + packed `EmbeddedSlot` storage cut VERIFY gas dramatically**: `ReferenceFrameAccount.verify` drops from `108,702` (`MockFrameEnv`) to **`41,225`** on real Hegotá; `EmbeddedHybridFrameAccount.verify` (which packs `frameVerifier`, `family`, and `status` into one 32-byte word and skips dead `ATOMIC_BATCH` queries when `_checkFrameModes()` is `false`) runs in just **`27,206`** gas (`29,246` with `EXPIRY` + 2 `SENDER` frames).
2. **Public `framepool` `MaxVerifyGas (100,000)` topology bounds**: `framepool.MaxVerifyGas (100,000)` covers **all** prefix frames (`PROOF*` + optional `EXPIRY` + `VERIFY`):
   - **2-slot hybrid (`0x81a1 + 0x81a3`)**: `51,606` (`48,394` margin; `56,697` with `EXPIRY` + 2 `SENDER` frames) — fits comfortably.
   - **2-slot pure-PQ (`0x81a3 + 0x81a3` or equivalent ~21.3k verifier)**: ~`69.8k` (`~30k` margin) — fits cleanly.
   - **3–4 heavy PQ (`0x81a3`) slots**: `3 × 21,300 = 63,900` PROOF gas + `~34k` VERIFY ≈ `~98k` (borderline) and `4 × 21,300 = 85,200` PROOF gas + `~40k` VERIFY exceeds `100,000` on strict public `framepool` nodes (while remaining consensus-valid).
3. **Post-deployment-only `framepool` scope (`MaxVerifyStateGas = 500,000`)**: Under EIP-8037 (`CostPerStateByte = 1,530`), deploying `EmbeddedHybridFrameAccount` (`23,656 B`) inside a prefix `DEPLOY` frame exceeds `framepool.MaxVerifyStateGas (500,000)`. Public `framepool` admission applies to already-deployed `EmbeddedHybridFrameAccount` instances (deployed out-of-band / via factory, or behind a minimal EIP-1167 clone if single-tx `DEPLOY` is required).
4. **PROOF-frame calldata context**: The preceding PROOF frames contribute `129 B` (`0x81a1`) + `5,746 B` (`0x81a3`) = **`5,875 B`** of signature calldata (~`235k` gas under EIP-7623 or ~`376k` under EIP-7976 at worst-case nonzero density), and writing 3 fresh slots on `MockTarget` consumes `293,760` EIP-8037 state gas (`CostPerStateByte = 1,530`).

---

## 4. Deployable Contract Bytecode Sizes (Split Compiler Profiles)

Verified via `forge build --sizes` (and standalone `solc 0.8.30 --strict-assembly --evm-version osaka --optimize --bin` for `FrameEnvReal.yul`). Every deployable contract under `src/` sits safely below EIP-170 (`24,576 B` runtime) and EIP-3860 (`49,152 B` initcode):

| Contract | Profile (`optimizer_runs`) | Runtime Size (B) | Initcode Size (B) | EIP-170 Margin (B) | EIP-3860 Margin (B) |
|---|---|---:|---:|---:|---:|
| `HybridAgileValidator` | `default` (`200`) | 19,635 | 20,295 | **4,941** | 28,857 |
| `EmbeddedHybridFrameAccount` | `default` (`200`) | 23,656 | 24,499 | **920** | 24,653 |
| `ReferenceFrameAccount` | `default` (`200`) | 11,389 | 11,820 | **13,187** | 37,332 |
| `VerifierFamilyRegistry` | `default` (`200`) | 1,336 | 2,252 | **23,240** | 46,900 |
| `ERC7913MlDsa44Adapter` | `default` (`200`) | 1,312 | 1,547 | **23,264** | 47,605 |
| `ERC7913SlhDsa128sAdapter` | `default` (`200`) | 800 | 1,034 | **23,776** | 48,118 |
| `FrameEnvReal.yul` (`solc --strict-assembly`) | standalone | 190 | 206 | **24,386** | 48,946 |
| `ZKNOX_dilithium` (upstream PQ verifier) | `pq_verifiers` (`1,000,000`) | 21,139 | 21,373 | **3,437** | 27,779 |
| `SLHDSAVerifier` (upstream PQ verifier) | `pq_verifiers` (`1,000,000`) | 9,405 | 9,431 | **15,171** | 39,721 |

---

## 5. Key Findings & L1 vs. L2 Cost Analysis

### 5.1 Passkey (P-256) Parity on Osaka EIP-7951

With Osaka's native EIP-7951 P-256 precompile (`0x100`), `P-256 + ML-DSA-44` costs **850,451** cold execution gas versus **837,952** gas for `ECDSA + ML-DSA-44` — a difference of only **+12,499 gas** (+1.49%) with 32 B smaller calldata (`24,676 B` vs. `24,708 B`).

### 5.2 EIP-7976 Calldata Floor Crossover on ZKNox Expanded ML-DSA-44 Keys

Because `ERC7913MlDsa44Adapter` commits to `keccak256(expandedPk)` (32 B stored on-chain) and passes ZKNox's flat `21,216 B` expanded public key inside each signature envelope (`24,708 B` total `handleOps` calldata, `78,510` tokens):

- **Under EIP-7623 (Pectra, active today)**: Even looking solely at `validateUserOp` execution + standard calldata (`21,000 + 4 * 78,510 + 837,952 = 1,172,992` gas), execution exceeds the EIP-7623 floor (`806,100` gas), so execution dominates.
- **Under EIP-7976 (64 gas/nonzero B)**:
  - **Direct control-plane transactions (complete L1 transactions)**: For `cancelSwap` (`876,153` exec gas, `77,634` tokens), the EIP-7976 tx floor (`1,263,144` gas) **strictly exceeds** execution + standard calldata (`1,207,689` gas) by **+55,455 gas**; similarly, for `revertSwap`, the floor (`1,263,096` gas) exceeds execution + standard calldata (`1,229,089` gas) by **+34,007 gas**.
  - **ERC-4337 `handleOps` context**: Comparing `validateUserOp`-only execution + standard calldata (`1,172,992` gas for `ECDSA + ML-DSA-44`; `1,185,351` gas for `P-256 + ML-DSA-44`) against the EIP-7976 tx floor (`1,277,160` / `1,276,600` gas) leaves a **+104,168 gas** (resp. **+91,249 gas**) gap. In a real single-op L1 `EntryPoint.handleOps` transaction, EntryPoint outer-loop overhead plus inner `account.execute()` gas (~50k–150k+ gas) adds directly to the execution side.
- **Architectural mitigations**: L2 rollups (EIP-4844 blobs), EIP-8141 native PROOF-frame verifiers (`0x81a1` + `0x81a3`, `5,875 B` payload, `51,606` prefix gas on `EmbeddedHybridFrameAccount`), or SSTORE2 key pointers only for long-lived high-frequency L1 accounts (ZKNox ADR-007 / ADR-010).

### 5.3 Q-Day Pure-PQ Bunker Viability

A zero-ECC pure post-quantum configuration (`ML-DSA-44 + SLH-DSA-128s`) consumes **2,699,698** cold `validateUserOp` execution gas and `32,484 B` `handleOps` calldata (`1,116,810` EIP-7623 / `1,774,296` EIP-7976 tx floor). While heavy for high-frequency L1 retail transactions, it fits well inside a single L1 block for treasury/vault operations and is inexpensive on L2s.

### 5.4 L1 vs. L2 Cost Context

Effective gas billed per transaction on L1 (`effectiveGas = max(21_000 + 4*t + execGas, txFloor)`) vs. typical blob-backed L2 rollups (every number derived directly from Section 2):

| Workload | L1 Effective Gas (EIP-7623) | L1 Effective Gas (EIP-7976) | L1 ETH @ 1 gwei (7623 / 7976) | L1 ETH @ 10 gwei (7623 / 7976) | L2 Rollup Profile (OP-Stack / Arbitrum) |
|---|---:|---:|---:|---:|---|
| 4337 Daily: `ECDSA + ML-DSA-44` (`validateUserOp` only) | 1,172,992 | 1,277,160 | 0.00117 / 0.00128 ETH | 0.01173 / 0.01277 ETH | ~838k L2 exec gas (sub-0.01 gwei) + ~24.7 KB blob DA share |
| 4337 Daily: `P-256 + ML-DSA-44` (`validateUserOp` only) | 1,185,351 | 1,276,600 | 0.00119 / 0.00128 ETH | 0.01185 / 0.01277 ETH | ~850k L2 exec gas + ~24.7 KB blob DA share |
| 4337 Daily: `ECDSA + SLH-DSA-128s` (`validateUserOp` only) | 2,016,684 | 2,016,684 | 0.00202 / 0.00202 ETH | 0.02017 / 0.02017 ETH | ~1.86M L2 exec gas + ~8.9 KB blob DA share |
| 4337 Q-Day: `ML-DSA-44 + SLH-DSA-128s` (`validateUserOp` only) | 3,159,022 | 3,159,022 | 0.00316 / 0.00316 ETH | 0.03159 / 0.03159 ETH | ~2.70M L2 exec gas + ~32.5 KB blob DA share |
| Emergency `freeze` (SLH-DSA-128s, complete direct tx) | 2,111,958 | 2,111,958 | 0.00211 / 0.00211 ETH | 0.02112 / 0.02112 ETH | Rare incident action; ~1.96M L2 exec + ~8.0 KB blob DA |
| Emergency `proposeSwap` (SLH-DSA-128s, complete direct tx) | 2,252,441 | 2,252,441 | 0.00225 / 0.00225 ETH | 0.02252 / 0.02252 ETH | Rare incident action; ~2.10M L2 exec + ~8.3 KB blob DA |
| Control `cancelSwap` (`ECDSA + ML-DSA-44`, complete direct tx) | 1,207,689 | 1,263,144 | 0.00121 / 0.00126 ETH | 0.01208 / 0.01263 ETH | Rare recovery action; ~876k L2 exec + ~24.0 KB blob DA |
| Control `revertSwap` (`ECDSA + ML-DSA-44`, complete direct tx) | 1,229,089 | 1,263,096 | 0.00123 / 0.00126 ETH | 0.01229 / 0.01263 ETH | Rare recovery action; ~898k L2 exec + ~24.0 KB blob DA |

### 5.5 Live Anvil 3-Wallet Upstream ERC-7579 Bundle Reference

Reproduced via `./scripts/run_wallet_interop.sh` against canonical EntryPoint v0.7.0 on Anvil Osaka with ONE shared `HybridAgileValidator` (`19,635 B`) installed on real Rhinestone Safe7579 + Safe v1.4.1, Biconomy Nexus v1.2.1, and OpenZeppelin `AccountERC7579` v5.7:
- **Simultaneous 3-wallet `handleOps` bundle** (real ECDSA + real ZKNox ML-DSA-44 on all 3 wallets in one tx): **`~3.76M` total tx gas** (all 3 `MockTarget` mutations committed in one block).

---

## 6. Reproduction Commands

```bash
# Full Foundry cold-state gas & calldata floor table
forge test --match-path test/bench/GasBenchmarks.t.sol -vv

# Deployable bytecode sizes across split compiler profiles
forge build --sizes

# Real go-ethereum@hegota-devnet-0 EVM & public framepool admission suite
./scripts/run_hegota_interop.sh

# Live Anvil 3-wallet upstream ERC-7579 interop (Safe7579 + Nexus + OZ)
./scripts/run_wallet_interop.sh
```
