# Gas & Calldata Floor Benchmarks

> **UNAUDITED / RESEARCH ONLY.** All execution gas and calldata measurements below are directly reproduced from [`test/bench/GasBenchmarks.t.sol`](../test/bench/GasBenchmarks.t.sol) with real NIST post-quantum verifiers and `ffi = false`.

---

## 1. Benchmark Environment & Methodology

### Toolchain & Compiler Profile

| Parameter | Value |
|---|---|
| Foundry (`forge`) | `1.10.1` (`7c15a1dd0ca75f2b4d6d7961ac55aacbe5cf6378`) |
| Solidity (`solc`) | `0.8.30` |
| EVM Version | `osaka` (enables EIP-7951 P-256 precompile at `0x100`) |
| Pipeline | `via_ir = true`, `optimizer = true`, `optimizer_runs = 1_000_000` |
| Determinism | `ffi = false` (committed NIST vectors in `test/fixtures/`) |

### Real Cryptographic Implementations Benchmarked

- **NIST FIPS 204 ML-DSA-44**: Real ZKNox [`ZKNOX_dilithium`](../lib/ethdilithium/src/ZKNOX_dilithium.sol) (`perf/dot-kernels` @ `3c8a728`) + Keccak-f[1600] helper bytecode (`f1600_170.hex`), wrapped by [`ERC7913MlDsa44Adapter`](../src/verifiers/ERC7913MlDsa44Adapter.sol) (`key` = 32 B `keccak256(expandedPk)`, `signature` = `21,216 B` `expandedPk || 2,420 B` raw sig = `23,636 B`).
- **NIST FIPS 205 SLH-DSA-SHA2-128s**: Real Skale [`SLHDSAVerifier`](../lib/slhdsa-solidity/src/SLHDSAVerifier.sol) (`v0.1.0` @ `30b9d8b`), wrapped by [`ERC7913SlhDsa128sAdapter`](../src/verifiers/ERC7913SlhDsa128sAdapter.sol) (`key` = 32 B, `signature` = `7,856 B`).
- **P-256 (secp256r1)**: OpenZeppelin `v5.7.0` `ERC7913P256Verifier` executing the Osaka EIP-7951 precompile at `0x100` (verified explicitly via `P256.verifyNative`).
- **secp256k1 ECDSA**: Native `ecrecover` precompile (`0x01`).
- **EIP-8141 / ERC-8286 Frame Path**: Emulated via [`MockFrameEnv`](../test/mocks/MockFrameEnv.sol) for `SECP256K1_VERIFIER (0x81a1)` + `LEANSPHINCS_VERIFIER (0x81a3)` (see explicit caveats in Section 3).

### `GasMeter` Cold-State Isolation Methodology

Foundry `1.10.1` runs with `isolate = true` by default, which wraps mutable top-level calls in an isolated transaction (adding 21,000 base tx gas + 4/16 calldata gas) while executing `view` (`STATICCALL`) calls without transaction intrinsic overhead.

To ensure **uniform cold-state measurements** across both `view` (`validateUserOp`, `validateFrame`) and mutable (`freeze`, `proposeSwap`, `executeSwap`, `confirmSwap`, `cancelSwap`, `revertSwap`, `verify`) operations, every benchmark executes through [`GasMeter.measureCall` / `GasMeter.measureStaticCall`](../test/bench/GasBenchmarks.t.sol#L40-L62):

1. Calling `gasMeter` starts a fresh isolated EVM transaction so every verifier contract, helper bytecode, and account storage slot starts **cold** per EIP-2929.
2. Inside `GasMeter`, `g0 - gasleft()` meters **pure EVM execution gas** across the inner call without double-counting the 21,000 base tx gas or standard calldata intrinsic gas.
3. **Wrapper overhead disclosure**: Routing through `GasMeter` introduces a small forwarding overhead (calldata copy into the inner call + dispatch) of approximately **0.2%–1.1%** of execution gas depending on payload size (e.g., copying ~24 KB for ML-DSA-44 envelopes). Every standalone `test_bench_*` test matches `test_bench_printFullBenchmarkTable` to the exact single gas unit, and every benchmark asserts successful validation/state transition.

### Calldata & Floor Formulas

For each benchmark's representative L1 transaction calldata (`zeroBytes` = $z$, `nonzeroBytes` = $nz$):

- **Calldata tokens**: $t = z + 4 \cdot nz$
- **Standard calldata gas** (pre-floor): $4t = 4z + 16nz$
- **EIP-7623 tx floor** (Pectra, active on Ethereum L1 — `10 gas/zero B`, `40 gas/nonzero B`):
  $$\text{EIP-7623 Tx Floor} = 21{,}000 + 10t$$
- **EIP-7976 data floor & tx floor** (Glamsterdam proposal — `16 gas/zero B`, `64 gas/nonzero B`):
  $$\text{EIP-7976 Data Floor} = 16t, \qquad \text{EIP-7976 Tx Floor} = 21{,}000 + 16t$$
- **Effective L1 transaction gas**: $\max(21{,}000 + 4t + \text{ExecGas},\ \text{Tx Floor})$.

Calldata scope by row category:
- **ERC-4337 rows**: Full L1 bundler `EntryPoint.handleOps([op], beneficiary)` calldata (`op.signature.length` noted per row).
- **Control-plane rows**: Direct EOA/relayer call `HybridAgileValidator.<action>(...)`.
- **EIP-8141 rows**: **VERIFY frame calldata only** (`validateFrame` 68 B; `ReferenceFrameAccount.verify` 100 B) — see Section 3(b) for PROOF-frame calldata.

---

## 2. Measured Gas & Calldata Floor Table (Osaka / EIP-7951)

Exact output from `forge test --match-path test/bench/GasBenchmarks.t.sol -vv`:

| Operation | Exec Gas (cold) | Calldata (B) | Zero B | Nonzero B | Tokens ($t$) | EIP-7623 Floor (`21k+10t`) | EIP-7976 Data (`16t`) | EIP-7976 Tx Floor (`21k+16t`) | Notes |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---|
| 4337 `validateUserOp` (ECDSA + ML-DSA-44) | 822,305 | 24,708 | 6,774 | 17,934 | 78,510 | 806,100 | 1,256,160 | 1,277,160 | Real ZKNox ML-DSA-44; `handleOps` calldata (`sig=23,936 B`) |
| 4337 `validateUserOp` (P-256 + ML-DSA-44) | 835,041 | 24,676 | 6,743 | 17,933 | 78,475 | 805,750 | 1,255,600 | 1,276,600 | OZ `ERC7913P256Verifier` (EIP-7951 `0x100`) + ZKNox ML-DSA-44; `handleOps` (`sig=23,904 B`) |
| 4337 `validateUserOp` (ECDSA + SLH-DSA-128s) | 1,876,892 | 8,932 | 926 | 8,006 | 32,950 | 350,500 | 527,200 | 548,200 | Real Skale SLH-DSA-128s; `handleOps` calldata (`sig=8,160 B`) |
| 4337 `validateUserOp` (ML-DSA-44 + SLH-DSA-128s) | 2,703,562 | 32,484 | 6,785 | 25,699 | 109,581 | 1,116,810 | 1,753,296 | 1,774,296 | Q-Day bunker (real Skale + real ZKNox); `handleOps` (`sig=31,712 B`) |
| Control: `freeze` (SLH-DSA-128s emergency) | 1,843,751 | 8,036 | 181 | 7,855 | 31,601 | 337,010 | 505,616 | 526,616 | Real Skale SLH-DSA-128s direct call |
| Control: `proposeSwap` (SLH-DSA-128s emergency) | 1,974,254 | 8,292 | 370 | 7,922 | 32,058 | 341,580 | 512,928 | 533,928 | Real Skale SLH-DSA-128s direct call |
| Control: `executeSwap` (permissionless) | 230,141 | 36 | 12 | 24 | 108 | 22,080 | 1,728 | 22,728 | Emergency swap path (writes `unconfirmed.previousSlot`) |
| Control: `confirmSwap` (ECDSA + SLH-DSA-128s) | 1,940,029 | 8,260 | 340 | 7,920 | 32,020 | 341,200 | 512,320 | 533,320 | Real ECDSA + real Skale SLH-DSA-128s |
| Control: `cancelSwap` (ECDSA + ML-DSA-44) | 860,928 | 24,036 | 6,174 | 17,862 | 77,622 | 797,220 | 1,241,952 | 1,262,952 | Real ECDSA + real ZKNox ML-DSA-44 |
| Control: `revertSwap` (ECDSA + ML-DSA-44) | 879,857 | 24,036 | 6,177 | 17,859 | 77,613 | 797,130 | 1,241,808 | 1,262,808 | Real ECDSA + real ZKNox ML-DSA-44 |
| 8141 `HybridAgileValidator.validateFrame` (`0x81a1 + 0x81a3`)* | 50,728 | 68 | 63 | 5 | 83 | 21,830 | 1,328 | 22,328 | **Estimated under `MockFrameEnv`**; excludes native verifiers (`3,000 + 21,200` gas) & PROOF calldata |
| 8141 `ReferenceFrameAccount.verify` (`0x81a1 + 0x81a3`)* | 107,676 | 100 | 75 | 25 | 175 | 22,750 | 2,800 | 23,800 | **Estimated under `MockFrameEnv`**; excludes native verifiers (`3,000 + 21,200` gas) & PROOF calldata |

\* See Section 3 for mandatory qualifications on the two EIP-8141 rows.

### Standalone ERC-7913 Adapter Reference (Warm Unit-Test `gasleft()`)

For reference when evaluating standalone adapter overhead (measured warm inside [`test/unit/ERC7913Adapters.t.sol`](../test/unit/ERC7913Adapters.t.sol)):

| Adapter Call | Warm `gasleft()` Delta | Notes |
|---|---:|---|
| `ERC7913MlDsa44Adapter.verify` | 742,668 | Includes `keccak256(21,216 B)` commitment check + `staticcall` to `ZKNOX_dilithium` |
| `SignatureChecker.isValidSignatureNow` (ML-DSA-44) | 743,262 | +594 gas OpenZeppelin `SignatureChecker` wrapper overhead |
| `ERC7913SlhDsa128sAdapter.verify` | 1,850,095 | `staticcall` to Skale `SLHDSAVerifier` (`IPQVerifier`, alg `0x0201`) |
| `SignatureChecker.isValidSignatureNow` (SLH-DSA-128s) | 1,850,803 | +708 gas OpenZeppelin `SignatureChecker` wrapper overhead |

---

## 3. Important Qualifications for the EIP-8141 Rows

Both EIP-8141 rows in Section 2 must be interpreted with two explicit qualifications:

1. **Execution Gas Is a `MockFrameEnv` Upper-Bound Estimate (and Excludes Native Protocol Verifiers)**:
   - Under `MockFrameEnv`, every `TXPARAM`, `FRAMEPARAM`, and `HASCLAIM` executes an external `STATICCALL` plus cold EIP-2929 `SLOAD`s, and `APPROVE` writes cold storage slots. This emulation overhead accounts for **~36,000 gas** inside `validateFrame` (`50,728` cold vs. ~`13,942` warm-env) and **~55,000 gas** inside `ReferenceFrameAccount.verify` (`107,676` cold vs. ~`58,478` warm-env).
   - On native Hegotá (`FrameEnvReal.yul`, 156 B runtime), `TXPARAM` (`0xb0`), `FRAMEPARAM` (`0xb3`), `HASCLAIM` (`0xb4`), and `APPROVE` (`0xaa`) are native protocol opcodes costing ~2–5 gas each (zero `SLOAD`s). Subtracting the `MockFrameEnv` storage/dispatch overhead brings `ReferenceFrameAccount.verify` + `HybridAgileValidator.validateFrame` down to roughly **~25,000–55,000 gas**, comfortably below EIP-8141's **`100,000` `MAX_VERIFY_GAS`** public mempool validation cap.
   - The `50,728` / `107,676` figures **exclude** EIP-8141's native PROOF-frame protocol verifiers (`3,000` gas for `SECP256K1_VERIFIER 0x81a1` + `21,200` gas for `LEANSPHINCS_VERIFIER 0x81a3` = **`24,200` gas** total), which execute in preceding PROOF frames rather than inside `verify()`. Even summing native PROOF verification (`24,200` gas) with native VERIFY execution stays well within public mempool budgets.

2. **Calldata & Floor Columns Cover ONLY the VERIFY Frame**:
   - The `68 B` (`validateFrame`) and `100 B` (`ReferenceFrameAccount.verify`) calldata counts and their EIP-7623 / EIP-7976 floor figures reflect **only the VERIFY frame payload**.
   - They **exclude PROOF-frame signature calldata**: for a two-slot hybrid EIP-8141 transaction (`0x81a1` + `0x81a3`), the preceding PROOF frames contribute **129 B** (`SECP256K1_VERIFIER`) + **5,746 B** (`LEANSPHINCS_VERIFIER`) = **5,875 B** of signature calldata. At worst-case nonzero density (~23,500 tokens), those PROOF frames add ~`235,000` gas under EIP-7623 (`10t`) or ~`376,000` gas under EIP-7976 (`16t`) to the full frame transaction's data floor.

---

## 4. Deployable Contract Bytecode Sizes

Verified via `forge build --sizes` (and standalone `solc 0.8.30` for `FrameEnvReal.yul`). All deployable contracts under `src/` sit safely below EIP-170 (`24,576 B` runtime) and EIP-3860 (`49,152 B` initcode):

| Contract | Runtime Size (B) | Initcode Size (B) | EIP-170 Margin (B) | EIP-3860 Margin (B) |
|---|---:|---:|---:|---:|
| `HybridAgileValidator` | 22,942 | 23,538 | 1,634 | 25,614 |
| `ReferenceFrameAccount` | 16,720 | 17,071 | 7,856 | 32,081 |
| `ERC7913MlDsa44Adapter` | 1,651 | 1,824 | 22,925 | 47,328 |
| `ERC7913SlhDsa128sAdapter` | 1,379 | 1,552 | 23,197 | 47,600 |
| `FrameEnvReal.yul` (`solc --strict-assembly`) | 156 | 166 | 24,420 | 48,986 |

---

## 5. Key Findings & L1 vs. L2 Cost Analysis

### 5.1 Passkey (P-256) Parity on Osaka EIP-7951

With Osaka's native EIP-7951 P-256 precompile (`0x100`), `P-256 + ML-DSA-44` costs **835,041** cold execution gas versus **822,305** gas for `ECDSA + ML-DSA-44` — a difference of only **+12,736 gas** (+1.55%) with 32 B smaller calldata (`24,676 B` vs. `24,708 B`). Hardware-backed passkeys / Secure Enclave signers are therefore virtually cost-equivalent to secp256k1 EOAs in hybrid PQ configurations.

### 5.2 EIP-7976 Calldata Floor Crossover on ZKNox Expanded ML-DSA-44 Keys

Because `ERC7913MlDsa44Adapter` commits to `keccak256(expandedPk)` (32 B stored on-chain) and passes ZKNox's flat `21,216 B` expanded public key inside each signature envelope (`24,708 B` total `handleOps` calldata, `78,510` tokens):

- **Under EIP-7623 (Pectra, active today)**: Execution + standard calldata (`21,000 + 4 * 78,510 + 822,305 = 1,157,345` gas) exceeds the EIP-7623 floor (`806,100` gas), so execution dominates.
- **Under EIP-7976 (64 gas/nonzero B)**: The calldata floor (`21,000 + 16 * 78,510 = 1,277,160` gas) **exceeds** total execution + standard calldata (`1,157,345` gas) by **+119,815 gas** (and similarly dominates `cancelSwap` at `1,262,952` vs. `1,192,416` gas and `revertSwap` at `1,262,808` vs. `1,211,309` gas).
- **Mitigations**:
  1. **SSTORE2 expanded-key pointer**: Deploying `expandedPk` once as contract bytecode (~4.3M one-time gas) reduces per-tx signature calldata from `23,636 B` to `2,420 B` (~90% calldata reduction), eliminating the EIP-7976 floor penalty for active L1 accounts.
  2. **L2 Rollups (EIP-4844 blobs)**: Rollups post compressed batches into blobs rather than paying L1 EIP-7623/EIP-7976 calldata floors.
  3. **EIP-8141 Native Verifiers**: Moving daily signing to enshrined PROOF-frame verifiers (`0x81a1` + `0x81a3`) reduces total signature payload to `5,875 B` and execution to tens of thousands of gas.

### 5.3 Q-Day Pure-PQ Bunker Viability

A zero-ECC pure post-quantum configuration (`ML-DSA-44 + SLH-DSA-128s`) consumes **2,703,562** cold execution gas and `32,484 B` `handleOps` calldata (`1,116,810` EIP-7623 / `1,774,296` EIP-7976 tx floor). While heavy for high-frequency L1 retail transactions, it fits well inside a single L1 block for treasury/vault operations and is inexpensive on L2s.

### 5.4 L1 vs. L2 Cost Context

Effective gas billed per transaction on L1 (`effectiveGas = max(21_000 + 4*t + execGas, txFloor)`) vs. typical blob-backed L2 rollups:

| Workload | L1 Effective Gas (EIP-7623) | L1 Effective Gas (EIP-7976) | L1 ETH @ 1 gwei (7623 / 7976) | L1 ETH @ 10 gwei (7623 / 7976) | L2 Rollup Profile (OP-Stack / Arbitrum) |
|---|---:|---:|---:|---:|---|
| 4337 Daily: `ECDSA + ML-DSA-44` | 1,157,345 | 1,277,160 | 0.00116 / 0.00128 ETH | 0.01157 / 0.01277 ETH | ~822k L2 exec gas (sub-0.01 gwei) + ~25 KB blob DA share |
| 4337 Daily: `ECDSA + SLH-DSA-128s` | 2,029,692 | 2,029,692 | 0.00203 / 0.00203 ETH | 0.02030 / 0.02030 ETH | ~1.88M L2 exec gas + ~8.9 KB blob DA share |
| 4337 Q-Day: `ML-DSA-44 + SLH-DSA-128s` | 3,162,886 | 3,162,886 | 0.00316 / 0.00316 ETH | 0.03163 / 0.03163 ETH | ~2.70M L2 exec gas + ~32.5 KB blob DA share |
| Emergency `freeze` (SLH-DSA-128s) | 1,991,155 | 1,991,155 | 0.00199 / 0.00199 ETH | 0.01991 / 0.01991 ETH | Rare incident action; ~1.84M L2 exec + ~8.0 KB blob DA |
| Emergency `proposeSwap` (SLH-DSA-128s) | 2,123,486 | 2,123,486 | 0.00212 / 0.00212 ETH | 0.02123 / 0.02123 ETH | Rare incident action; ~1.97M L2 exec + ~8.3 KB blob DA |
| 8141 Daily (`0x81a1 + 0x81a3`, est. native) | ~260k–320k* | ~400k–460k* | ~0.0003 / ~0.0004 ETH | ~0.003 / ~0.004 ETH | Native PROOF verifiers + ~5.9 KB PROOF blob/frame data |

\* Rough full-transaction L1 estimate combining native PROOF verifiers (`24,200` gas), native VERIFY execution (~`25k–55k` gas), SENDER execution, and the `5,875 B` PROOF-frame calldata under EIP-7623 / EIP-7976 floors. Note that 4337 L1 effective gas figures above cover `validateUserOp` + `handleOps` calldata floor and exclude EntryPoint outer loop / inner `execute()` gas.

---

## 6. Reproduction Commands

Run the full benchmark suite and print the Markdown table:

```bash
forge test --match-path test/bench/GasBenchmarks.t.sol -vv
```

Run an individual benchmark case (e.g., P-256 + ML-DSA-44 or EIP-8141 `verify`):

```bash
forge test --match-test test_bench_validateUserOp_p256_mldsa44 -vv
forge test --match-test test_bench_8141_referenceAccountVerify_2slots -vv
```

Check deployable contract sizes:

```bash
forge build --sizes
```
